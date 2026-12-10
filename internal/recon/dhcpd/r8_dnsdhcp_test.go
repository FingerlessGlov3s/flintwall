package dhcpd

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// importEnv is a candidate that stages and unstages rows as the engine does, refusing a row whose MAC
// is not one.
type importEnv struct {
	t    *testing.T
	cur  *schema.Config
	reg  *schema.Registry
	path string
}

func newImportEnv(t *testing.T, family int) (*importEnv, context.Context) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	ie := &importEnv{t: t, cur: schema.EmptyConfig(), reg: reg, path: dhcpsrv.LeasePath}
	if family == 6 {
		ie.path = dhcpsrv.Lease6Path
	}
	env := &recon.ActionEnv{
		Candidate: func(string) (*schema.Effective, error) { return &schema.Effective{Registry: reg, Config: ie.cur}, nil },
		Stage: func(_, path string, fields map[string]any) error {
			r := schema.NewRow(schema.NewID(), "")
			for k, v := range fields {
				val, err := reg.Object(path).Field(k).Type.Normalize(v)
				if err != nil {
					return fmt.Errorf("%s: %v", k, err)
				}
				r = r.With(k, val)
			}
			b := ie.cur.Edit()
			b.Put(path, r)
			ie.cur = b.Done()
			return nil
		},
		Unstage: func(_, path, id string) error {
			b := ie.cur.Edit()
			b.Delete(path, id)
			ie.cur = b.Done()
			return nil
		},
	}
	return ie, recon.WithActionEnv(context.Background(), env)
}

func (ie *importEnv) rows() int { return len(ie.cur.Rows(ie.path)) }

// An import with on-error=stop that meets a refused row after good ones adds nothing: the rows
// before it are taken out of the candidate again and the result says so, so a second try with the file
// mended does not stop at row 1 as a duplicate. The controls: the same file without the bad row imports
// all of its rows, on-error=skip keeps the good ones and reports the bad one, and a later file with the
// same clients imports after the stop. A file that repeats one client is a duplicate at its second row.
func TestStaticLeaseImportStopAddsNothing(t *testing.T) {
	good := "mac-address,address,server\n02:00:00:00:00:01,192.0.2.11,lan\n02:00:00:00:00:02,192.0.2.12,lan\n"
	bad := good + "not-a-mac,192.0.2.13,lan\n"
	s := &Subsystem{}

	ie, ctx := newImportEnv(t, 4)
	res, err := s.importLeases(ctx, 4, map[string]any{"data": bad, "on-error": "stop"})
	if err == nil || !strings.Contains(err.Error(), "nothing was imported") || ie.rows() != 0 || res["imported"] != 0 {
		t.Fatalf("stop: err %v, %d rows in the candidate, result %v", err, ie.rows(), res)
	}
	if res["rolled-back"] != 2 {
		t.Errorf("the result does not say 2 rows were taken out: %v", res)
	}
	if res, err := s.importLeases(ctx, 4, map[string]any{"data": good, "on-error": "stop"}); err != nil || res["imported"] != 2 || ie.rows() != 2 {
		t.Fatalf("control: the mended file after the stop: %v %v, %d rows", res, err, ie.rows())
	}

	ie, ctx = newImportEnv(t, 4)
	if res, err := s.importLeases(ctx, 4, map[string]any{"data": bad, "on-error": "skip"}); err != nil || res["imported"] != 2 || ie.rows() != 2 {
		t.Errorf("control: skip: %v %v, %d rows", res, err, ie.rows())
	}

	// A client twice in one file is a duplicate at its second row, and stop leaves nothing.
	ie, ctx = newImportEnv(t, 4)
	twice := good + "02:00:00:00:00:01,192.0.2.14,lan\n"
	if _, err := s.importLeases(ctx, 4, map[string]any{"data": twice, "on-error": "stop"}); err == nil || ie.rows() != 0 {
		t.Errorf("a repeated client: err %v, %d rows", err, ie.rows())
	}

	// The same through IPv6.
	ie, ctx = newImportEnv(t, 6)
	good6 := "duid,address,server\n00:03:00:01:02:00:00:00:00:01,::11,lan\n00:03:00:01:02:00:00:00:00:02,::12,lan\n"
	bad6 := good6 + "zz,::13,lan\n"
	if _, err := s.importLeases(ctx, 6, map[string]any{"data": bad6, "on-error": "stop"}); err == nil || ie.rows() != 0 {
		t.Errorf("IPv6 stop: err %v, %d rows", err, ie.rows())
	}
	if res, err := s.importLeases(ctx, 6, map[string]any{"data": good6, "on-error": "stop"}); err != nil || res["imported"] != 2 || ie.rows() != 2 {
		t.Errorf("IPv6 control: %v %v, %d rows", res, err, ie.rows())
	}
}

// Block-access and disabled are yes or no in the CSV and CLI forms. Anything else is a line's
// error, where it was false without a word. Controls: yes, true, no and false read as they say, in both
// forms.
func TestImportBooleansAreYesOrNo(t *testing.T) {
	for _, c := range []struct {
		v    string
		want bool
		ok   bool
	}{{"yes", true, true}, {"true", true, true}, {"no", false, true}, {"false", false, true}, {"YES", true, true}, {"maybe", false, false}, {"y", false, false}, {"ye5", false, false}} {
		for _, format := range []string{"csv", "cli"} {
			data := "mac-address,address,server,block-access\n02:00:00:00:00:01,192.0.2.11,lan," + c.v + "\n"
			if format == "cli" {
				data = "add mac-address=02:00:00:00:00:01 address=192.0.2.11 server=lan block-access=" + c.v + "\n"
			}
			rows, errs := ParseImport(4, format, "", data)
			if (len(errs) == 0) != c.ok {
				t.Errorf("%s %q: errors %v, want ok=%v", format, c.v, errs, c.ok)
			}
			if c.ok && (len(rows) != 1 || rows[0]["block-access"] != c.want) {
				t.Errorf("%s %q: %v, want %v", format, c.v, rows, c.want)
			}
		}
	}
}

// A history view asked for a time it cannot read answers with an error, where it answered
// with the whole history as if no time was asked. Controls: a good time narrows the answer in both
// families, and no time answers all of it. (Paging is the engine's, by the view's key.)
func TestHistoryViewRefusesAnUnreadableTime(t *testing.T) {
	s := &Subsystem{leases: newLeaseTable(t.TempDir(), 100, time.Now)}
	base := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	s.leases.history = []HistoryRow{
		{Family: 4, Address: "192.0.2.10", Server: "lan", Start: base, End: base.Add(time.Hour), EndReason: "expired"},
		{Family: 4, Address: "192.0.2.10", Server: "lan", Start: base.Add(2 * time.Hour), EndReason: ""},
		{Family: 6, Address: "2001:db8::10", Server: "lan6", Start: base, End: base.Add(time.Hour), EndReason: "expired"},
		{Family: 6, Address: "2001:db8::11", Server: "lan6", Start: base.Add(2 * time.Hour)},
	}
	for _, c := range []struct {
		path string
		all  int
		at1  int
	}{{dhcpsrv.HistoryPath, 2, 1}, {dhcpsrv.History6Path, 2, 1}} {
		got, err := s.View(context.Background(), c.path, map[string]string{})
		if err != nil || len(got) != c.all {
			t.Fatalf("%s: control, no time: %d rows, %v", c.path, len(got), err)
		}
		got, err = s.View(context.Background(), c.path, map[string]string{"at": base.Add(30 * time.Minute).Format(time.RFC3339)})
		if err != nil || len(got) != c.at1 {
			t.Errorf("%s: control, a good time: %d rows, %v", c.path, len(got), err)
		}
		for _, bad := range []string{"yesterday", "2026-11-01", "2026-11-01 12:00:00"} {
			got, err := s.View(context.Background(), c.path, map[string]string{"at": bad})
			var ae *recon.ArgError
			if !errors.As(err, &ae) || got != nil || ae.Code != "E-DHCPD-13" || ae.Arg != "at" {
				t.Errorf("%s at=%q: %d rows, %v", c.path, bad, len(got), err)
			}
		}
	}
}
