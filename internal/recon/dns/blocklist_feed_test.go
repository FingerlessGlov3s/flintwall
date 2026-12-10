package dns

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// An RPZ feed's records are checked as records, since the list becomes a zone file unbound parses
// whole (A-1161). Each bad record has a good one of its type beside it as its control.
func TestRPZRecordsAreValidated(t *testing.T) {
	feed := strings.Join([]string{
		"$ORIGIN rpz.example.org.",
		"ok-a.example.com A 192.0.2.7",
		"bad-a.example.com A not-an-address",
		"bad-a6.example.com A 2001:db8::1",
		"bad-a-open.example.com A ( 192.0.2.7",
		"ok-aaaa.example.com AAAA 2001:db8::7",
		"bad-aaaa.example.com AAAA 192.0.2.1",
		"bad-aaaa2.example.com AAAA gggg::1",
		"ok-cname.example.com CNAME .",
		"ok-cname2.example.com CNAME *.",
		"ok-cname3.example.com CNAME rpz-passthru.",
		"bad-cname.example.com CNAME bad!name.",
		"bad-cname2.example.com CNAME two words",
		"ok-txt.example.com TXT hello world",
		"bad-txt.example.com TXT ( unbalanced",
		"bad-txt2.example.com TXT a(b",
		"bad-txt3.example.com TXT " + strings.Repeat("x", 300),
		"bad-type.example.com MX 10 mail.example.com.",
	}, "\n") + "\n"
	got, skipped := ParseFeed("rpz", []byte(feed))
	want := []string{"ok-a.example.com A 192.0.2.7", "ok-aaaa.example.com AAAA 2001:db8::7", "ok-cname.example.com CNAME .",
		"ok-cname2.example.com CNAME *.", "ok-cname3.example.com CNAME rpz-passthru.", `ok-txt.example.com TXT "hello world"`}
	if strings.Join(got, "|") != strings.Join(want, "|") || skipped != 11 {
		t.Errorf("kept %q, skipped %d (want 11)", got, skipped)
	}
}

// writeFeedZone checks every line again, so a list on disk from before, or edited, can't put raw
// text in a zone. What it drops is counted.
func TestFeedZoneRevalidates(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Dir: dir}
	os.MkdirAll(p.blocklistDir(), 0o755)
	list := "ok.example.com A 192.0.2.7\nbad.example.com A not-an-address\nevil.example.com CNAME x ( \n$INCLUDE /etc/passwd\nbad name!\nsemi;colon.example\n" +
		"ok2.example.com TXT hello\nok3.example.com CNAME .\n"
	os.WriteFile(p.feedFile("f", "list"), []byte(list), 0o644)
	s := New(Options{Paths: p})
	z := FeedZone{Key: "f", Name: "f", Zone: feedZoneName("f"), File: p.feedFile("f", "rpz"), Action: "as-feed"}
	dropped, _, err := s.writeFeedZone(z)
	if err != nil {
		t.Fatal(err)
	}
	zone, _ := os.ReadFile(z.File)
	for _, line := range strings.Split(strings.TrimSpace(string(zone)), "\n")[3:] {
		switch line {
		case "ok.example.com A 192.0.2.7", `ok2.example.com TXT "hello"`, "ok3.example.com CNAME .":
		default:
			t.Errorf("a line the feed could not have given: %q", line)
		}
	}
	for _, bad := range []string{"not-an-address", "INCLUDE", "bad name", "semi", "evil"} {
		if strings.Contains(string(zone), bad) {
			t.Errorf("%q reached the zone:\n%s", bad, zone)
		}
	}
	if !strings.Contains(string(zone), "ok.example.com A 192.0.2.7\n") || dropped != 5 {
		t.Errorf("control: dropped %d, zone:\n%s", dropped, zone)
	}
	// With a blocking action the rest of the line is not used, but the owner still is checked.
	z.Action = "nxdomain"
	dropped, _, err = s.writeFeedZone(z)
	zone, _ = os.ReadFile(z.File)
	if err != nil || dropped != 2 || strings.Contains(string(zone), "INCLUDE") || !strings.Contains(string(zone), "ok.example.com CNAME .\n") {
		t.Errorf("nxdomain: dropped %d %v\n%s", dropped, err, zone)
	}
}

// endless gives lines for ever and counts what was read from it.
type endless struct {
	n    int
	read int
	buf  []byte
}

func (e *endless) Read(p []byte) (int, error) {
	if len(e.buf) == 0 {
		e.n++
		e.buf = []byte(fmt.Sprintf("h%d.example.com\n", e.n))
	}
	n := copy(p, e.buf)
	e.buf = e.buf[n:]
	e.read += n
	return n, nil
}

// A feed is read as a stream and stopped at max-entries: an endless one that held the whole body
// before parsing would never get there.
func TestFeedStopsAtMaxEntriesWithoutReadingItAll(t *testing.T) {
	e := &endless{}
	var out bytes.Buffer
	_, _, err := spoolFeed("domains", e, 1000, &out)
	if err == nil || !strings.Contains(err.Error(), "max-entries") {
		t.Fatalf("want max-entries: %v", err)
	}
	if e.read > 1<<20 {
		t.Errorf("read %d bytes of an endless feed before stopping at 1000 names", e.read)
	}
	// Control: a feed within the limit is taken whole, once each.
	out.Reset()
	names, skipped, err := spoolFeed("domains", strings.NewReader("a.example.com\nb.example.com\na.example.com\n"), 1000, &out)
	if err != nil || names != 2 || skipped != 0 || out.String() != "a.example.com\nb.example.com\n" {
		t.Errorf("control: %d %d %v %q", names, skipped, err, out.String())
	}
}

// A line longer than the cap is dropped and counted, without losing the feed or the lines after it.
func TestFeedLongLineIsCounted(t *testing.T) {
	long := strings.Repeat("a", 3*maxFeedLine)
	var out bytes.Buffer
	names, skipped, err := spoolFeed("domains", strings.NewReader("a.example.com\n"+long+"\nb.example.com\n"+long), 0, &out)
	if err != nil || names != 2 || skipped != 2 || out.String() != "a.example.com\nb.example.com\n" {
		t.Errorf("%d names %d skipped %v %q", names, skipped, err, out.String())
	}
}

// A download is cut at the cap, with an error and nothing taken.
func TestFetchIsCapped(t *testing.T) {
	old := maxFeedBytes
	maxFeedBytes = 4096
	defer func() { maxFeedBytes = old }()
	big := strings.Repeat("a.example.com\n", 1000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(big)) }))
	defer srv.Close()
	c := cfg(t, map[string][]map[string]any{dnss.BlocklistPath: {{"name": "ads", "url": srv.URL + "/f", "allow-http": true, "format": "domains"}}})
	r := c.Rows(dnss.BlocklistPath)[0]
	s := New(Options{Paths: Paths{Dir: t.TempDir()}})
	var seen int
	_, _, _, err := s.fetchURL(context.Background(), r, "", "", func(rd io.Reader) error {
		b := make([]byte, 1024)
		for {
			n, err := rd.Read(b)
			seen += n
			if err != nil {
				if err == io.EOF {
					return nil
				}
				return err
			}
		}
	})
	if err == nil || !strings.Contains(err.Error(), "over 4096") || seen > 4096+1 {
		t.Errorf("err %v after %d bytes", err, seen)
	}
	// Control: under the cap it is read whole.
	maxFeedBytes = 1 << 20
	seen = 0
	_, _, _, err = s.fetchURL(context.Background(), r, "", "", func(rd io.Reader) error {
		b := make([]byte, 1024)
		for {
			n, err := rd.Read(b)
			seen += n
			if err != nil {
				if err == io.EOF {
					return nil
				}
				return err
			}
		}
	})
	if err != nil || seen != len(big) {
		t.Errorf("control: err %v, %d of %d bytes", err, seen, len(big))
	}
}
