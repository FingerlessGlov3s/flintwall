package commit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flintwall.org/flintwall/internal/recon"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/supportbundle"
)

// errBundlePerm is E-HEALTH-3: a bundle holds every object's status, so it is for a user who may read
// every object.
func errBundlePerm(path string) error {
	return refuse(ErrForbidden, "E-HEALTH-3", "permission", system.HealthPath,
		"a support bundle holds every object's status and the config, so it needs read on every path, and this user cannot read "+path)
}

// CanBundle checks that the actor may read every path (E-HEALTH-3).
func (e *Engine) CanBundle(a Actor) error {
	paths := append([]string(nil), e.reg.Paths()...)
	sort.Strings(paths)
	for _, p := range paths {
		if err := a.requirePath(PermRead, p); err != nil {
			return errBundlePerm(p)
		}
	}
	return nil
}

func jsonBytes(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }

// bundleSources are the files of the core's own: the config with secrets as references, every
// object's status, the alarms and their history, the audit log and the box's identity.
func (e *Engine) bundleSources(ctx context.Context, a Actor) []supportbundle.Source {
	srcs := []supportbundle.Source{
		{Name: "config.txt", Fn: func(context.Context) ([]byte, error) {
			t, err := e.ExportText(a) // secrets are references: ShowSecrets is not asked for
			return []byte(t), err
		}},
		{Name: "alarms.json", Fn: func(context.Context) ([]byte, error) { return jsonBytes(e.healthRows()) }},
		{Name: "alarm-history.json", Fn: func(context.Context) ([]byte, error) {
			h, err := e.healthHistory(nil)
			if err != nil {
				return nil, err
			}
			return jsonBytes(h)
		}},
		{Name: "audit.json", Note: "the text of shell commands is left out of this copy", Fn: func(context.Context) ([]byte, error) {
			en, err := e.AuditEntriesFiltered(a, store.AuditFilter{Newest: 5000}) // the newest, which is what the fault left
			if err != nil {
				return nil, err
			}
			return jsonBytes(withoutCommandText(en))
		}},
	}
	paths := append([]string(nil), e.reg.Paths()...)
	sort.Strings(paths)
	for _, p := range paths {
		o := e.reg.Object(p)
		if o == nil || len(o.Status) == 0 {
			continue
		}
		p, o := p, o
		srcs = append(srcs, supportbundle.Source{Name: "status" + p + ".json", Fn: func(ctx context.Context) ([]byte, error) {
			if o.View {
				rows, err := e.ViewRows(ctx, a, p, nil)
				if err != nil {
					return nil, err
				}
				return jsonBytes(rows)
			}
			if o.Kind != schema.Singleton {
				return nil, nil // a collection's status is per row, and the config lists the rows
			}
			st, err := e.RowStatus(ctx, a, p, "")
			if err != nil {
				return nil, err
			}
			return jsonBytes(st)
		}})
	}
	if e.opts.SupportSources != nil {
		srcs = append(srcs, e.opts.SupportSources(ctx)...)
	}
	return srcs
}

// SupportBundle writes the bundle to a file under the state directory and says what it holds. The answer
// is a file to fetch whether or not inline asks (A-3567). The actor
// needs read on every path (E-HEALTH-3). It is audited.
func (e *Engine) SupportBundle(ctx context.Context, a Actor, inline bool) (map[string]any, error) {
	if err := e.CanBundle(a); err != nil {
		en := a.entry("support.bundle")
		en.Result, en.Detail = "denied", "needs read on every path"
		e.mustAudit(en)
		return nil, err
	}
	dir := filepath.Join(e.opts.Root, "support")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	name := "flintwall-support-" + e.now().UTC().Format("20060102T150405Z") + ".tar.gz"
	var buf bytes.Buffer
	srcs := e.bundleSources(ctx, a)
	// Each source is one step of the collecting, which is where the time goes: a job follows it.
	var collected int64
	for i := range srcs {
		fn, name := srcs[i].Fn, srcs[i].Name
		srcs[i].Fn = func(c context.Context) ([]byte, error) {
			recon.Report(ctx, collected, int64(len(srcs)), "files", "collecting "+name)
			defer func() { collected++ }()
			return fn(c)
		}
	}
	man, _, err := supportbundle.Write(ctx, &buf, e.now(), srcs)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		return nil, err
	}
	// Older bundles go: the newest three stay.
	if old, _ := filepath.Glob(filepath.Join(dir, "flintwall-support-*.tar.gz")); len(old) > 3 {
		sort.Strings(old)
		for _, o := range old[:len(old)-3] {
			os.Remove(o)
		}
	}
	var failed []string
	for _, en := range man.Entries {
		if en.Error != "" {
			failed = append(failed, en.Name+": "+en.Error)
		}
	}
	en := a.entry("support.bundle")
	en.Result, en.Detail = "ok", fmt.Sprintf("%s, %d files, %d bytes", name, len(man.Entries), buf.Len())
	e.mustAudit(en)
	// The bundle is fetched as a file, whatever its size; inline is still accepted and means the same.
	_ = inline
	return map[string]any{"file": &recon.File{Name: name, Size: int64(buf.Len()), SHA256: fileSum(buf.Bytes()), ContentType: "application/gzip",
		Open: func() (io.ReadCloser, error) { return os.Open(path) },
		Info: map[string]any{"stored-at": path, "files": len(man.Entries), "left-out": len(man.Skipped), "problems": strings.Join(failed, "; ")}}}, nil
}

// fileSum is the SHA-256 of the bundle file as stored and as delivered, which is what a download is
// checked against.
func fileSum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// withoutCommandText is a copy of audit entries with the command line of each shell entry taken
// out of its detail. A command line is where a password or a key may have been typed, and the
// bundle promises never to hold a secret. The run id stays, so an entry can still be matched with
// its end, and who ran it and when.
func withoutCommandText(in []store.AuditEntry) []store.AuditEntry {
	out := make([]store.AuditEntry, len(in))
	copy(out, in)
	for i := range out {
		if out[i].Event != "shell.command" && out[i].Event != "shell.unaudited" {
			continue
		}
		if run, _, ok := strings.Cut(out[i].Detail, ": "); ok && strings.HasPrefix(run, "run ") {
			out[i].Detail = run + ": [the command's text is left out of a support bundle]"
		} else {
			out[i].Detail = "[the command's text is left out of a support bundle]"
		}
	}
	return out
}
