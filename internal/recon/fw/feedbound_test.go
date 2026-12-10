package fw

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/store"
)

// The feed's cost is bounded by max-entries, not by the body the server sends (the feed
// parser): a body at the 64 MiB bound of empty lines, and one of short valid lines, each parse
// inside a few times max-entries lines of memory.
func TestFeedParseIsBoundedByMaxEntries(t *testing.T) {
	const maxE = 200000
	alloc := func(f func()) uint64 {
		var a, b runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&a)
		f()
		runtime.ReadMemStats(&b)
		return b.TotalAlloc - a.TotalAlloc
	}
	newlines := bytes.Repeat([]byte("\n"), maxFeedBytes)
	if got := alloc(func() { parseFeedLimit(newlines, maxE) }); got > 8<<20 {
		t.Errorf("a body of empty lines allocated %d MiB", got>>20)
	}
	short := bytes.Repeat([]byte("::\n"), maxFeedBytes/3)
	var lines []string
	got := alloc(func() { lines, _ = parseFeedLimit(short, maxE) })
	if got > 64<<20 {
		t.Errorf("a body of short valid lines allocated %d MiB", got>>20)
	}
	if len(lines) != maxE+1 {
		t.Errorf("stopped at %d entries, want %d (one past max-entries, which checkFeed refuses)", len(lines), maxE+1)
	}
	bad := bytes.Repeat([]byte("x\n"), 1<<20)
	if _, nb := parseFeedLimit(bad, 100); nb != 101 {
		t.Errorf("stopped at %d bad lines, want 101", nb)
	}

	// Control: an honest feed, with comments, parses to the same result with and without a limit.
	var sb strings.Builder
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&sb, "192.0.2.%d # c\n2001:db8::%x\n; x\njunk\n", i%250, i)
	}
	sb.WriteString("198.51.100.1") // no final newline
	a, ab := parseFeed([]byte(sb.String()))
	b, bb := parseFeedLimit([]byte(sb.String()), maxE)
	if ab != bb || strings.Join(a, ",") != strings.Join(b, ",") || len(a) != 2001 || ab != 1000 {
		t.Errorf("honest feed: %d/%d lines, %d/%d bad", len(a), len(b), ab, bb)
	}
}

// A feed fetched and refused (here, over max-entries) is not downloaded again every minute: the
// retry waits the refresh interval and asks only for a body that changed, under the same settings.
// A feed that failed to fetch is retried after a minute. Control for both: a feed that is accepted.
func TestRefusedFeedIsNotFetchedEveryMinute(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	set := func(r schema.Row, k string, v any) schema.Row {
		n, err := reg.Object(fwschema.AliasPath).Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatal(k, err)
		}
		return r.With(k, n)
	}
	for _, tc := range []struct {
		name, body string
	}{
		{"IPv4", "192.0.2.1\n192.0.2.2\n192.0.2.3\n"},
		{"IPv6", "2001:db8::1\n2001:db8::2\n2001:db8::3\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests, conditional int
			mode := "big"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				requests++
				if mode == "fail" {
					http.Error(w, "no", http.StatusInternalServerError)
					return
				}
				if q.Header.Get("If-None-Match") == `"v1"` {
					conditional++
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.Header().Set("ETag", `"v1"`)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			dir, err := store.OpenDir(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			a, err := newAliases(Options{Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, dir)
			if err != nil {
				t.Fatal(err)
			}
			row := schema.NewRow("f", "")
			row = set(row, "name", "f")
			row = set(row, "type", "url-refresh")
			row = set(row, "url", srv.URL)
			row = set(row, "allow-http", true)
			row = set(row, "max-entries", 2) // the body holds three
			a.mu.Lock()
			f := &feed{URL: srv.URL}
			a.feeds["f"] = f
			a.mu.Unlock()
			fetch := func() {
				f.busy = true
				a.fetchFeed(context.Background(), row, f, func() {})
			}
			fetch()
			if requests != 1 || f.LastError == "" || f.HaveData {
				t.Fatalf("first fetch: %d requests, error %q, data %v", requests, f.LastError, f.HaveData)
			}
			if want := now.Add(time.Duration(mustDur(t, fwschema.Get(&fwschema.Alias, row, "refresh-interval").Str()))); !f.NextFetch.Equal(want) {
				t.Errorf("a refused body is retried at %v, want the refresh interval, %v", f.NextFetch, want)
			}
			now = f.NextFetch
			fetch()
			if conditional != 1 || requests != 2 {
				t.Errorf("second fetch: %d requests, %d conditional; want the body asked for only if changed", requests, conditional)
			}
			if f.LastError == "" || a.alerts["alias-feed-failed:f"] == "" {
				t.Errorf("a 304 for a refused body cleared the failure: %q", f.LastError)
			}
			// A setting that decides the refusal changed: the body is fetched whole again, and passes.
			row = set(row, "max-entries", 10)
			now = f.NextFetch
			fetch()
			if !f.HaveData || f.LastError != "" || requests != 3 || f.RefusedKey != "" {
				t.Errorf("after raising max-entries: data %v, error %q, %d requests", f.HaveData, f.LastError, requests)
			}
			// Control: a feed that fails to fetch is retried in a minute.
			mode = "fail"
			now = f.NextFetch
			fetch()
			if want := now.Add(time.Minute); !f.NextFetch.Equal(want) {
				t.Errorf("a failed fetch is retried at %v, want %v", f.NextFetch, want)
			}
			if !f.HaveData {
				t.Error("the last good data went")
			}
		})
	}
}

func mustDur(t *testing.T, s string) int64 {
	d, err := schema.ParseDuration(s)
	if err != nil {
		t.Fatal(err)
	}
	return int64(d)
}

// What a commit removes from the aliases is kept until the commit is final : a feed's data when
// its alias goes or its URL changes, and a dynamic alias's entries. A confirm that lapses brings the alias
// back with its data; once settled, an alias of the same name starts empty. IPv4 and IPv6 entries.
func TestRemovedAliasDataIsKeptUntilSettled(t *testing.T) {
	url := "http://127.0.0.1:1/feed" // nothing answers, so a fetch can only fail
	cfg := func(rows ...map[string]any) *schema.Config {
		return effectiveOf(t, map[string][]map[string]any{fwschema.AliasPath: rows}).Config
	}
	feedAlias := map[string]any{"name": "list", "type": "url-refresh", "url": url, "allow-http": true}
	hostAlias := map[string]any{"name": "blocked", "type": "host"}
	open := func() (*Aliases, string) {
		root := t.TempDir()
		dir, err := store.OpenDir(root)
		if err != nil {
			t.Fatal(err)
		}
		a, err := newAliases(Options{Now: time.Now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, dir)
		if err != nil {
			t.Fatal(err)
		}
		lines := []string{"192.0.2.0/24", "2001:db8::/32"}
		v4, v6 := splitRanges(lines)
		a.feeds["list"] = &feed{URL: url, Lines: lines, HaveData: true, V4: v4, V6: v6, NextFetch: time.Now().Add(time.Hour)}
		if err := dir.Save("feed-list.json", a.feeds["list"]); err != nil {
			t.Fatal(err)
		}
		a.AddDynamic("blocked", "192.0.2.9", "trigger:x", 0)
		a.AddDynamic("blocked", "2001:db8::9", "trigger:x", 0)
		return a, root
	}
	have := func(a *Aliases) (data bool, dyn int) {
		f, _ := a.Feed("list")
		return f.HaveData, len(a.Dynamic("blocked"))
	}
	ctx := context.Background()

	// The commit removes both aliases, and a confirm lapses: both are back with what they had.
	a, root := open()
	a.Refresh(ctx, cfg(), func() {})
	if f, ok := a.Feed("list"); ok && f.HaveData {
		t.Error("the removed alias's feed is still in use")
	}
	if _, err := os.Stat(filepath.Join(root, "feed-list.json")); err != nil {
		t.Errorf("the feed's file went with the removal, before the commit was final: %v", err)
	}
	a.Refresh(ctx, cfg(feedAlias, hostAlias), func() {}) // the revert
	if data, dyn := have(a); !data || dyn != 2 {
		t.Errorf("after a lapsed confirm: feed data %v, %d dynamic entries; want the data and both entries", data, dyn)
	}

	// The commit is final: the data goes, and an alias of the same name starts empty.
	a, root = open()
	a.Refresh(ctx, cfg(), func() {})
	if !a.Settle(cfg()) {
		t.Error("Settle says nothing went")
	}
	if _, err := os.Stat(filepath.Join(root, "feed-list.json")); err == nil {
		t.Error("the feed's file stays after the removal is final")
	}
	if n := len(a.Dynamic("blocked")); n != 0 {
		t.Errorf("%d dynamic entries outlive their alias", n)
	}
	a.Refresh(ctx, cfg(feedAlias, hostAlias), func() {})
	if data, dyn := have(a); data || dyn != 0 {
		t.Errorf("a new alias of the same name starts with feed data %v and %d dynamic entries", data, dyn)
	}

	// A Settle that comes before Refresh has seen the removal takes the feed all the same.
	a, root = open()
	a.Settle(cfg())
	if _, err := os.Stat(filepath.Join(root, "feed-list.json")); err == nil {
		t.Error("a settled removal left the feed's file when Refresh had not yet seen it")
	}

	// A changed URL is the same: kept until settled, and back with a revert.
	a, _ = open()
	moved := map[string]any{"name": "list", "type": "url-refresh", "url": "http://127.0.0.1:2/feed", "allow-http": true}
	a.Refresh(ctx, cfg(moved, hostAlias), func() {})
	a.Refresh(ctx, cfg(feedAlias, hostAlias), func() {})
	if data, _ := have(a); !data {
		t.Error("a revert to the old URL didn't bring its data back")
	}

	// Control: aliases that stay (the same rows, as a running config keeps them) keep everything through a
	// Settle. An alias made again under its name is another row: TestADynamicEntryBelongsToItsAliasRowNotItsName.
	a, _ = open()
	stay := cfg(feedAlias, hostAlias)
	a.Refresh(ctx, stay, func() {})
	a.Settle(stay)
	if data, dyn := have(a); !data || dyn != 2 {
		t.Errorf("aliases that stayed lost data in a Settle: %v %d", data, dyn)
	}
}
