package commit

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"time"

	"flintwall.org/flintwall/internal/fwhist"
	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
)

// The Firewall window's History (A-4721, A-4801 to A-4804): the core merges the connection log and the packet log
// into one list, a page at a time, here, where both views are read as the asker: the connection log's records by the
// firewall, the packet log's lines from logd with the asker's turn at its disk search (A-4280), and only what the
// asker may read of each. The page in the browser does no merging; it shows rows.

// historyRows answers /firewall/history: the page asked for, or for a caller that does not page (the CLI's print),
// the newest historyPrintRows.
func (e *Engine) historyRows(ctx context.Context, a Actor, query map[string]string) ([]map[string]any, error) {
	q, err := fwhist.QueryOf(query)
	if err != nil {
		return nil, refuseField(ErrInvalid, "E-FW-98", "argument", fwschema.HistoryPath, "", err.Error())
	}
	src := e.historySources(a)
	pr := recon.PageRequestFrom(ctx)
	pq := paging.Query{Limit: historyPrintRows, Sort: "time", Desc: true}
	if pr != nil {
		pq = pr.Query
		pq.Fields = nil
	}
	res, err := fwhist.Page(recon.WithoutPageRequest(ctx), src, q, pq)
	if err != nil {
		return nil, err
	}
	if pr != nil {
		res.Rows = paging.Fields(res.Rows, pr.Query, "id")
		pr.Result, pr.Done = res, true
		return nil, nil
	}
	return res.Rows, nil
}

// historyPrintRows is what a read that does not page is given: the newest this many.
const historyPrintRows = 1000

// historySources are the History's two reads, as a: the records when a may read the connection log, the lines when
// a may read the log. A source a may not read is not read at all; the window says it is left out, from the paths
// the asker's schema has.
func (e *Engine) historySources(a Actor) fwhist.Sources {
	src := fwhist.Sources{Now: e.now}
	stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
	src.Records = func(context.Context, time.Time, time.Time, int, map[string]string) ([]map[string]any, error) {
		return nil, nil
	}
	if a.CanRead(fwschema.LogPath) {
		src.Records = func(ctx context.Context, from, until time.Time, n int, f map[string]string) ([]map[string]any, error) {
			q := map[string]string{"newest": strconv.Itoa(n)}
			if !from.IsZero() {
				q["from"] = stamp(from)
			}
			if !until.IsZero() {
				q["until"] = stamp(until)
			}
			for k, v := range f {
				q[k] = v
			}
			rows, ok, err := e.graph.View(ctx, fwschema.LogPath, q)
			if err != nil || !ok {
				return nil, viewErr(fwschema.LogPath, err)
			}
			return rows, nil
		}
	}
	if a.CanRead(system.LogPath) {
		src.Lines = func(ctx context.Context, from, until time.Time, n int, f map[string]string) ([]fwhist.Line, error) {
			q := map[string]string{"topic": "firewall", "limit": strconv.Itoa(n)}
			if !from.IsZero() {
				q["since"] = stamp(from)
			}
			if !until.IsZero() {
				q["until"] = stamp(until)
			}
			// A line names its rule as the log's object; the other filters are applied to the lines here.
			if r := f["rule"]; r != "" {
				q["object"] = r
			}
			rows, ok, err := e.graph.View(ctx, system.LogPath, q)
			if err != nil || !ok {
				return nil, viewErr(system.LogPath, err)
			}
			lines := make([]fwhist.Line, 0, len(rows))
			for _, r := range rows {
				if l, ok := fwhist.LineOf(r); ok && fwhist.Keep(fwhist.LineRow(l), f) {
					lines = append(lines, l)
				}
			}
			// The newest n, whatever order the log answered in.
			sort.SliceStable(lines, func(i, j int) bool { return lines[i].Time.After(lines[j].Time) })
			if len(lines) > n {
				lines = lines[:n]
			}
			return lines, nil
		}
	}
	return src
}

// viewErr is a view the History reads failing, or not there, as the view's own read would say it.
func viewErr(path string, err error) error {
	if err != nil {
		return err
	}
	return recon.Unavailable("E-VIEW", "%s", fmt.Sprintf("%s can't be read on this box", path))
}
