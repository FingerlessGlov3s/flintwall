package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// serve answers a view in pages of three rows, as the core does over 1,000 rows, keyed by the cursor.
func pagedServer(t *testing.T, total int, brokenCursor bool) (*Client, *int) {
	t.Helper()
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		from := 0
		if a := r.URL.Query().Get("after"); a != "" {
			fmt.Sscanf(a, "c%d", &from)
		}
		end := from + 3
		more := end < total
		if end > total {
			end = total
		}
		rows := []map[string]any{}
		for i := from; i < end; i++ {
			rows = append(rows, map[string]any{"id": fmt.Sprintf("r%d", i)})
		}
		doc := map[string]any{"rows": rows}
		if more {
			doc["more"], doc["next"] = true, fmt.Sprintf("c%d", end)
			if brokenCursor {
				doc["next"] = r.URL.Query().Get("after")
				if doc["next"] == "" {
					doc["next"] = "c0"
				}
			}
		}
		json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(ts.Close)
	c := &Client{HTTP: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	}}}}
	return c, &calls
}

// A view the core cut into pages is read to its end, every row once and in order, and one that was not paged is read in one request.
func TestGetPagesFollowsNext(t *testing.T) {
	c, calls := pagedServer(t, 10, false)
	r, err := c.GetPages("/rest/firewall/connection?protocol=tcp", false)
	if err != nil || !r.OK() {
		t.Fatalf("%v %d", err, r.Status)
	}
	var doc struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(r.Body, &doc); err != nil || len(doc.Rows) != 10 {
		t.Fatalf("%d rows: %v %s", len(doc.Rows), err, r.Body)
	}
	for i, row := range doc.Rows {
		if row["id"] != fmt.Sprintf("r%d", i) {
			t.Errorf("row %d is %v", i, row)
		}
	}
	if *calls != 4 {
		t.Errorf("%d requests for 10 rows in pages of 3", *calls)
	}
	// The control: a view that fits in one answer is one request.
	c, calls = pagedServer(t, 3, false)
	if r, err := c.GetPages("/rest/x", false); err != nil || *calls != 1 || !strings.Contains(string(r.Body), "r2") {
		t.Errorf("one page: %v %d %s", err, *calls, r.Body)
	}
	// A cursor that does not move is an error, not a loop.
	c, calls = pagedServer(t, 10, true)
	if _, err := c.GetPages("/rest/x", false); err == nil || *calls > 5 {
		t.Errorf("a stuck cursor: %v after %d requests", err, *calls)
	}
}
