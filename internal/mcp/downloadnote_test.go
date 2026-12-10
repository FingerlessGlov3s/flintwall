package mcp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func jsonReply(body string) reply {
	return reply{status: http.StatusOK, ctype: "application/json", body: []byte(body)}
}

// An answer that points at a download (the shape an action with a file result gives, and a finished job's
// result holding it) says in words that the file can't be fetched over MCP and where it can be, and does not
// hand over the ticket's link. Controls: an action's plain answer is left exactly as it was, and so is a
// "file" field that is not a download ticket.
func TestAnAnswerWithADownloadSaysItCannotBeFetchedOverMCP(t *testing.T) {
	ticket := `{"name":"leases.csv","size":120,"sha256":"ab","content-type":"text/csv","href":"/rest/download/TICKET","expires":"2026-12-09T10:00:00Z"}`
	for name, body := range map[string]string{
		"an action's answer":   `{"file":` + ticket + `}`,
		"a job's result":       `{"id":"j1","state":"done","result":{"file":` + ticket + `}}`,
		"an answer with a row": `{"file":` + ticket + `,"count":3}`,
	} {
		r := result(jsonReply(body))
		m, _ := r.Structured.(map[string]any)
		note, _ := m["note"].(string)
		for _, w := range []string{"leases.csv", "can't be fetched over MCP", "web UI", "CLI"} {
			if !strings.Contains(note, w) {
				t.Errorf("%s: the note does not say %q: %q", name, w, note)
			}
		}
		if strings.Contains(note, "/rest/") || strings.Contains(note, "TICKET") {
			t.Errorf("%s: the note carries the ticket: %q", name, note)
		}
		if strings.Contains(string(dlJSON(t, m)), "TICKET") {
			t.Errorf("%s: the answer still carries the ticket's link: %v", name, m)
		}
		if holder := asMap(m["result"]); holder != nil {
			if asMap(holder["file"])["name"] != "leases.csv" {
				t.Errorf("%s: the file's name was lost: %v", name, m)
			}
		} else if asMap(m["file"])["sha256"] != "ab" {
			t.Errorf("%s: the file's hash was lost: %v", name, m)
		}
	}
	for name, body := range map[string]string{
		"a plain action answer":                `{"purged":["a"],"kept":[]}`,
		"a file that is not a download ticket": `{"file":{"name":"x","href":"/elsewhere/1"}}`,
		"a job with a plain result":            `{"id":"j1","state":"done","result":{"ok":true}}`,
	} {
		r := result(jsonReply(body))
		m, _ := r.Structured.(map[string]any)
		if _, has := m["note"]; has {
			t.Errorf("%s: a note was added: %v", name, m)
		}
		if strings.Contains(string(dlJSON(t, m)), "href") != strings.Contains(body, "href") {
			t.Errorf("%s: the answer changed: %v", name, m)
		}
	}
}

func dlJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
