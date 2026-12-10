package docgen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Example ids. A page shows these where a real request has an id the box made. The test that runs
// every example binds each to the id the real box returned (bind), so a request is sent with the
// real one and a reply is compared with the constant.
const (
	exCand  = "01JD3G5T8W4Q2N7V6B9ZXC1HMK"
	exCand2 = "01JD3G7P2H5X9R4M0E6WQNA8VC"
	exRow   = "01JD3G6A1R5M8X0P4C2KWYE7FH"
	exRow6  = "01JD3G6N9S3T7B1Y5D8ZGQV2XJ"
	exRow2  = "01JD3G8C4E6K0M2P7R9TWXH5BN"
	exSess  = "01JD3G9D7F2L4N6Q8S0VXZ3CJM"
)

// exampleIDs is the placeholder of each variable a step may bind or use, as {name} in a path, a
// header or a body.
var exampleIDs = map[string]string{"cand": exCand, "cand2": exCand2, "row": exRow, "row6": exRow6, "row2": exRow2, "sess": exSess}

// step is one request of a worked example, and what the box answers. The page shows the request as
// a curl command and the reply as an abridged JSON body; the test runs the same step against the real
// handler and checks that what the page shows is in the real reply (see matchReply).
type step struct {
	Name   string            // how a page asks for this step
	Note   string            // a heading for the step, in a walk-through
	Hidden bool              // set-up the test runs and the page does not show
	Method string            //
	Path   string            // with {cand}, {row} and so on for ids the box made
	Cand   string            // the variable naming the candidate to send in X-Flintwall-Candidate
	Header map[string]string // other headers
	Body   string            // the JSON body as shown
	Status int               // the HTTP status the box answers with
	Resp   string            // the reply as shown: JSON, abridged. Empty shows no body
	Text   bool              // the reply is plain text, shown as it is and matched as a substring
	Bind   map[string]string // variable to the field of the JSON reply that holds its value
	Aside  string            // a sentence shown after the reply
}

func fill(s string, ids map[string]string) string {
	for k, v := range ids {
		s = strings.ReplaceAll(s, "{"+k+"}", v)
	}
	return s
}

// curlText is the curl command of a step, as the page shows it. Variables are shell variables the
// walk-through sets: $FW is the box's base URL and $TOKEN a token.
func (s step) curlText() string {
	var parts []string
	parts = append(parts, "curl -sS --cacert flintwall-ca.pem")
	if s.Method != "GET" {
		parts[0] += " -X " + s.Method
	}
	var lines []string
	lines = append(lines, parts[0])
	path := fill(s.Path, exampleIDs)
	lines = append(lines, fmt.Sprintf("  %q", "$FW"+path))
	lines = append(lines, `  -H "Authorization: Bearer $TOKEN"`)
	if s.Cand != "" {
		lines = append(lines, `  -H "X-Flintwall-Candidate: `+exampleIDs[s.Cand]+`"`)
	}
	for _, k := range sortedHeaderKeys(s.Header) {
		lines = append(lines, fmt.Sprintf("  -H %q", k+": "+fill(s.Header[k], exampleIDs)))
	}
	if s.Body != "" {
		lines = append(lines, `  -H "Content-Type: application/json"`)
		lines = append(lines, "  -d "+shellQuote(fill(prettyBody(s.Body), exampleIDs)))
	}
	// The curl line and the URL read better when the URL is not quoted with %q's escapes: a path has
	// no characters that need them, but $FW must stay expandable, so a double-quoted URL is kept.
	return strings.Join(lines, " \\\n")
}

func sortedHeaderKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// compactJSON writes JSON on one line with a space after each colon and comma, as a person types it.
func compactJSON(s string) string {
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(s)); err != nil {
		return s
	}
	var out strings.Builder
	in := false
	raw := b.String()
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		out.WriteByte(c)
		switch {
		case c == '\\' && in:
			i++
			if i < len(raw) {
				out.WriteByte(raw[i])
			}
		case c == '"':
			in = !in
		case !in && (c == ':' || c == ','):
			out.WriteByte(' ')
		}
	}
	return out.String()
}

// statusLine is the status as a reader knows it: 201 Created.
func statusLine(code int) string { return fmt.Sprintf("%d %s", code, http.StatusText(code)) }

// prettyBody writes a JSON object with one top-level field to a line, keeping the order the page was
// written in, so a curl command's body reads as the body it is. It changes only white space.
func prettyBody(s string) string {
	dec := json.NewDecoder(strings.NewReader(s))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return compactJSON(s)
	}
	var lines []string
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return compactJSON(s)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return compactJSON(s)
		}
		lines = append(lines, fmt.Sprintf("  %q: %s", k, compactJSON(string(v))))
	}
	if len(lines) == 0 {
		return "{}"
	}
	return "{\n" + strings.Join(lines, ",\n") + "\n}"
}
