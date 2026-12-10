package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

// refusedMessage is what every refused credential, a token or a missing login, is told.
const refusedMessage = "log in first"

// problemDoc is RFC 9457 problem JSON, extended with the path, field and rule, and
// with every problem when there's more than one.
type problemDoc struct {
	Type     string           `json:"type"`
	Title    string           `json:"title"`
	Status   int              `json:"status"`
	Detail   string           `json:"detail"`
	Path     string           `json:"path,omitempty"`
	Field    string           `json:"field,omitempty"`
	Rule     string           `json:"rule,omitempty"`
	Problems []schema.Problem `json:"problems"`
}

func writeProblem(w http.ResponseWriter, status int, ps ...schema.Problem) {
	data, err := problemJSON(status, ps...)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	if status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
		// A 401 names how to authenticate, as /mcp's does: a client sends a bearer token.
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	if status == http.StatusTooManyRequests && w.Header().Get("Retry-After") == "" {
		// Every refusal for being over a limit says when to ask again, so a page does not guess.
		w.Header().Set("Retry-After", retryAfterSeconds)
	}
	w.WriteHeader(status)
	w.Write(data)
}

// retryAfterSeconds is what a 429 from the core says to wait: the limits behind it (jobs, sockets, a log read's
// share, candidates) ease in seconds, not minutes.
const retryAfterSeconds = "5"

// problemJSON is the problem document for a status.
func problemJSON(status int, ps ...schema.Problem) ([]byte, error) {
	if len(ps) == 0 {
		ps = []schema.Problem{{Severity: schema.SevError, Code: "E-INTERNAL", Rule: "internal", Message: http.StatusText(status)}}
	}
	first := ps[0]
	doc := problemDoc{Type: "urn:flintwall:problem:" + first.Code, Title: http.StatusText(status), Status: status,
		Detail: first.Error(), Path: first.Path, Field: first.Field, Rule: first.Rule, Problems: ps}
	return schema.Encode(doc)
}

// writeErr maps an engine error to a response. Anything unexpected is logged here and
// shown only as "internal error", so a message from deep down can't leak.
func (s *Server) writeErr(w http.ResponseWriter, err error) {
	status, ps := s.errProblems(err)
	writeProblem(w, status, ps...)
}

// errProblems is an engine error's status and problems.
func (s *Server) errProblems(err error) (int, []schema.Problem) {
	var ce *commit.Error
	if errors.As(err, &ce) {
		status := http.StatusBadRequest
		switch ce.Kind {
		case commit.ErrNotFound:
			status = http.StatusNotFound
		case commit.ErrForbidden:
			status = http.StatusForbidden
		case commit.ErrConflict:
			status = http.StatusConflict
		case commit.ErrFailure:
			status = http.StatusInternalServerError
		case commit.ErrRateLimited:
			status = http.StatusTooManyRequests
		case commit.ErrUnavailable:
			status = http.StatusServiceUnavailable
		}
		return status, ce.Problems
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return http.StatusServiceUnavailable, []schema.Problem{{Severity: schema.SevError, Code: "E-CANCELLED", Rule: "cancelled", Message: "the request was cancelled"}}
	}
	s.log.Error("request failed", "error", err)
	return http.StatusInternalServerError, []schema.Problem{{Severity: schema.SevError, Code: "E-INTERNAL", Rule: "internal", Message: "internal error"}}
}

// readObject reads a JSON object from the body. Repeats and trailing data are errors.
// An empty body is an empty object.
func readObject(r *http.Request) (map[string]any, *schema.Problem) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, &schema.Problem{Severity: schema.SevError, Code: "E-BODY-2", Rule: "body-size", Message: "the request body is more than 16 MiB: send a file in chunks"}
		}
		return nil, &schema.Problem{Severity: schema.SevError, Code: "E-BODY", Rule: "body", Message: "the request body can't be read"}
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return map[string]any{}, nil
	}
	m, err := schema.DecodeStrictObject(data)
	if err != nil {
		return nil, &schema.Problem{Severity: schema.SevError, Code: "E-BODY", Rule: "json", Message: "invalid JSON: " + err.Error()}
	}
	return m, nil
}

// readStruct reads a control request. Unknown keys are errors here as well as in
// config: a misspelt acknowledge must not read as no acknowledge (R-06).
func readStruct(w http.ResponseWriter, r *http.Request, v any) bool {
	m, p := readObject(r)
	if p != nil {
		writeProblem(w, bodyStatus(p), *p)
		return false
	}
	data, err := json.Marshal(m)
	if err == nil {
		dec := json.NewDecoder(strings.NewReader(string(data)))
		dec.DisallowUnknownFields()
		err = dec.Decode(v)
	}
	if err != nil {
		// The decoder's messages name a field and a type, not a value.
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-UNKNOWN", Rule: "unknown-field", Path: r.URL.Path, Message: err.Error()})
		return false
	}
	return true
}

// bodyStatus is the status for a refused body: 413 for one that is too big, 400 for any other.
func bodyStatus(p *schema.Problem) int {
	if p.Code == "E-BODY-2" {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}
