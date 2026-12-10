package api

import (
	"net/http"

	"flintwall.org/flintwall/internal/codes"
	"flintwall.org/flintwall/internal/schema"
)

func init() { publicRoutes["codes"] = publicCodes }

// codeDoc is one code as GET /rest/codes lists it.
type codeDoc struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	Doc      string `json:"doc"`
	Object   string `json:"object,omitempty"`
}

// publicCodes answers GET /rest/codes: every error and warning code with what it says and where it is
// explained. Like /rest/schema it needs no identity, because it holds no state of the box.
func publicCodes(s *Server, w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) != 1 || r.Method != http.MethodGet {
		return false
	}
	out := make([]codeDoc, 0, len(codes.All))
	for _, c := range codes.Sorted() {
		v := codes.All[c]
		out = append(out, codeDoc{Code: c, Severity: v.Severity, Summary: v.Summary, Doc: v.Doc, Object: v.Object})
	}
	data, err := schema.Encode(out)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, schema.Problem{Severity: schema.SevError, Code: "E-INTERNAL", Rule: "encode", Message: "response can't be encoded"})
		return true
	}
	writeRaw(w, data)
	return true
}
