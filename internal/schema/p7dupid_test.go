package schema

import "testing"

// A document with one row id twice in a path is refused, naming the path and id; the same
// document with two ids is read.
func TestDecodeConfigRefusesARepeatedRowID(t *testing.T) {
	reg, err := NewRegistry([]*Object{
		{Path: "/c", Title: "C", Help: "Collection.", Kind: Collection, Fields: []Field{{Name: "n", Type: String(64), Help: "N."}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	two := `{"schema-version":1,"objects":{"/c":[{"id":"01J00000000000000000000001","fields":{"n":"x"}},{"id":"01J00000000000000000000002","fields":{"n":"y"}}]}}`
	if _, ps, err := DecodeConfigBody(reg, []byte(two)); err != nil || len(Errors(ps)) != 0 {
		t.Fatalf("control: %v %+v", err, ps)
	}
	dup := `{"schema-version":1,"objects":{"/c":[{"id":"01J00000000000000000000001","fields":{"n":"x"}},{"id":"01J00000000000000000000001","fields":{"n":"y"}}]}}`
	_, ps, err := DecodeConfigBody(reg, []byte(dup))
	if err != nil || len(ps) != 1 || ps[0].Rule != "duplicate-id" || ps[0].Path != "/c" || ps[0].ID != "01J00000000000000000000001" {
		t.Errorf("a repeated id: %v %+v", err, ps)
	}
}
