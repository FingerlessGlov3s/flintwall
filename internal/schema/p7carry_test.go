package schema

import (
	"encoding/json"
	"testing"
)

// The rows of a path under a carried prefix are read as they are, kept in the stored form, and
// not lost across a read and a write. Controls: the same document without the carry is E-UNKNOWN, a path
// outside the prefix is still E-UNKNOWN, and a prefix is not a string prefix of another name.
func TestCarriedRowsAreKeptAsTheyAre(t *testing.T) {
	doc := `{"schema-version":2,"objects":{"/addon/broken/thing":[{"id":"01J00000000000000000000001","fields":{"a":"x","n":3,"l":["p","q"],"o":{"k":true}}}],"/addon/broken":[{"id":"singleton","fields":{"note":"hi"}}]}}`
	mk := func(carry ...string) *Registry {
		reg, err := NewRegistry(nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range carry {
			reg.Carry(c)
		}
		return reg
	}
	if _, ps, err := DecodeConfig(mk(), []byte(doc)); err != nil || len(Errors(ps)) != 2 {
		t.Fatalf("control: without the carry: %v %+v", err, ps)
	}
	if _, ps, err := DecodeConfig(mk("/addon/brok"), []byte(doc)); err != nil || len(Errors(ps)) != 2 {
		t.Errorf("control: a prefix of another name carries: %v %+v", err, ps)
	}
	reg := mk("/addon/broken")
	cfg, ps, err := DecodeConfig(reg, []byte(doc))
	if err != nil || len(ps) != 0 {
		t.Fatalf("with the carry: %v %+v", err, ps)
	}
	if got := len(cfg.Rows("/addon/broken/thing")); got != 1 {
		t.Fatalf("%d rows carried", got)
	}
	// Written out and read again: the same rows, and the same stored form the second time.
	first, err := Encode(cfg.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	cfg2, ps, err := DecodeConfig(reg, first)
	if err != nil || len(ps) != 0 || !cfg.Equal(cfg2) {
		t.Fatalf("read back: %v %+v equal=%v", err, ps, cfg.Equal(cfg2))
	}
	second, _ := Encode(cfg2.Snapshot())
	if string(first) != string(second) {
		t.Errorf("the stored form moved:\n%s\n%s", first, second)
	}
	var back struct {
		Objects map[string][]struct {
			Fields map[string]json.RawMessage `json:"fields"`
		} `json:"objects"`
	}
	json.Unmarshal(first, &back)
	if string(back.Objects["/addon/broken/thing"][0].Fields["n"]) != "3" || string(back.Objects["/addon/broken/thing"][0].Fields["a"]) != `"x"` {
		t.Errorf("a value changed: %s", first)
	}
	// A path the core has as an object is never carried.
	reg2, _ := NewRegistry([]*Object{{Path: "/addon/broken/thing", Title: "T", Help: "H.", Kind: Collection, Fields: []Field{{Name: "a", Type: String(8), Help: "A."}}}})
	reg2.Carry("/addon/broken")
	if reg2.Carried("/addon/broken/thing") {
		t.Error("an object's path is carried")
	}
}
