package commit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"testing"
)

// A patch applied to the old answer makes the new one, value for value, over random lists of rows (rows added,
// removed, changed, moved, the top-level keys set and removed). Control: a patch with one changed row left out does
// not make the new answer, so the comparison can fail.
func TestPushPatchMakesTheNewAnswer(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	mk := func(n int) map[string]any {
		rows := []any{}
		perm := rnd.Perm(n + 3)
		for _, i := range perm[:n] {
			rows = append(rows, map[string]any{"id": fmt.Sprint("r", i), "status": map[string]any{"packets": json.Number(fmt.Sprint(rnd.Intn(4))), "running": rnd.Intn(2) == 0}})
		}
		doc := map[string]any{"rows": rows}
		if rnd.Intn(2) == 0 {
			doc["total"] = json.Number(fmt.Sprint(n))
		}
		if rnd.Intn(3) == 0 {
			doc["more"] = true
		}
		return doc
	}
	norm := func(v any) []byte {
		// Through JSON and back, so []string and []any compare as the page sees them.
		b, _ := json.Marshal(v)
		d, _ := parsePushDoc(b)
		return canon(d)
	}
	patched, controlled := 0, false
	for i := 0; i < 2000; i++ {
		prev, cur := mk(rnd.Intn(6)), mk(rnd.Intn(6))
		patch, changed, full := pushDiff(prev, cur)
		if full {
			t.Fatalf("objects gave no patch: %v %v", prev, cur)
		}
		if !changed {
			if !bytes.Equal(norm(prev), norm(cur)) {
				t.Fatalf("said unchanged but differ:\n%s\n%s", norm(prev), norm(cur))
			}
			continue
		}
		// The patch goes over the wire as JSON.
		pb, _ := json.Marshal(patch)
		var wire map[string]any
		json.Unmarshal(pb, &wire)
		got := applyPushPatch(prev, wire)
		if !bytes.Equal(norm(got), norm(cur)) {
			t.Fatalf("patch %s on\n%s\ngave\n%s\nwant\n%s", pb, norm(prev), norm(got), norm(cur))
		}
		patched++
		// Control: drop a put row; the result must differ.
		if rp, ok := wire["rows"].(map[string]any); ok && !controlled {
			if put, ok := rp["put"].([]any); ok && len(put) > 0 {
				rp["put"] = put[1:]
				if bad := applyPushPatch(prev, wire); bytes.Equal(norm(bad), norm(cur)) {
					t.Fatal("control: a patch missing a changed row still made the new answer")
				}
				controlled = true
			}
		}
	}
	if patched < 500 || !controlled {
		t.Fatalf("too few cases: %d patched, control run %v", patched, controlled)
	}
}

// Equal answers give no patch; a number past 2^53 is kept exactly; a list of rows with a repeated id or no id is
// sent whole under "set", not as rows.
func TestPushDiffEdges(t *testing.T) {
	a, _ := parsePushDoc([]byte(`{"rows":[{"id":"a","bytes":9007199254740993}]}`))
	b, _ := parsePushDoc([]byte(`{"rows":[{"id":"a","bytes":9007199254740993}]}`))
	if _, changed, _ := pushDiff(a, b); changed {
		t.Error("equal answers gave a patch")
	}
	c, _ := parsePushDoc([]byte(`{"rows":[{"id":"a","bytes":9007199254740994}]}`))
	p, changed, _ := pushDiff(a, c)
	if !changed {
		t.Fatal("a change of one past 2^53 was not seen")
	}
	if pb, _ := json.Marshal(p); !bytes.Contains(pb, []byte("9007199254740994")) {
		t.Errorf("the number was not kept exactly: %s", pb)
	}
	d, _ := parsePushDoc([]byte(`{"rows":[{"id":"a"},{"id":"a","x":1}]}`))
	e, _ := parsePushDoc([]byte(`{"rows":[{"id":"a"}]}`))
	p, _, _ = pushDiff(d, e)
	if _, ok := p["set"].(map[string]any)["rows"]; !ok {
		t.Errorf("repeated ids: want the rows set whole, got %v", p)
	}
	// A view's rows with no id are keyed by their name: one changed row is one put.
	f, _ := parsePushDoc([]byte(`{"rows":[{"name":"eth0","rx":1},{"name":"eth1","rx":2}]}`))
	g, _ := parsePushDoc([]byte(`{"rows":[{"name":"eth0","rx":1},{"name":"eth1","rx":3}]}`))
	p, _, _ = pushDiff(f, g)
	if put, _ := p["rows"].(map[string]any)["put"].([]any); len(put) != 1 {
		t.Errorf("name-keyed rows: want one row put, got %v", p)
	}
	// A status answer that is not an object (a list): sent whole.
	if _, changed, full := pushDiff([]any{json.Number("1")}, []any{json.Number("2")}); !changed || !full {
		t.Error("a list answer should be sent whole")
	}
}
