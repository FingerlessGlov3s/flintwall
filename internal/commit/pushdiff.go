package commit

import (
	"bytes"
	"encoding/json"
	"slices"
)

// The status push's patch (A-4731): what changed between two answers of one REST read, so a page that holds the
// first can make the second. An answer is a JSON document; the patch is
//
//	{"set": {key: value, ...}, "del": [key, ...], "rows": {"put": [row, ...], "del": [id, ...], "order": [id, ...]}}
//
// "set" and "del" are the document's own top-level keys. "rows" is there when both answers are objects with a
// "rows" list whose every item is an object with a string "id" (or, with none, a string "name", as the interface
// view's rows have), unique in the list, as every list and status answer of the API is: "put" holds each row that is new or whose value changed, whole, in the new answer's order;
// "del" the ids that went; and "order" every id in the new order, sent only when the old order less the deleted
// rows, followed by the new rows in the order "put" gives them, is not the new order. A patch applied to the old
// answer gives a document equal to the new one, value for value (TestPushPatchMakesTheNewAnswer).

// pushDoc is a parsed answer. Numbers are kept as written (json.Number), so a counter past 2^53 is not rounded.
type pushDoc = any

func parsePushDoc(b []byte) (pushDoc, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// canon is a value's JSON with object keys sorted: two values are equal when their canons are.
func canon(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// rowKey is a row's key in a patch: its id, or, for a view whose rows have none (the interface view), its name.
func rowKey(m map[string]any) (string, bool) {
	if id, ok := m["id"].(string); ok {
		return id, true
	}
	n, ok := m["name"].(string)
	return n, ok
}

// rowsOf gives a list's rows by id, and their ids in order, when it is a list of objects each with a string id
// that no other has; ok is false otherwise.
func rowsOf(v any) (byID map[string]map[string]any, ids []string, ok bool) {
	list, isList := v.([]any)
	if !isList {
		return nil, nil, false
	}
	byID = make(map[string]map[string]any, len(list))
	ids = make([]string, 0, len(list))
	for _, it := range list {
		m, isMap := it.(map[string]any)
		if !isMap {
			return nil, nil, false
		}
		id, isStr := rowKey(m)
		if !isStr {
			return nil, nil, false
		}
		if _, dup := byID[id]; dup {
			return nil, nil, false
		}
		byID[id] = m
		ids = append(ids, id)
	}
	return byID, ids, true
}

// pushDiff is the patch that makes cur from prev. full is true when there is no patch to give (either is not an
// object): the page is sent the whole answer. changed is false when the answers are equal.
func pushDiff(prev, cur pushDoc) (patch map[string]any, changed, full bool) {
	pm, ok1 := prev.(map[string]any)
	cm, ok2 := cur.(map[string]any)
	if !ok1 || !ok2 {
		return nil, !bytes.Equal(canon(prev), canon(cur)), true
	}
	set := map[string]any{}
	var del []string
	var rows map[string]any
	for k, cv := range cm {
		pv, had := pm[k]
		if k == "rows" && had {
			if r, rowsChanged, ok := rowsDiff(pv, cv); ok {
				if rowsChanged {
					rows = r
				}
				continue
			}
		}
		if !had || !bytes.Equal(canon(pv), canon(cv)) {
			set[k] = cv
		}
	}
	for k := range pm {
		if _, still := cm[k]; !still {
			del = append(del, k)
		}
	}
	if len(set) == 0 && len(del) == 0 && rows == nil {
		return nil, false, false
	}
	patch = map[string]any{}
	if len(set) > 0 {
		patch["set"] = set
	}
	if len(del) > 0 {
		slices.Sort(del)
		patch["del"] = del
	}
	if rows != nil {
		patch["rows"] = rows
	}
	return patch, true, false
}

// rowsDiff is the "rows" part of a patch; ok is false when either list is not one of rows by id.
func rowsDiff(prev, cur any) (out map[string]any, changed, ok bool) {
	pRows, pIDs, ok1 := rowsOf(prev)
	cRows, cIDs, ok2 := rowsOf(cur)
	if !ok1 || !ok2 {
		return nil, false, false
	}
	var put []any
	var added []string
	for _, id := range cIDs {
		pr, had := pRows[id]
		if !had {
			added = append(added, id)
			put = append(put, cRows[id])
			continue
		}
		if !bytes.Equal(canon(pr), canon(cRows[id])) {
			put = append(put, cRows[id])
		}
	}
	var gone []string
	for _, id := range pIDs {
		if _, still := cRows[id]; !still {
			gone = append(gone, id)
		}
	}
	// The order the page makes without being told: the old rows that stay, then the new in the answer's order.
	implied := make([]string, 0, len(cIDs))
	for _, id := range pIDs {
		if _, still := cRows[id]; still {
			implied = append(implied, id)
		}
	}
	implied = append(implied, added...)
	reorder := !slices.Equal(implied, cIDs)
	if len(put) == 0 && len(gone) == 0 && !reorder {
		return nil, false, true
	}
	out = map[string]any{}
	if len(put) > 0 {
		out["put"] = put
	}
	if len(gone) > 0 {
		out["del"] = gone
	}
	if reorder {
		out["order"] = cIDs
	}
	return out, true, true
}

// applyPushPatch makes the new answer from the old and a patch, as the page does (ui/src/api/push.ts). The core
// does not use it; the tests hold the two to each other.
func applyPushPatch(prev pushDoc, patch map[string]any) pushDoc {
	pm, _ := prev.(map[string]any)
	out := make(map[string]any, len(pm))
	for k, v := range pm {
		out[k] = v
	}
	if set, ok := patch["set"].(map[string]any); ok {
		for k, v := range set {
			out[k] = v
		}
	}
	if del, ok := patch["del"].([]string); ok {
		for _, k := range del {
			delete(out, k)
		}
	}
	if del, ok := patch["del"].([]any); ok {
		for _, k := range del {
			delete(out, k.(string))
		}
	}
	rp, ok := patch["rows"].(map[string]any)
	if !ok {
		return out
	}
	byID, ids, _ := rowsOf(out["rows"])
	strs := func(v any) []string {
		switch x := v.(type) {
		case []string:
			return x
		case []any:
			s := make([]string, len(x))
			for i := range x {
				s[i] = x[i].(string)
			}
			return s
		}
		return nil
	}
	gone := map[string]bool{}
	for _, id := range strs(rp["del"]) {
		gone[id] = true
		delete(byID, id)
	}
	var order []string
	for _, id := range ids {
		if !gone[id] {
			order = append(order, id)
		}
	}
	put, _ := rp["put"].([]any)
	for _, r := range put {
		m := r.(map[string]any)
		id, _ := rowKey(m)
		if _, had := byID[id]; !had {
			order = append(order, id)
		}
		byID[id] = m
	}
	if o := strs(rp["order"]); o != nil {
		order = o
	}
	list := make([]any, 0, len(order))
	for _, id := range order {
		list = append(list, byID[id])
	}
	out["rows"] = list
	return out
}
