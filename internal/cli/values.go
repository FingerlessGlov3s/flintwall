package cli

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// valueText shows a value from a JSON reply as it's typed: yes and no, a list as its items.
func valueText(t TypeMeta, v any) string { return valueTextIn(t, v, modeDetail) }

// textMode is how a status value is written: for a detail view, for a table cell (grouped numbers,
// a time as an age), or plain, the number or instant as the core sent it, which where and sort
// compare.
type textMode int

const (
	modeDetail textMode = iota
	modeTable
	modePlain
)

// cellText is a value as a table cell shows it.
func cellText(t TypeMeta, v any) string { return valueTextIn(t, v, modeTable) }

// plainText is a value with no scaling or units, for comparing.
func plainText(t TypeMeta, v any) string { return valueTextIn(t, v, modePlain) }

// nowFunc is the clock a time shown as an age is read against.
var nowFunc = time.Now

func valueTextIn(t TypeMeta, v any, mode textMode) string {
	if mode != modePlain {
		if s, ok := statusKindText(t, v, mode); ok {
			return s
		}
	}
	switch x := v.(type) {
	case nil:
		return ""
	case bool:
		if x {
			return "yes"
		}
		return "no"
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case string:
		return x
	case []any:
		elem := TypeMeta{}
		if t.Elem != nil {
			elem = *t.Elem
		}
		parts := make([]string, len(x))
		for i, it := range x {
			parts[i] = schema.QuoteWord(valueTextIn(elem, it, mode), true)
		}
		return strings.Join(parts, ",")
	case map[string]any:
		if set, ok := x["is-set"].(bool); ok {
			if set {
				return "(set)"
			}
			return "(unset)"
		}
		data, _ := json.Marshal(x)
		return string(data)
	}
	return fmt.Sprint(v)
}

// textInput turns a typed word into what the core takes for a type, as M2's client did: the
// core is what decides whether it's valid.
func textInput(t TypeMeta, text string) any {
	switch t.Kind {
	case "or":
		for _, w := range t.Values {
			if w == text {
				return text
			}
		}
		if t.Elem != nil {
			return textInput(*t.Elem, text)
		}
	case "int", "size", "rate":
		if _, err := strconv.ParseInt(text, 10, 64); err == nil {
			return json.Number(text)
		}
	case "bool":
		switch text {
		case "yes", "true":
			return true
		case "no", "false":
			return false
		}
	case "list":
		items := []any{}
		for _, part := range schema.SplitList(text) {
			if t.Elem != nil {
				items = append(items, textInput(*t.Elem, part))
			} else {
				items = append(items, part)
			}
		}
		return items
	}
	return text
}

// listItems reads a list value from a reply as text items.
func listItems(t TypeMeta, v any) []string {
	x, _ := v.([]any)
	elem := TypeMeta{}
	if t.Elem != nil {
		elem = *t.Elem
	}
	out := make([]string, 0, len(x))
	for _, it := range x {
		out = append(out, valueText(elem, it))
	}
	return out
}

// isAddressType says a value is an address or prefix, which a table never truncates.
func isAddressType(t TypeMeta) bool {
	switch t.Kind {
	case "ip", "prefix", "range", "endpoint", "host", "gateway", "addr-match", "nat-target":
		return true
	case "list", "or":
		return t.Elem != nil && isAddressType(*t.Elem)
	}
	return false
}
