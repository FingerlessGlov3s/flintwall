package schema

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
)

// migrateV6 is the migration from schema version 5 to 6 (A-5072): the match `port` of a rule, NAT or
// mangle row is gone. It matched either the source port or the destination port, which no pair of
// src-port and dst-port on one row says (they are both required), so a stored row that used it becomes the
// two rows that say it: the first with the ports as src-port, the second, right after it, as dst-port.
//
//   - A negated port (!53) held for both sides at once, so it is carried on both rows as it was, and a row
//     whose port list is negated items alone needs no second row: it is those items on src-port and on
//     dst-port of the same row.
//   - Each of the two rows keeps every other field of the original, its disabled state included, and
//     starts its comment with SplitNote, which N-FW-2 shows until the comment changes.
//   - A row that cannot be split to a row that means the same (the side it would put the ports on already
//     lists ports of its own, or names a service, which the two cannot be combined with) is disabled, the
//     port written into its comment, and never widened.
//   - A name is suffixed, -src on the first and -dst on the second, within its 32 characters.
//   - The second row has an id and a position made from the first's, so reading an old config twice gives
//     the same rows.
func migrateV6(objects map[string]any) error {
	for _, path := range []string{"/firewall/rule", "/firewall/nat", "/firewall/mangle"} {
		raw, ok := objects[path]
		if !ok {
			continue
		}
		list, ok := raw.([]any)
		if !ok {
			return fmt.Errorf("%s: rows must be a list", path)
		}
		var pos []string
		for _, r := range list {
			if m, ok := r.(map[string]any); ok {
				p, _ := m["pos"].(string)
				pos = append(pos, p)
			}
		}
		sort.Strings(pos)
		taken := map[string]bool{}
		for _, r := range list {
			if m, ok := r.(map[string]any); ok {
				id, _ := m["id"].(string)
				taken[id] = true
			}
		}
		out := make([]any, 0, len(list))
		for _, r := range list {
			row, ok := r.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: a row must be a JSON object", path)
			}
			fields, ok := row["fields"].(map[string]any)
			if !ok {
				return fmt.Errorf("%s: row fields must be a JSON object", path)
			}
			if _, has := fields["port"]; !has {
				out = append(out, row)
				continue
			}
			rows, err := splitPortRow(row, fields, pos, taken)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			for _, x := range rows {
				out = append(out, x)
			}
		}
		objects[path] = out
	}
	return nil
}

// SplitNote starts the comment of a row the version 6 migration made from a row that matched the
// either-port match, or disabled for it (N-FW-2).
const SplitNote = "Split on upgrade:"

// errPortRemoved is what a text export row, or a staged change, that still uses port is refused with: it
// cannot be turned into two rows without the row it is part of.
func errPortRemoved(where string) error {
	return fmt.Errorf("%s uses port, which is gone: it matched the source port or the destination port. Write two rows, one with src-port and one with dst-port (a negated port is on both)", where)
}

// MigrateTextRowV6 refuses a row of a version 5 text export that gives port: a text row is migrated alone,
// and the two rows it becomes are not a change to it.
func MigrateTextRowV6(path string, fields map[string]string) error {
	switch path {
	case "/firewall/rule", "/firewall/nat", "/firewall/mangle":
		if _, has := fields["port"]; has {
			return errPortRemoved("this row")
		}
	}
	return nil
}

// portSplit is a port list's items by sign.
func portSplit(items []string) (pos, neg []string) {
	for _, it := range items {
		if strings.HasPrefix(it, "!") {
			neg = append(neg, it)
		} else {
			pos = append(pos, it)
		}
	}
	return
}

func fieldStrings(v any) []string {
	switch x := v.(type) {
	case []any:
		var out []string
		for _, it := range x {
			if s, ok := it.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		return []string{x}
	}
	return nil
}

func stringList(items []string) any {
	l := make([]any, len(items))
	for i, s := range items {
		l[i] = s
	}
	return l
}

func copyFields(f map[string]any) map[string]any {
	out := make(map[string]any, len(f))
	for k, v := range f {
		if l, ok := v.([]any); ok {
			v = append([]any(nil), l...)
		}
		out[k] = v
	}
	return out
}

func splitComment(note string, old any) string {
	c := upgradeComment(note, fieldString(old))
	return SplitNote + strings.TrimPrefix(c, UpgradeNote)
}

func fieldString(v any) string { s, _ := v.(string); return s }

// splitPortRow is the row or rows a row that has port becomes.
func splitPortRow(row, fields map[string]any, positions []string, taken map[string]bool) ([]any, error) {
	ports := fieldStrings(fields["port"])
	pos, neg := portSplit(ports)
	delete(fields, "port")
	shown := strings.Join(ports, ",")
	// What a side already has: positive ports of its own cannot be combined with these (the row would
	// have to match their intersection), and a service on that side cannot be combined with ports at all.
	srcPos, _ := portSplit(fieldStrings(fields["src-port"]))
	dstPos, _ := portSplit(fieldStrings(fields["dst-port"]))
	srcSvc := len(fieldStrings(fields["src-service"])) > 0
	dstSvc := len(fieldStrings(fields["dst-service"])) > 0
	withNeg := func(f map[string]any, name string) {
		if len(neg) == 0 {
			return
		}
		f[name] = stringList(append(append([]string(nil), fieldStrings(f[name])...), neg...))
	}
	cannot := func(why string) ([]any, error) {
		fields["disabled"] = true
		fields["comment"] = splitComment("port="+shown+" matched the source port or the destination port, and "+why+", so this row is disabled and no longer matches it. Write it as two rows, one with src-port and one with dst-port", fields["comment"])
		return []any{row}, nil
	}
	if len(pos) == 0 {
		// Negated ports only: both sides, one row.
		if srcSvc || dstSvc {
			return cannot("this row names a service, which is not combined with a port")
		}
		withNeg(fields, "src-port")
		withNeg(fields, "dst-port")
		fields["comment"] = splitComment("port="+shown+" is now the same ports on src-port and dst-port", fields["comment"])
		return []any{row}, nil
	}
	if len(srcPos) > 0 || len(dstPos) > 0 {
		return cannot("this row has src-port or dst-port of its own")
	}
	if srcSvc || dstSvc {
		return cannot("this row names a service, which is not combined with a port")
	}
	second := map[string]any{"id": detID(fieldString(row["id"]), taken), "fields": copyFields(fields)}
	if p, ok := row["pos"].(string); ok {
		second["pos"] = posAfter(p, positions)
	}
	sf := second["fields"].(map[string]any)
	fields["src-port"] = stringList(append(append([]string(nil), fieldStrings(fields["src-port"])...), pos...))
	withNeg(fields, "src-port")
	withNeg(fields, "dst-port")
	sf["dst-port"] = stringList(append(append([]string(nil), fieldStrings(sf["dst-port"])...), pos...))
	withNeg(sf, "dst-port")
	withNeg(sf, "src-port")
	// A name is told apart by a suffix, in the 32 letters a name has.
	if n, _ := fields["name"].(string); n != "" {
		if len(n) > 28 {
			n = n[:28]
		}
		fields["name"], sf["name"] = n+"-src", n+"-dst"
	}
	old := fields["comment"]
	fields["comment"] = splitComment("port="+shown+" matched the source port or the destination port, so it is two rows: this one for the source port, and the next for the destination port", old)
	sf["comment"] = splitComment("port="+shown+" matched the source port or the destination port, so it is two rows: the one before for the source port, and this one for the destination port", old)
	return []any{row, second}, nil
}

// detID is an id made from a row's, for the second row of a split: a ULID's form, the same for the same row.
func detID(id string, taken map[string]bool) string {
	for n := 0; ; n++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s/port-split/%d", id, n)))
		var b [16]byte
		copy(b[:], sum[:16])
		s := encodeULID(b)
		if !taken[s] {
			taken[s] = true
			return s
		}
	}
}

// posAfter is a position key that sorts right after p and before the next key in sorted that is above it.
func posAfter(p string, sorted []string) string {
	next := ""
	for _, q := range sorted {
		if q > p {
			next = q
			break
		}
	}
	zeros := 0
	if strings.HasPrefix(next, p) {
		for _, c := range next[len(p):] {
			if c != '0' {
				break
			}
			zeros++
		}
		zeros++
	}
	return p + strings.Repeat("0", zeros) + "1"
}
