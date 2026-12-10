package schema

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// migrateV5 is the migration from schema version 4 to 5 (A-4760 to A-4766).
//
//   - A rule's log-connection is record-connections, the plain name for what it does (A-4766).
//   - A match a rule, NAT or mangle row offered where it can never be true, or where it is always true, is
//     taken out of the schema there (A-4760). A stored row keeps its meaning and is never widened: a
//     condition that was always true is dropped, as the row matched without it; a value of a list that could
//     never be true is dropped from the list, as the others matched without it; and a row left with a
//     condition that could never be true, so a row that never matched, is disabled, the condition taken out
//     and written into its comment with why, which N-FW-1 shows until the comment changes. Only what the row
//     itself says is read here (its from, to, action, chain and family), so a staged change is migrated the
//     same way; what depends on a pair's settings is refused at the next commit instead (E-FW-96, E-FW-97).
func migrateV5(objects map[string]any) error {
	if err := migrateTable(objects, renamesV5); err != nil {
		return err
	}
	for _, path := range []string{"/firewall/rule", "/firewall/nat", "/firewall/mangle"} {
		rows, err := migrateRows(objects, path)
		if err != nil {
			return err
		}
		for _, f := range rows {
			reachRow(path, storedRow(f))
		}
	}
	return nil
}

// MigrateTextRowV5 brings the fields of one row of a version 4 text export to version 5.
func MigrateTextRowV5(path string, fields map[string]string) error {
	if err := migrateTextRow(path, fields, renamesV5); err != nil {
		return err
	}
	reachRow(path, textRow(fields))
	return nil
}

var renamesV5 = []rename{{Path: "/firewall/rule", Field: "log-connection", To: "record-connections"}}

// RenamesV5 is the table of version 5 renames, copied, for the tests that check it against the registry.
func RenamesV5() []RenameInfo {
	out := make([]RenameInfo, 0, len(renamesV5))
	for _, r := range renamesV5 {
		out = append(out, RenameInfo{Path: r.Path, Old: r.Field, New: r.To})
	}
	return out
}

// UpgradeNote starts the comment of a row the version 5 migration disabled (N-FW-1).
const UpgradeNote = "Disabled on upgrade:"

// ICMPStarts says whether an ICMP type, by name or number with an optional :code, can start a connection
// on family fam (4 or 6, or 0 for either): connection tracking makes a new connection of nothing else, so a
// NAT chain never sees another (A-4763). A leading ! is ignored.
func ICMPStarts(item string, fam int) bool {
	t, _, _ := strings.Cut(strings.TrimPrefix(item, "!"), ":")
	if _, err := strconv.Atoi(t); err != nil {
		return t == "echo-request" || t == "timestamp-request" || t == "info-request" || t == "address-mask-request"
	}
	starts := map[int][]string{4: {"8", "13", "15", "17"}, 6: {"128", "139"}}
	for _, f := range []int{4, 6} {
		if (fam == 0 || fam == f) && slices.Contains(starts[f], t) {
			return true
		}
	}
	return false
}

// matchRow is one row's fields, stored (decoded JSON) or as an export's text gives them.
type matchRow interface {
	str(name string) string
	list(name string) []string
	setList(name string, items []string) // none deletes the field
	del(name string)
	disable(note string)
}

type storedRow map[string]any

func (r storedRow) str(n string) string { s, _ := r[n].(string); return s }
func (r storedRow) list(n string) []string {
	var out []string
	switch v := r[n].(type) {
	case []any:
		for _, it := range v {
			if s, ok := it.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, v)
	}
	return out
}
func (r storedRow) setList(n string, items []string) {
	if len(items) == 0 {
		delete(r, n)
		return
	}
	l := make([]any, len(items))
	for i, s := range items {
		l[i] = s
	}
	r[n] = l
}
func (r storedRow) del(n string) { delete(r, n) }
func (r storedRow) disable(note string) {
	r["disabled"] = true
	r["comment"] = upgradeComment(note, r.str("comment"))
}

type textRow map[string]string

// str is the field as the text parser holds it: parseText has already unquoted the word, so a value that
// itself starts and ends with a quote is the user's own text and is left alone.
func (r textRow) str(n string) string { return r[n] }
func (r textRow) list(n string) []string {
	if r[n] == "" {
		return nil
	}
	var out []string
	for _, s := range strings.Split(r[n], ",") {
		out = append(out, unquoteText(s))
	}
	return out
}
func (r textRow) setList(n string, items []string) {
	if len(items) == 0 {
		delete(r, n)
		return
	}
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = QuoteWord(s, true)
	}
	r[n] = strings.Join(q, ",")
}
func (r textRow) del(n string) { delete(r, n) }
func (r textRow) disable(note string) {
	r["disabled"] = "yes"
	r["comment"] = upgradeComment(note, r.str("comment"))
}

func unquoteText(s string) string {
	if u, err := strconv.Unquote(s); err == nil {
		return u
	}
	return s
}

// upgradeComment is the note, then the row's own comment, in a comment's 1,024 bytes.
func upgradeComment(note, old string) string {
	c := UpgradeNote + " " + note + "."
	if old != "" {
		c += " Its comment was: " + old
	}
	if len(c) > 1024 {
		c = c[:1021]
		for !utf8.ValidString(c) {
			c = c[:len(c)-1]
		}
		c += "..."
	}
	return c
}

// reachRow applies A-4760 to one row of path.
func reachRow(path string, r matchRow) {
	var notes []string
	never := func(cond, why string) { notes = append(notes, cond+" could never match "+why) }
	// keep filters a list field to the items ok says can be true; a list that had items and has none
	// left could never match.
	keep := func(field string, ok func(string) bool, why string) {
		items := r.list(field)
		if len(items) == 0 {
			return
		}
		var kept, gone []string
		for _, it := range items {
			if ok(it) {
				kept = append(kept, it)
			} else {
				gone = append(gone, it)
			}
		}
		if len(gone) == 0 {
			return
		}
		r.setList(field, kept)
		if len(kept) == 0 {
			never(field+"="+strings.Join(gone, ","), why)
		}
	}
	// packetType: the box's own packets are all host, so host was always true and anything else never.
	packetType := func(why string) {
		switch v := r.str("packet-type"); v {
		case "":
		case "host":
			r.del("packet-type")
		default:
			r.del("packet-type")
			never("packet-type="+v, why)
		}
	}
	whole := func(field, why string) {
		if v := strings.Join(r.list(field), ","); v != "" {
			r.del(field)
			never(field+"="+v, why)
		}
	}
	switch path {
	case "/firewall/nat":
		action := r.str("action")
		pre := action == "dest-nat" || action == "redirect" || action == "netmap" && len(r.list("src-address")) == 0
		switch r.str("connection-direction") {
		case "reply":
			never("connection-direction=reply", "on a NAT row, which sees only a connection's first packet")
		}
		r.del("connection-direction")
		keep("connection-state", func(s string) bool { return s == "new" || s == "related" }, "on a NAT row, which sees only a connection's first packet")
		keep("connection-nat-state", func(s string) bool { return s == "dstnat" && !pre }, "on a NAT row: nothing is source-translated before it, and a destination-side row is what would translate the destination")
		if pre {
			whole("owner-user", "on a destination-side NAT row: a packet that arrives has no local socket")
		}
		fam := map[string]int{"ipv4": 4, "ipv6": 6, "": 4}[r.str("family")]
		if items := r.list("icmp-type"); len(items) > 0 {
			var kept, gone []string
			hadPos, keptPos := false, false
			for _, it := range items {
				neg := strings.HasPrefix(it, "!")
				hadPos = hadPos || !neg
				switch {
				case ICMPStarts(it, fam):
					kept = append(kept, it)
					keptPos = keptPos || !neg
				case neg:
					// Not a type that never reaches NAT is always true there.
				default:
					gone = append(gone, it)
				}
			}
			if len(kept) != len(items) {
				r.setList("icmp-type", kept)
				if hadPos && !keptPos {
					never("icmp-type="+strings.Join(gone, ","), "on a NAT row, which sees only the packet that starts a connection")
				}
			}
		}
	case "/firewall/rule":
		if r.str("from") == "self" {
			whole("src-mac-address", "on a rule from self: the box's own packets have no link-layer header")
			packetType("on a rule from self: the box's own packets are all host")
		}
		if r.str("to") == "self" {
			keep("connection-nat-state", func(s string) bool { return s != "srcnat" }, "on a rule to self: nothing is source-translated before it is delivered to the box")
		}
		if t := r.str("track"); t == "no" || t == "yes" || r.str("stage") == "raw" {
			keep("connection-state", func(s string) bool { return s != "untracked" }, "on a rule at raw priority, ahead of the notrack decision")
		}
	case "/firewall/mangle":
		switch r.str("chain") {
		case "raw-prerouting":
			keep("connection-state", func(s string) bool { return s != "untracked" }, "in raw-prerouting, ahead of the notrack decision")
			whole("owner-user", "in raw-prerouting: a packet that arrives has no local socket")
		case "prerouting", "forward":
			whole("owner-user", "in "+r.str("chain")+": only the box's own traffic, and what is delivered to its sockets, has a local socket")
		case "output":
			whole("src-mac-address", "in output: the box's own packets have no link-layer header")
			packetType("in output: the box's own packets are all host")
		}
	}
	if len(notes) > 0 {
		r.disable(strings.Join(notes, "; "))
	}
}
