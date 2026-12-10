package kea

import (
	"fmt"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// optionSet is a family's custom options: the definitions Kea needs, and each row's data.
type optionSet struct {
	family int
	rows   map[string]schema.EffRow
	defs   []any
	// vendor are options sent only to a vendor class, through a class of their own.
	vendor []any
}

func newOptionSet(in Input, family int) *optionSet {
	path := dhcpsrv.OptionPath
	if family == 6 {
		path = dhcpsrv.Option6Path
	}
	s := &optionSet{family: family, rows: map[string]schema.EffRow{}}
	for _, r := range sortedRows(enabled(in.Eff.Rows(path)), "name") {
		s.rows[r.Get("name").Str()] = r
		if def := s.def(r); def != nil {
			s.defs = append(s.defs, def)
		}
	}
	// Vendor-class options go in a class of their own, matched on the vendor class, so only
	// that vendor's clients get them, wherever they're named.
	for _, r := range sortedRows(enabled(in.Eff.Rows(path)), "name") {
		vc := r.Get("vendor-class").Str()
		if vc == "" {
			continue
		}
		test := fmt.Sprintf("substring(option[60].hex,0,%d) == %s", len(vc), hexBytes([]byte(vc)))
		if family == 6 {
			test = fmt.Sprintf("substring(option[16].hex,6,%d) == %s", len(vc), hexBytes([]byte(vc)))
		}
		s.vendor = append(s.vendor, obj{"name": "fw-vc-" + r.Get("name").Str(), "test": test, "option-data": s.one(r, true)})
	}
	return s
}

// space is the Kea space an option row is in.
func (s *optionSet) space(r schema.EffRow) string {
	switch r.Get("space").Str() {
	case "vendor-encapsulated":
		return "vendor-encapsulated-options-space"
	case "vivso", "vendor":
		return fmt.Sprintf("vendor-%d", r.Get("vendor-id").Int())
	}
	return fmt.Sprintf("dhcp%d", s.family)
}

func (s *optionSet) def(r schema.EffRow) obj {
	if r.Get("type").Str() == "auto" {
		return nil
	}
	d := obj{"name": OptionName(r.Get("name").Str()), "code": r.Get("code").Int(), "type": r.Get("type").Str(),
		"space": s.space(r), "array": r.Get("array").Bool()}
	return d
}

// one is an option row's data, with the container its space needs. inClass says it's going into
// its vendor class, rather than being left out for it.
func (s *optionSet) one(r schema.EffRow, inClass bool) []any {
	if r.Get("vendor-class").Str() != "" && !inClass {
		return nil
	}
	d := obj{}
	if r.Get("type").Str() == "auto" {
		d["code"] = r.Get("code").Int()
		d["space"] = s.space(r)
	} else {
		d["name"] = OptionName(r.Get("name").Str())
		d["space"] = s.space(r)
	}
	val := r.Get("value").Str()
	switch r.Get("type").Str() {
	case "binary":
		b, _ := dhcpsrv.ParseHex(val)
		d["csv-format"] = false
		d["data"] = strings.TrimPrefix(hexBytes(b), "0x")
	case "empty":
		d["csv-format"] = false
		d["data"] = ""
	default:
		d["data"] = val
		// A standard option that is one string, taken by code (type auto): Kea reads a comma as a
		// separator and keeps the first part, so such a value is written as bytes.
		if r.Get("type").Str() == "auto" && strings.Contains(val, ",") && d["space"] == fmt.Sprintf("dhcp%d", s.family) && oneStringOption(s.family, int(r.Get("code").Int())) {
			d["csv-format"] = false
			d["data"] = strings.TrimPrefix(hexBytes([]byte(val)), "0x")
		}
	}
	if r.Get("force").Bool() {
		d["always-send"] = true
	}
	if r.Get("never-send").Bool() {
		d["never-send"] = true
	}
	out := []any{d}
	switch r.Get("space").Str() {
	case "vendor-encapsulated":
		out = append(out, obj{"name": "vendor-encapsulated-options"})
	case "vivso":
		out = append(out, obj{"name": "vivso-suboptions", "data": fmt.Sprint(r.Get("vendor-id").Int())})
	case "vendor":
		out = append(out, obj{"name": "vendor-opts", "data": fmt.Sprint(r.Get("vendor-id").Int())})
	}
	return out
}

// data is the option-data for a list of option names, with each container once.
func (s *optionSet) data(names []string) []any {
	var out []any
	seen := map[string]bool{}
	for _, n := range names {
		r, ok := s.rows[n]
		if !ok {
			continue
		}
		for _, d := range s.one(r, false) {
			key := fmt.Sprint(d)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, d)
		}
	}
	return out
}

// oneStringOption says a standard option of the family's own space is defined by Kea as one string
// (RFC 2132 and RFC 3736 text options), whose comma is part of the text.
func oneStringOption(family, code int) bool {
	if family == 6 {
		return code == 59 // bootfile-url
	}
	switch code {
	case 12, 14, 15, 17, 18, 40, 56, 64, 66, 67, 114: // hostname, merit dump, domain name, root path, extensions path, NIS domain, message, NIS+ domain, TFTP server, boot file, captive portal
		return true
	}
	return false
}

// textOption is a string option as Kea reads it with no comma handling: hex data and csv-format off,
// so a comma in the text stays in it.
func textOption(name, s string) obj {
	return obj{"name": name, "csv-format": false, "data": strings.TrimPrefix(hexBytes([]byte(s)), "0x")}
}
