package dhcpd

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

var csv4 = []string{"mac-address", "address", "server", "host-name", "client-id", "agent-circuit-id", "aliases", "block-access", "lease-time", "comment", "disabled"}
var csv6 = []string{"duid", "mac-address", "address", "prefix-id", "server", "host-name", "aliases", "block-access", "comment", "disabled"}

// importLeases parses the text of a file of static leases (the import's data; a file argument was dropped for want of anywhere to put a file) and adds them to a candidate. With on-error=stop, a
// file with any bad line adds nothing: a row that fails when it is staged takes the rows staged before it
// out of the candidate again.
func (s *Subsystem) importLeases(ctx context.Context, family int, args map[string]any) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil || env.Stage == nil || env.Candidate == nil {
		return nil, recon.BadArg("candidate", "E-DHCP-IMPORT", "no candidate to add to")
	}
	data, _ := args["data"].(string)
	format, _ := args["format"].(string)
	if format == "" {
		format = "csv"
	}
	server, _ := args["server"].(string)
	cand, _ := args["candidate"].(string)
	onDup, _ := args["on-duplicate"].(string)
	onErr, _ := args["on-error"].(string)
	rows, errs := ParseImport(family, format, server, data)
	if len(errs) > 0 && onErr != "skip" {
		return map[string]any{"imported": 0, "errors": errs}, recon.BadArg("data", "E-DHCPD-8", "%d lines didn't parse, so nothing was imported: %s", len(errs), errs[0])
	}
	eff, err := env.Candidate(cand)
	if err != nil {
		return nil, err
	}
	path := dhcpsrv.LeasePath
	ids := []string{"mac-address", "client-id", "agent-circuit-id"}
	if family == 6 {
		path, ids = dhcpsrv.Lease6Path, []string{"duid", "mac-address"}
	}
	have := map[string]bool{}
	for _, r := range eff.Rows(path) {
		for _, f := range ids {
			if v := r.Get(f).Str(); v != "" {
				have[r.Get("server").Str()+"|"+f+"|"+v] = true
			}
		}
	}
	before := map[string]bool{}
	for _, r := range eff.Rows(path) {
		before[r.ID] = true
	}
	// stopped ends an import that is to add nothing: what was staged is taken out again, and the result
	// says how many rows that was.
	stopped := func(added int, problems []string, err error) (map[string]any, error) {
		if added == 0 {
			return map[string]any{"imported": 0, "errors": problems}, err
		}
		if env.Unstage == nil {
			return map[string]any{"imported": added, "errors": problems}, fmt.Errorf("%w (the %d rows before it were kept in the candidate)", err, added)
		}
		after, e2 := env.Candidate(cand)
		if e2 != nil {
			return map[string]any{"imported": added, "errors": problems}, fmt.Errorf("%w (the %d rows before it were kept in the candidate: %v)", err, added, e2)
		}
		undone := 0
		for _, r := range after.Rows(path) {
			if before[r.ID] {
				continue
			}
			if e3 := env.Unstage(cand, path, r.ID); e3 != nil {
				return map[string]any{"imported": added - undone, "errors": problems}, fmt.Errorf("%w (taking the rows before it out again failed after %d: %v)", err, undone, e3)
			}
			undone++
		}
		return map[string]any{"imported": 0, "rolled-back": undone, "errors": problems}, fmt.Errorf("%w (nothing was imported: the %d rows before it were taken out again)", err, undone)
	}
	added, skipped := 0, 0
	var problems []string
	for i, fields := range rows {
		dup := false
		for _, f := range ids {
			if v, ok := fields[f].(string); ok && v != "" {
				v = normalised(path, f, v)
				if have[fmt.Sprint(fields["server"])+"|"+f+"|"+v] {
					dup = true
				}
			}
		}
		if dup {
			if onDup == "skip" {
				skipped++
				continue
			}
			problems = append(problems, fmt.Sprintf("row %d: a static lease for this client is already there", i+1))
			if onErr != "skip" {
				return stopped(added, problems, recon.BadArg("data", "E-DHCPD-9", "%s", problems[len(problems)-1]))
			}
			continue
		}
		if err := env.Stage(cand, path, fields); err != nil {
			problems = append(problems, fmt.Sprintf("row %d: %v", i+1, err))
			if onErr != "skip" {
				return stopped(added, problems, recon.BadArg("data", "E-DHCPD-9", "%s", problems[len(problems)-1]))
			}
			continue
		}
		// The file's own later rows for the same client are duplicates of this one.
		for _, f := range ids {
			if v, ok := fields[f].(string); ok && v != "" {
				have[fmt.Sprint(fields["server"])+"|"+f+"|"+normalised(path, f, v)] = true
			}
		}
		added++
	}
	return map[string]any{"imported": added, "skipped": skipped, "errors": append(errs, problems...)}, nil
}

func normalised(path, field, v string) string {
	o := map[string]*schema.Object{dhcpsrv.LeasePath: &dhcpsrv.Lease, dhcpsrv.Lease6Path: &dhcpsrv.Lease6}[path]
	if f := o.Field(field); f != nil {
		if nv, err := f.Type.Normalize(v); err == nil {
			return nv.Str()
		}
	}
	return v
}

// ParseImport reads static leases in one of import's formats, as fields for a row each. Pure.
func ParseImport(family int, format, server, data string) ([]map[string]any, []string) {
	var out []map[string]any
	var errs []string
	add := func(line int, m map[string]any) {
		if m["server"] == nil || m["server"] == "" {
			if server == "" {
				errs = append(errs, fmt.Sprintf("line %d: no server, and none given", line))
				return
			}
			m["server"] = server
		}
		out = append(out, m)
	}
	switch format {
	case "csv":
		r := csv.NewReader(strings.NewReader(data))
		r.FieldsPerRecord = -1
		recs, err := r.ReadAll()
		if err != nil {
			return nil, []string{err.Error()}
		}
		if len(recs) == 0 {
			return nil, nil
		}
		head := recs[0]
		known := csv4
		if family == 6 {
			known = csv6
		}
		for _, h := range head {
			if !contains(known, strings.TrimSpace(h)) {
				errs = append(errs, "line 1: unknown column "+h)
			}
		}
		for i, rec := range recs[1:] {
			m := map[string]any{}
			for j, v := range rec {
				if j >= len(head) || strings.TrimSpace(v) == "" {
					continue
				}
				col, v := strings.TrimSpace(head[j]), strings.TrimSpace(v)
				switch col {
				case "aliases":
					var as []any
					for _, a := range strings.Split(v, ";") {
						as = append(as, strings.TrimSpace(a))
					}
					m[col] = as
				case "block-access", "disabled":
					b, ok := importBool(v)
					if !ok {
						errs = append(errs, fmt.Sprintf("line %d: %s is yes or no, not %q", i+2, col, v))
					}
					m[col] = b
				default:
					m[col] = v
				}
			}
			add(i+2, m)
		}
	case "cli":
		sc := bufio.NewScanner(strings.NewReader(data))
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			words, err := splitWords(line)
			if err != nil || len(words) == 0 || words[0] != "add" {
				errs = append(errs, fmt.Sprintf("line %d: not an add statement", n))
				continue
			}
			m := map[string]any{}
			for _, w := range words[1:] {
				k, v, ok := strings.Cut(w, "=")
				if !ok {
					errs = append(errs, fmt.Sprintf("line %d: %s isn't name=value", n, w))
					continue
				}
				if k == "aliases" {
					var as []any
					for _, a := range strings.Split(v, ",") {
						as = append(as, a)
					}
					m[k] = as
				} else if k == "block-access" || k == "disabled" {
					b, ok := importBool(v)
					if !ok {
						errs = append(errs, fmt.Sprintf("line %d: %s is yes or no, not %q", n, k, v))
					}
					m[k] = b
				} else {
					m[k] = v
				}
			}
			add(n, m)
		}
	case "dhcp-host":
		sc := bufio.NewScanner(strings.NewReader(data))
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			line = strings.TrimPrefix(line, "dhcp-host=")
			m := map[string]any{}
			for _, part := range strings.Split(line, ",") {
				part = strings.TrimSpace(part)
				switch {
				case part == "" || strings.HasPrefix(part, "set:") || strings.HasPrefix(part, "tag:"):
				case part == "ignore":
					m["block-access"] = true
				case strings.HasPrefix(part, "id:"):
					if id := part[3:]; id != "*" {
						m["client-id"] = id
					}
				case isMAC(part):
					m["mac-address"] = part
				case isIPv4(part):
					m["address"] = part
				case part == "infinite":
					// The foreign file's word for no end.
					m["lease-time"] = "unlimited"
				case isLeaseTime(part):
					m["lease-time"] = part
				default:
					m["host-name"] = part
				}
			}
			add(n, m)
		}
	case "ethers":
		sc := bufio.NewScanner(strings.NewReader(data))
		for n := 1; sc.Scan(); n++ {
			f := strings.Fields(sc.Text())
			if len(f) == 0 || strings.HasPrefix(f[0], "#") {
				continue
			}
			if len(f) < 2 || !isMAC(f[0]) {
				errs = append(errs, fmt.Sprintf("line %d: not MAC and address", n))
				continue
			}
			m := map[string]any{"mac-address": f[0]}
			if isIPv4(f[1]) {
				m["address"] = f[1]
			} else {
				m["host-name"] = f[1]
			}
			add(n, m)
		}
	case "kea":
		var list []map[string]any
		if err := json.Unmarshal([]byte(data), &list); err != nil {
			var wrap struct {
				Reservations []map[string]any `json:"reservations"`
			}
			if err2 := json.Unmarshal([]byte(data), &wrap); err2 != nil {
				return nil, []string{"not a list of Kea reservations: " + err.Error()}
			}
			list = wrap.Reservations
		}
		for i, r := range list {
			m := map[string]any{}
			if v, ok := r["hw-address"].(string); ok {
				m["mac-address"] = v
			}
			if v, ok := r["client-id"].(string); ok && family == 4 {
				m["client-id"] = v
			}
			if v, ok := r["duid"].(string); ok && family == 6 {
				m["duid"] = v
			}
			if v, ok := r["hostname"].(string); ok {
				m["host-name"] = v
			}
			if v, ok := r["ip-address"].(string); ok && family == 4 {
				m["address"] = v
			}
			if v, ok := r["ip-addresses"].([]any); ok && family == 6 && len(v) > 0 {
				if a, err := netip.ParseAddr(fmt.Sprint(v[0])); err == nil {
					b := a.As16()
					for i := 0; i < 8; i++ {
						b[i] = 0
					}
					m["address"] = netip.AddrFrom16(b).String()
				}
			}
			add(i+1, m)
		}
	default:
		return nil, []string{"unknown format " + format}
	}
	return out, errs
}

// importBool reads a yes or no an import file wrote. Anything else is not a no: it is an error the line
// reports, where it used to be false without a word.
func importBool(v string) (value, ok bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "on", "1":
		return true, true
	case "no", "false", "off", "0":
		return false, true
	}
	return false, false
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func isMAC(s string) bool {
	_, err := net.ParseMAC(s)
	return err == nil && strings.Count(s, ":") == 5
}

func isIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

func isLeaseTime(s string) bool {
	_, err := schema.ParseDuration(s)
	return err == nil && strings.IndexFunc(s, func(r rune) bool { return r >= 'a' && r <= 'z' }) > 0
}

// quoteWord is a value in double quotes with a backslash before each quote and backslash, which
// splitWords reads back as it was.
func quoteWord(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

// splitWords splits a CLI line into words, keeping quoted values whole.
func splitWords(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		// In double quotes a backslash escapes a quote or a backslash: the form the export writes
		// Single quotes are literal, as they always were.
		case quote == '"' && c == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\'):
			i++
			cur.WriteByte(s[i])
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote == 0 && (c == ' ' || c == '\t'):
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote")
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out, nil
}

// exportLeases writes the static leases in an import format.
func (s *Subsystem) exportLeases(family int, args map[string]any) (map[string]any, error) {
	e := s.running()
	if e == nil {
		return nil, recon.Unavailable("E-DHCPD-11", "no running config")
	}
	return Export(e, family, fmt.Sprint(orDefault(args["format"], "csv")), fmt.Sprint(orDefault(args["server"], "")))
}

func orDefault(v any, d string) any {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return d
}

// Export writes static leases. Pure.
func Export(e *schema.Effective, family int, format, server string) (map[string]any, error) {
	path, cols := dhcpsrv.LeasePath, csv4
	if family == 6 {
		path, cols = dhcpsrv.Lease6Path, csv6
	}
	var rows []schema.EffRow
	for _, r := range e.Rows(path) {
		if server == "" || r.Get("server").Str() == server {
			rows = append(rows, r)
		}
	}
	var b strings.Builder
	switch format {
	case "csv":
		w := csv.NewWriter(&b)
		w.Write(cols)
		for _, r := range rows {
			var rec []string
			for _, c := range cols {
				v := r.Get(c)
				switch c {
				case "aliases":
					rec = append(rec, strings.Join(strs(v), ";"))
				case "block-access", "disabled":
					rec = append(rec, map[bool]string{true: "yes", false: "no"}[v.Bool()])
				default:
					rec = append(rec, v.Str())
				}
			}
			w.Write(rec)
		}
		w.Flush()
	case "cli":
		for _, r := range rows {
			b.WriteString("add")
			for _, c := range cols {
				v := r.Get(c)
				if v.IsZero() || (c == "block-access" || c == "disabled") && !v.Bool() || c == "lease-time" && v.IsWord("server") {
					continue
				}
				val := v.Str()
				if c == "aliases" {
					val = strings.Join(strs(v), ",")
				} else if c == "block-access" || c == "disabled" {
					val = "yes"
				}
				if strings.ContainsAny(val, " 	\"'\\") {
					val = quoteWord(val)
				}
				b.WriteString(" " + c + "=" + val)
			}
			b.WriteString("\n")
		}
	case "kea":
		var list []map[string]any
		for _, r := range rows {
			m := map[string]any{}
			if v := r.Get("mac-address").Str(); v != "" {
				m["hw-address"] = v
			}
			if v := r.Get("client-id").Str(); v != "" && family == 4 {
				m["client-id"] = v
			}
			if v := r.Get("duid").Str(); v != "" && family == 6 {
				m["duid"] = v
			}
			if v := r.Get("address").Str(); v != "" {
				if family == 4 {
					m["ip-address"] = v
				} else {
					m["ip-addresses"] = []string{v}
				}
			}
			if v := r.Get("host-name").Str(); v != "" {
				m["hostname"] = v
			}
			list = append(list, m)
		}
		j, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return nil, err
		}
		b.Write(j)
		b.WriteString("\n")
	default:
		return nil, recon.BadArg("format", "E-DHCPD-12", "unknown format %s", format)
	}
	return map[string]any{"format": format, "count": len(rows), "data": b.String()}, nil
}

// RawValue is an option's bytes in hex as sent, for a type the core can encode itself. Kea's own
// definitions (auto) are left to Kea.
func RawValue(typ string, array bool, value string) string {
	items := []string{value}
	if array {
		items = dhcpsrv.SplitList(value)
	}
	var out []byte
	for _, it := range items {
		switch typ {
		case "string", "tuple":
			out = append(out, it...)
		case "binary":
			b, _ := dhcpsrv.ParseHex(it)
			out = append(out, b...)
		case "boolean":
			out = append(out, map[bool]byte{true: 1, false: 0}[it == "true"])
		case "ipv4-address", "ipv6-address":
			if a, err := netip.ParseAddr(it); err == nil {
				out = append(out, a.AsSlice()...)
			}
		case "uint8", "int8":
			n, err := dhcpsrv.ParseDecimal(it)
			if err != nil {
				return ""
			}
			out = append(out, byte(n))
		case "uint16", "int16":
			n, err := dhcpsrv.ParseDecimal(it)
			if err != nil {
				return ""
			}
			out = binary.BigEndian.AppendUint16(out, uint16(n))
		case "uint32", "int32":
			n, err := dhcpsrv.ParseDecimal(it)
			if err != nil {
				return ""
			}
			out = binary.BigEndian.AppendUint32(out, uint32(n))
		case "fqdn":
			for _, l := range strings.Split(strings.TrimSuffix(it, "."), ".") {
				out = append(out, byte(len(l)))
				out = append(out, l...)
			}
			out = append(out, 0)
		default:
			return ""
		}
	}
	return hex.EncodeToString(out)
}
