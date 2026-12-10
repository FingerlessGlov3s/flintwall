package routing

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// ASPathTest compiles the AS path regex subset the catalogue lists to a BIRD test on bgp_path.
// Anything outside the subset is an error naming the part, never a different match: alternation,
// classes and partial ASNs are refused.
func ASPathTest(pattern string) (string, error) {
	p := strings.TrimSpace(pattern)
	if strings.HasPrefix(p, "[=") {
		m, err := ASPathMask(p)
		if err != nil {
			return "", err
		}
		return "bgp_path ~ " + m, nil
	}
	start := strings.HasPrefix(p, "^")
	end := strings.HasSuffix(p, "$") && !strings.HasSuffix(p, `\$`)
	body := strings.TrimSuffix(strings.TrimPrefix(p, "^"), "$")
	if start && end && body == "" {
		return "bgp_path.len = 0", nil
	}
	if strings.ContainsAny(body, "|()[]{}\\") {
		return "", fmt.Errorf("%q: alternation, groups and classes aren't in the subset BIRD's masks can say. Use match-as-path-mask, or several rows", pattern)
	}
	var parts []string
	if !start {
		if !strings.HasPrefix(body, "_") {
			return "", fmt.Errorf("%q: with no ^, the pattern has to start at an AS boundary, _, or it would match part of an ASN", pattern)
		}
		body = body[1:]
		parts = append(parts, "*")
	}
	tail := ""
	if !end {
		if !strings.HasSuffix(body, "_") {
			return "", fmt.Errorf("%q: with no $, the pattern has to end at an AS boundary, _, or it would match part of an ASN", pattern)
		}
		body = body[:len(body)-1]
		tail = "*"
	}
	if body == "" {
		return "", fmt.Errorf("%q: names no AS", pattern)
	}
	for _, tok := range strings.Split(body, "_") {
		switch {
		case tok == ".":
			parts = append(parts, "?")
		case tok == ".*":
			parts = append(parts, "*")
		case asnTok.MatchString(tok):
			n := strings.TrimSuffix(tok, "+")
			if v, err := strconv.ParseUint(n, 10, 64); err != nil || v > 4294967295 {
				return "", fmt.Errorf("%q: %s isn't an AS number", pattern, n)
			}
			parts = append(parts, tok)
		case tok == "":
			return "", fmt.Errorf("%q: two _ together", pattern)
		default:
			return "", fmt.Errorf("%q: %q isn't in the subset: an AS number, AS+, . or .*", pattern, tok)
		}
	}
	if tail != "" {
		parts = append(parts, tail)
	}
	return "bgp_path ~ [= " + strings.Join(parts, " ") + " =]", nil
}

var (
	asnTok  = regexp.MustCompile(`^[0-9]{1,10}\+?$`)
	maskTok = regexp.MustCompile(`^([0-9]{1,10}\+?|\?|\*|[0-9]{1,10}\.\.[0-9]{1,10})$`)
)

// ASPathMask checks a mask written as BIRD has it, between [= and =], and returns it tidied.
func ASPathMask(m string) (string, error) {
	s := strings.TrimSpace(m)
	if !strings.HasPrefix(s, "[=") || !strings.HasSuffix(s, "=]") {
		return "", fmt.Errorf("%q: a mask is written [= ... =]", m)
	}
	toks := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(s, "[="), "=]"))
	for _, t := range toks {
		if !maskTok.MatchString(t) {
			return "", fmt.Errorf("%q: %q isn't an AS number, AS+, a range a..b, ? or *", m, t)
		}
	}
	return "[= " + strings.Join(toks, " ") + " =]", nil
}

// MatchPrefix is a prefix with the lengths it matches.
type MatchPrefix struct {
	Prefix netip.Prefix
	// Suffix is "", "+", "-" or "{low,high}", as BIRD writes it.
	Suffix  string
	Low, Hi int
}

// ParseMatchPrefix reads a prefix with an optional {low,high}, + or -, and checks the lengths.
func ParseMatchPrefix(s string) (MatchPrefix, error) {
	base, suffix := s, ""
	if i := strings.IndexAny(s, "{+-"); i > 0 {
		base, suffix = s[:i], s[i:]
	}
	p, err := netip.ParsePrefix(base)
	if err != nil {
		return MatchPrefix{}, fmt.Errorf("%q isn't a prefix", s)
	}
	if p.Masked() != p {
		return MatchPrefix{}, fmt.Errorf("%q has host bits set: %s", s, p.Masked())
	}
	width := p.Addr().BitLen()
	mp := MatchPrefix{Prefix: p, Suffix: suffix, Low: p.Bits(), Hi: p.Bits()}
	switch {
	case suffix == "":
	case suffix == "+":
		mp.Hi = width
	case suffix == "-":
		mp.Low = 0
	default:
		var lo, hi int
		if _, err := fmt.Sscanf(suffix, "{%d,%d}", &lo, &hi); err != nil || fmt.Sprintf("{%d,%d}", lo, hi) != suffix {
			return MatchPrefix{}, fmt.Errorf("%q: lengths are written {low,high}", s)
		}
		if lo < p.Bits() || hi > width || lo > hi {
			return MatchPrefix{}, fmt.Errorf("%q: {low,high} has to run from the prefix's length, %d, up to %d at most, with low at or below high", s, p.Bits(), width)
		}
		mp.Low, mp.Hi = lo, hi
	}
	return mp, nil
}

// Is4 says the prefix is IPv4.
func (m MatchPrefix) Is4() bool { return m.Prefix.Addr().Is4() }

// Bird is the prefix as a BIRD set item.
func (m MatchPrefix) Bird() string { return m.Prefix.String() + m.Suffix }
