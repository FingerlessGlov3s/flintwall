package fw

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/compile/nft"
)

// tableBlock is one object in nft's listing of the table.
type tableBlock struct {
	Hash string
	Tags []string // each rule's comment, in order
	// Dyn is a set the kernel says the packet path updates (flags dynamic).
	Dyn bool
}

var dynFlagRE = regexp.MustCompile(`^\s*flags .*\bdynamic\b`)

var (
	blockStart = regexp.MustCompile(`^\t(chain|set|map|counter|quota|flowtable|ct timeout|ct helper) (\S+) \{$`)
	commentRE  = regexp.MustCompile(`comment "([^"]*)"\s*$`)
	devicesRE  = regexp.MustCompile(`devices = \{ ?([^}]*?) ?\}`)
	ftPrioRE   = regexp.MustCompile(`hook ingress priority (filter ?[-+]? ?[0-9]*|-?[0-9]+)`)
)

// parseListing reads `nft -t -s list table`, which has no counts or set contents.
func parseListing(text string, a *Actual) {
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		m := blockStart.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		start := i + 1
		for i++; i < len(lines) && lines[i] != "\t}"; i++ {
		}
		body := lines[start:min(i, len(lines))]
		h := sha256.New()
		var tags []string
		for _, l := range body {
			h.Write([]byte(l + "\n"))
			if c := commentRE.FindStringSubmatch(l); c != nil {
				tags = append(tags, c[1])
			}
		}
		b := tableBlock{Hash: hex.EncodeToString(h.Sum(nil)), Tags: tags}
		switch m[1] {
		case "chain":
			a.Chains[m[2]] = b
		case "set", "map":
			for _, l := range body {
				if dynFlagRE.MatchString(l) {
					b.Dyn = true
				}
			}
			a.Sets[m[2]] = b
		case "counter":
			a.Counters[m[2]] = true
		case "quota":
			a.Counters["quota:"+m[2]] = true
		case "ct timeout":
			a.Counters["ct-timeout:"+m[2]] = true
		case "ct helper":
			a.Counters["ct-helper:"+m[2]] = true
		case "flowtable":
			a.HasFT = true
			if p := ftPrioRE.FindStringSubmatch(strings.Join(body, " ")); p != nil {
				a.FTPriority = ftPriority(p[1])
			}
			if d := devicesRE.FindStringSubmatch(strings.Join(body, " ")); d != nil {
				for _, n := range strings.Split(d[1], ",") {
					if n = strings.Trim(strings.TrimSpace(n), `"`); n != "" {
						a.Devices = append(a.Devices, n)
					}
				}
			}
		}
	}
}

var setStart = regexp.MustCompile(`^\s*set (\S+) \{$`)

// parseSetElements reads `list set`, for sets of addresses, whichever way nft writes each element.
func parseSetElements(text string) map[string][]nft.Range {
	out := map[string][]nft.Range{}
	cur := ""
	inElems := false
	for _, l := range strings.Split(text, "\n") {
		if m := setStart.FindStringSubmatch(l); m != nil {
			cur = m[1]
			out[cur] = []nft.Range{}
			inElems = false
			continue
		}
		if cur == "" {
			continue
		}
		t := strings.TrimSpace(l)
		if s, ok := strings.CutPrefix(t, "elements = {"); ok {
			inElems, t = true, s
		}
		if !inElems {
			continue
		}
		done := false
		if s, ok := strings.CutSuffix(t, "}"); ok {
			t, done = s, true
		}
		for _, f := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if r, ok := nft.ParseRange(f); ok {
				out[cur] = append(out[cur], r)
			}
		}
		if done {
			inElems = false
		}
	}
	for n := range out {
		// nft may list two ranges where one was sent, if they touch by its own reckoning.
		out[n] = nft.Canonical(out[n])
	}
	return out
}

// ftPriority reads a flowtable's priority as nft lists it: filter, filter - 5, filter + 10, or a number.
func ftPriority(s string) int {
	s = strings.ReplaceAll(strings.TrimSpace(s), " ", "")
	sign := 1
	if rest, ok := strings.CutPrefix(s, "filter"); ok {
		s = rest
		if s == "" {
			return 0
		}
		if strings.HasPrefix(s, "-") {
			sign = -1
		}
		s = strings.TrimLeft(s, "+-")
	}
	n, _ := strconv.Atoi(s)
	return sign * n
}
