package conntrackd

import (
	"regexp"
	"strconv"
	"strings"
)

// Stats are sections of conntrackd -s output: a section's name, lower-cased, to its counters by
// their label, lower-cased. Anything that isn't a counter is kept out, never read as 0.
//
// The shapes, from conntrack-tools 1.4.9 on the lab (testdata/s-*.txt):
//
//	cache:internal	active objects:		           4    a section and its first counter
//		creation OK/failed:		           7/           0    two counters: "creation ok", "creation failed"
//			no memory available:	           0    under the counter above: "creation: no memory available"
//	network statistics:    a section
//		recv:    a heading: the counters under it are "recv: ..."
//	UDP traffic (active device=sync0):    the section "udp traffic"
//	                2576 Bytes sent                 1504 Bytes recv    "bytes sent", "bytes recv"
type Stats map[string]map[string]int64

var (
	// cache:internal<TAB>active objects: N
	headedLine  = regexp.MustCompile(`^([a-z]+):(\S+)\t+(.*)$`)
	sectionLine = regexp.MustCompile(`^(\S.*?)\s*:\s*$`)
	headingLine = regexp.MustCompile(`^\t([A-Za-z][A-Za-z0-9 ()/_.-]*?)\s*:\s*$`)
	counterLine = regexp.MustCompile(`^(\t*)([A-Za-z][A-Za-z0-9 ()/_.-]*?)\s*:\s*(-?\d+)(?:\s*/\s*(-?\d+))?\s*$`)
	// 2576 Bytes sent    1504 Bytes recv
	pairLine = regexp.MustCompile(`^\s*(\d+) (\S.*?)\s{2,}(\d+) (\S.*?)\s*$`)
)

// sectionName drops what describes the instance, so "UDP traffic (active device=sync0)" and "UDP
// traffic device=sync0 status=RUNNING role=ACTIVE" are both "udp traffic".
func sectionName(s string) string {
	s = strings.ToLower(s)
	for _, cut := range []string{" (", " device="} {
		if i := strings.Index(s, cut); i > 0 {
			s = s[:i]
		}
	}
	return strings.TrimSpace(s)
}

// ParseStats reads conntrackd -s output.
func ParseStats(out string) Stats {
	s := Stats{}
	section, parent := "", ""
	put := func(label string, n int64) {
		if s[section] == nil {
			s[section] = map[string]int64{}
		}
		s[section][label] = n
	}
	counter := func(line string) {
		m := counterLine.FindStringSubmatch(line)
		if m == nil {
			return
		}
		label := strings.ToLower(m[2])
		n, _ := strconv.ParseInt(m[3], 10, 64)
		if len(m[1]) >= 2 && parent != "" {
			label = parent + ": " + label
		} else {
			parent, _, _ = strings.Cut(label, " ")
		}
		if m[4] == "" {
			put(label, n)
			return
		}
		// "creation OK/failed: 7/0": the word with the slash names both counters.
		f, _ := strconv.ParseInt(m[4], 10, 64)
		words := strings.Fields(label)
		for i, w := range words {
			if a, b, ok := strings.Cut(w, "/"); ok {
				put(strings.Join(append(append(append([]string{}, words[:i]...), a), words[i+1:]...), " "), n)
				put(strings.Join(append(append(append([]string{}, words[:i]...), b), words[i+1:]...), " "), f)
				return
			}
		}
		put(label, n)
		put(label+" failed", f)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if m := headedLine.FindStringSubmatch(line); m != nil {
			section, parent = strings.ToLower(m[1]+" "+m[2]), ""
			counter("\t" + m[3])
			continue
		}
		if !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") {
			if m := sectionLine.FindStringSubmatch(line); m != nil {
				section, parent = sectionName(m[1]), ""
				if s[section] == nil {
					s[section] = map[string]int64{}
				}
				continue
			}
		}
		if m := headingLine.FindStringSubmatch(line); m != nil {
			parent = strings.ToLower(m[1])
			continue
		}
		if m := pairLine.FindStringSubmatch(line); m != nil {
			for _, p := range [][2]string{{m[1], m[2]}, {m[3], m[4]}} {
				n, _ := strconv.ParseInt(p[0], 10, 64)
				put(strings.ToLower(p[1]), n)
			}
			continue
		}
		counter(line)
	}
	return s
}

// Get returns a counter and whether it was there.
func (s Stats) Get(section, label string) (int64, bool) {
	n, ok := s[strings.ToLower(section)][strings.ToLower(label)]
	return n, ok
}

// CacheEntries reads conntrackd -s cache: the internal and external caches' active objects, -1
// for one that isn't there.
func CacheEntries(out string) (internal, external int64) {
	s := ParseStats(out)
	internal, external = -1, -1
	if n, ok := s.Get("cache internal", "active objects"); ok {
		internal = n
	}
	if n, ok := s.Get("cache external", "active objects"); ok {
		external = n
	}
	return internal, external
}

// Errors adds up every counter in the output whose label names a fault: failed counts, malformed,
// wrong or bad messages, lost or dropped ones, send and receive errors. -1 when nothing was read.
func Errors(out string) int64 {
	s := ParseStats(out)
	n, read := int64(0), false
	for _, sec := range s {
		for label, v := range sec {
			read = true
			if strings.Contains(label, "failed") || strings.Contains(label, "malformed") || strings.Contains(label, "wrong") ||
				strings.Contains(label, "bad ") || strings.Contains(label, "lost") || strings.Contains(label, "drop") || strings.Contains(label, "error") ||
				strings.Contains(label, "truncated") {
				n += v
			}
		}
	}
	if !read {
		return -1
	}
	return n
}

var committed = regexp.MustCompile(`(?i)committed\s+(\d+)\s+new\s+entr`)

// Committed reads conntrackd's count, "Committed N new entries", from its log lines. conntrackd -c
// itself prints nothing (1.4.9, on the lab): the count goes only to the daemon's log. -1 when it
// isn't there.
func Committed(out string) int64 {
	m := committed.FindAllStringSubmatch(out, -1)
	if len(m) == 0 {
		return -1
	}
	n, _ := strconv.ParseInt(m[len(m)-1][1], 10, 64)
	return n
}
