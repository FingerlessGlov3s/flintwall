package cli

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// statusKindText writes a value of one of the typed status kinds as a person reads it (A-3463).
// It reports false for any other kind, which valueText writes as it always has. In plain mode it
// is not called for a scalar: the number or instant stays as the core sent it.
func statusKindText(t TypeMeta, v any, mode textMode) (string, bool) {
	switch t.Kind {
	case "counter", "gauge":
		f, ok := numberOf(v)
		if !ok {
			return "", false
		}
		return scaledText(t, f, mode), true
	case "id":
		// A number that names something is shown as the number it is, never scaled into a size or a count.
		f, ok := numberOf(v)
		if !ok {
			return "", false
		}
		return strconv.FormatInt(int64(f), 10), true
	case "timespan":
		if s, ok := v.(string); ok {
			return s, true // unlimited
		}
		f, ok := numberOf(v)
		if !ok {
			return "", false
		}
		d := time.Duration(f * float64(time.Second))
		if t.Unit == "ms" {
			d = time.Duration(f * float64(time.Millisecond))
		}
		return schema.FormatDuration(d), true
	case "time":
		s, ok := v.(string)
		if !ok {
			return "", false
		}
		p, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return s, true
		}
		if mode == modeTable {
			return ageText(p, nowFunc()), true
		}
		return p.In(time.Local).Format("2006-01-02 15:04:05"), true
	case "record":
		// A record is its parts as name=value words, each written by its own type, in the declared order (A-4660).
		m, ok := v.(map[string]any)
		if !ok {
			return "", false
		}
		var parts []string
		for _, f := range t.Fields {
			if x, ok := m[f.Name]; ok && x != nil {
				parts = append(parts, f.Name+"="+schema.QuoteWord(valueTextIn(f.Type, x, mode), true))
			}
		}
		return strings.Join(parts, " "), true
	case "list":
		// A list of records is one record after another, each on its own, split by a semicolon.
		if t.Elem == nil || t.Elem.Kind != "record" {
			return "", false
		}
		items, ok := v.([]any)
		if !ok {
			return "", false
		}
		parts := make([]string, len(items))
		for i, it := range items {
			parts[i] = valueTextIn(*t.Elem, it, mode)
		}
		return strings.Join(parts, "; "), true
	}
	return "", false
}

// ageText is a time in a table: how long ago if under a day, else the date.
func ageText(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case d < 0:
		return t.In(time.Local).Format("2006-01-02 15:04:05")
	case d < 24*time.Hour:
		d = d.Truncate(time.Minute)
		if d == 0 {
			return "now"
		}
		return schema.FormatDuration(d) + " ago"
	}
	return t.In(time.Local).Format("2006-01-02")
}

func numberOf(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

func scaledText(t TypeMeta, f float64, mode textMode) string {
	switch t.Unit {
	case "bytes":
		return scale(f, 1024, []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}, " ")
	case "bytes-whole":
		return strconv.FormatInt(int64(math.Round(f)), 10)
	case "bits":
		return scale(f, 1000, []string{"bit", "kbit", "Mbit", "Gbit", "Tbit"}, " ")
	case "bit/s":
		return scale(f, 1000, []string{"bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"}, " ")
	case "byte/s":
		return scale(f, 1000, []string{"byte/s", "kbyte/s", "Mbyte/s", "Gbyte/s", "Tbyte/s"}, " ")
	case "packet/s":
		return scale(f, 1000, []string{"packet/s", "kpacket/s", "Mpacket/s", "Gpacket/s"}, " ")
	case "percent":
		return num(f, t.Places) + " %"
	case "celsius":
		return num(f, t.Places) + " " + celsiusWord()
	case "rpm":
		return num(f, t.Places) + " rpm"
	case "volt":
		return num(f, t.Places) + " V"
	case "watt":
		return num(f, t.Places) + " W"
	case "hz":
		return hzText(f)
	case "ratio":
		return strconv.FormatFloat(f, 'f', 2, 64) + "x"
	case "us", "ms", "s":
		return num(f, t.Places) + " " + t.Unit
	}
	// packets, count and anything without a scale: the integer, grouped in a table cell.
	s := num(f, t.Places)
	if mode == modeTable {
		return group(s)
	}
	return s
}

// hzText is a frequency as a person reads a clock (A-4663): megahertz at the least, whole below 1000 MHz and
// gigahertz with one decimal from there, so 599976 kHz is 600 MHz and 2.4 GHz is never 2400 MHz. A frequency
// below 1 MHz, which no processor clock is, keeps its hertz.
func hzText(f float64) string {
	mhz := f / 1e6
	switch {
	case math.Abs(f) < 1e6:
		return num(f, 0) + " Hz"
	case math.Abs(mhz) >= 1000:
		return strconv.FormatFloat(mhz/1000, 'f', 1, 64) + " GHz"
	}
	return num(math.Round(mhz), 0) + " MHz"
}

// envFunc reads the environment, replaced in tests.
var envFunc = os.Getenv

// celsiusWord is the degree sign where the terminal can show it.
func celsiusWord() string {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := envFunc(k); v != "" {
			if strings.Contains(strings.ToUpper(v), "UTF-8") || strings.Contains(strings.ToUpper(v), "UTF8") {
				return "\u00b0C"
			}
			return "C"
		}
	}
	return "C"
}

func num(f float64, places int) string {
	return strconv.FormatFloat(f, 'f', places, 64)
}

// scale writes f in the largest multiple that keeps it at 1 or more, to three significant figures,
// with no decimals below 1000 of the base unit.
func scale(f float64, base float64, units []string, sep string) string {
	i := 0
	neg := f < 0
	a := math.Abs(f)
	for a >= base && i < len(units)-1 {
		a /= base
		i++
	}
	var s string
	switch {
	case i == 0:
		s = strconv.FormatFloat(a, 'f', 0, 64)
	case a >= 100:
		s = strconv.FormatFloat(a, 'f', 0, 64)
	case a >= 10:
		s = strconv.FormatFloat(a, 'f', 1, 64)
	default:
		s = strconv.FormatFloat(a, 'f', 2, 64)
	}
	if neg {
		s = "-" + s
	}
	return s + sep + units[i]
}

func group(s string) string {
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	frac := ""
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s, frac = s[:i], s[i:]
	}
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	out := b.String() + frac
	if neg {
		out = "-" + out
	}
	return out
}

// compareStatus orders two texts of a typed status kind. a is the field's plain text. b is what was
// typed: a number, a size such as 10M, a duration such as 1d, or an instant. ok is false for any
// other kind.
func compareStatus(t TypeMeta, a, b string) (n int, ok bool, err error) {
	switch t.Kind {
	case "gauge", "counter", "id":
		x, e1 := strconv.ParseFloat(a, 64)
		y, e2 := typedAmount(t, b)
		if e2 != nil {
			return 0, true, fmt.Errorf("%q isn't a number or a size", b)
		}
		if e1 != nil {
			return 0, true, fmt.Errorf("%q isn't a number", a)
		}
		return cmpFloat(x, y), true, nil
	case "timespan":
		x, e1 := spanSeconds(t, a)
		y, e2 := typedSpan(b)
		if e2 != nil {
			return 0, true, fmt.Errorf("%q isn't a duration", b)
		}
		if e1 != nil {
			return 0, true, fmt.Errorf("%q isn't a length of time", a)
		}
		return cmpFloat(x, y), true, nil
	case "time":
		x, e1 := time.Parse(time.RFC3339Nano, a)
		if e1 != nil {
			return 0, true, fmt.Errorf("%q isn't a time", a)
		}
		// A duration on the right is an age: last-change<1h is within the last hour.
		if d, e := schema.ParseDuration(b); e == nil {
			return cmpFloat(float64(nowFunc().Sub(x)), float64(d)), true, nil
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02"} {
			if y, e := time.ParseInLocation(layout, b, time.Local); e == nil {
				return cmpFloat(float64(x.UnixNano()), float64(y.UnixNano())), true, nil
			}
		}
		return 0, true, fmt.Errorf("%q isn't a duration or a time", b)
	}
	return 0, false, nil
}

// typedAmount reads what was typed against a number: plain, or scaled as a size is for bytes and
// as a rate is for the rest.
func typedAmount(t TypeMeta, b string) (float64, error) {
	if f, err := strconv.ParseFloat(b, 64); err == nil {
		return f, nil
	}
	var v schema.Value
	var err error
	if t.Unit == "bytes" || t.Unit == "bytes-whole" || t.Unit == "byte/s" {
		v, err = schema.Size(0, math.MaxInt64).Normalize(b)
	} else {
		v, err = schema.Rate(0, math.MaxInt64).Normalize(b)
	}
	if err != nil {
		return 0, err
	}
	return float64(v.Int()), nil
}

func spanSeconds(t TypeMeta, a string) (float64, error) {
	if a == schema.Unlimited {
		return math.Inf(1), nil
	}
	f, err := strconv.ParseFloat(a, 64)
	if err == nil && t.Unit == "ms" {
		f /= 1000
	}
	return f, err
}

func typedSpan(b string) (float64, error) {
	if b == schema.Unlimited {
		return math.Inf(1), nil
	}
	if f, err := strconv.ParseFloat(b, 64); err == nil {
		return f, nil
	}
	d, err := schema.ParseDuration(b)
	return d.Seconds(), err
}
