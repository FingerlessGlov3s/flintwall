package schema

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// The text form of values, as the CLI types them and an export writes them: one grammar for
// both, so an export reads back as what it says.
//
//   - Words are split on spaces. A double-quoted part may hold spaces and Go escapes, so
//     name="a b \"c\"" is one word.
//   - A list is items joined by commas, each item quoted if it holds a comma, a space or a
//     quote.
//   - yes and no are booleans, numbers are numbers, and references are names.

// Tokenize splits a line into words.
func Tokenize(line string) ([]string, error) {
	var out []string
	var cur strings.Builder
	have := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case ch == '"':
			end := closingQuote(line, i)
			if end < 0 {
				return nil, errors.New("unclosed quote")
			}
			s, err := strconv.Unquote(line[i : end+1])
			if err != nil {
				return nil, errors.New("a quoted value has a bad escape")
			}
			cur.WriteString(s)
			have = true
			i = end
		case ch == ' ' || ch == '\t':
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(ch)
			have = true
		}
	}
	if have {
		out = append(out, cur.String())
	}
	return out, nil
}

// closingQuote finds the quote ending one that starts at i, past escaped quotes.
func closingQuote(s string, i int) int {
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '"':
			return j
		}
	}
	return -1
}

// SplitList splits a list's text into items. A quoted item may hold commas. The quotes are
// kept off: Tokenize has already removed a word's own quotes, so a list item that needed
// them was written \"...\" inside the word, and comes back here as "...".
func SplitList(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case ch == '"':
			end := closingQuote(s, i)
			if end < 0 {
				cur.WriteString(s[i:])
				i = len(s)
				continue
			}
			if u, err := strconv.Unquote(s[i : end+1]); err == nil {
				cur.WriteString(u)
			} else {
				cur.WriteString(s[i : end+1])
			}
			i = end
		case ch == ',':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}
	return append(out, cur.String())
}

// QuoteWord quotes a value for a command line if it needs it: an empty value, or one with
// spaces, quotes, backslashes, = or #. A list item is also quoted for a comma.
func QuoteWord(s string, item bool) string {
	special := " \t\"'\\=#"
	if item {
		special += ","
	}
	if s != "" && !strings.ContainsAny(s, special) && !strings.ContainsAny(s, "\r\n") && plainText(s) {
		return s
	}
	return strconv.Quote(s)
}

// TextInput turns a typed word into what a type's Normalize takes. A reference stays a
// name, for the engine to resolve. Anything a type can't use is passed as text, so the type is
// what refuses it, with its own message.
func TextInput(t Type, text string) any {
	switch tt := t.(type) {
	case OrType:
		for _, w := range tt.Words {
			if w == text {
				return text
			}
		}
		return TextInput(tt.Elem, text)
	case IntType:
		if _, err := strconv.ParseInt(text, 10, 64); err == nil {
			return json.Number(text)
		}
	case SizeType, RateType:
		if _, err := strconv.ParseInt(text, 10, 64); err == nil {
			return json.Number(text)
		}
	case BoolType:
		switch text {
		case "yes", "true":
			return true
		case "no", "false":
			return false
		}
	case ListType:
		items := []any{}
		for _, part := range SplitList(text) {
			items = append(items, TextInput(tt.Elem, part))
		}
		return items
	}
	return text
}

// plainText says whether strconv.Quote would write s as it is: no character in it that is not
// printable, such as the left-to-right mark, which a schema allows and a surface that shows text
// may rewrite. Quoted, it is written as an escape that survives however it is shown, and reads back
// as the same value.
func plainText(s string) bool {
	q := strconv.Quote(s)
	return q[1:len(q)-1] == s
}
