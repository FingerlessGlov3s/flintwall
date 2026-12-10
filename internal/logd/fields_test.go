package logd

import (
	"bytes"
	"encoding/json"
	"testing"
)

// A-761: Fields' JSON is encoding/json's, byte for byte, for every kind of string a field can hold:
// plain ASCII takes the quick way, and anything JSON escapes takes encoding/json's. The control is
// that the strings below include ones where quoting them as they are would be wrong, so the quick way
// taken for all of them would fail.
func TestFieldsJSONIsEncodingJSONs(t *testing.T) {
	values := []string{"", "connection-start", "192.0.2.10:40000", "[2001:db8::10]:5353", `say "hi"`, `back\slash`, "<script>&", "tab\there",
		"line\nbreak", "\x00\x1f", "Société Example", "日本", "emoji 🙂", "sep\u2028arator", "bad \xff utf-8", "del\x7f", "ok ~!@#$%^*()_+-={}[]|:;',.?/"}
	wrongIfQuotedAsIs := 0
	for _, v := range values {
		f := Fields{{K: "k-" + v, V: v}, {K: "plain", V: "value"}}
		got, _ := f.MarshalJSON()
		var want bytes.Buffer
		want.WriteByte('{')
		for i, kv := range f {
			if i > 0 {
				want.WriteByte(',')
			}
			k, _ := json.Marshal(kv.K)
			val, _ := json.Marshal(kv.V)
			want.Write(k)
			want.WriteByte(':')
			want.Write(val)
		}
		want.WriteByte('}')
		if !bytes.Equal(got, want.Bytes()) {
			t.Errorf("%q:\n got  %s\n want %s", v, got, want.Bytes())
		}
		if q, _ := json.Marshal(v); string(q) != `"`+v+`"` {
			wrongIfQuotedAsIs++
		}
	}
	if wrongIfQuotedAsIs < 8 {
		t.Errorf("only %d values need escaping, so the comparison proves little", wrongIfQuotedAsIs)
	}
}
