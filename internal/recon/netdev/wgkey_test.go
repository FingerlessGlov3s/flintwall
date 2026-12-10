package netdev

import (
	"encoding/base64"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestDecodeKeyReadsAKeyWithoutCopyingItToAString(t *testing.T) {
	var want wgtypes.Key
	for i := range want {
		want[i] = byte(i*7 + 1)
	}
	text := []byte(base64.StdEncoding.EncodeToString(want[:]))
	got, err := decodeKey(text)
	if err != nil || got != want {
		t.Fatalf("decoded %x, %v; want %x", got, err, want)
	}
	// A trailing newline, as a secret file may have, is skipped by base64 itself.
	if got, err := decodeKey(append(append([]byte{}, text...), '\n')); err != nil || got != want {
		t.Errorf("with a newline: %x, %v", got, err)
	}
	// The point: no allocation, so no string copy of the secret is left for the collector.
	if n := testing.AllocsPerRun(100, func() { decodeKey(text) }); n != 0 {
		t.Errorf("decodeKey allocates %v times: the key text is copied somewhere it can't be cleared", n)
	}
	// Controls: what isn't a 32-byte key is refused.
	for name, bad := range map[string]string{
		"short":   base64.StdEncoding.EncodeToString(want[:16]),
		"long":    base64.StdEncoding.EncodeToString(append(want[:], 1, 2)),
		"not b64": "!!!!" + string(text[4:]),
		"empty":   "",
		"huge":    string(make([]byte, 5000)),
	} {
		if _, err := decodeKey([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestClearPSK(t *testing.T) {
	k := wgtypes.Key{1, 2, 3}
	cfg := wgtypes.PeerConfig{PresharedKey: &k}
	clearPSK(&cfg)
	if k != (wgtypes.Key{}) {
		t.Errorf("the key is still there: %x", k)
	}
	clearPSK(&wgtypes.PeerConfig{}) // no key: nothing to do, and no panic
}
