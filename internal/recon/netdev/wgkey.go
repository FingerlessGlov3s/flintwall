package netdev

import (
	"encoding/base64"
	"errors"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var errNotWGKey = errors.New("the stored key isn't a WireGuard key")

// decodeKey reads a WireGuard key from its base64 text without making a string of it: a string
// is immutable and stays on the heap until the collector gets to it, where clearing the bytes
// would not reach it. It decodes into a buffer on the stack and clears that. The text
// is the caller's to clear.
func decodeKey(plain []byte) (wgtypes.Key, error) {
	var buf [64]byte
	defer clear(buf[:])
	if len(plain) > 2*base64.StdEncoding.EncodedLen(wgtypes.KeyLen) {
		return wgtypes.Key{}, errNotWGKey
	}
	n, err := base64.StdEncoding.Decode(buf[:], plain)
	if err != nil || n != wgtypes.KeyLen {
		return wgtypes.Key{}, errNotWGKey
	}
	var k wgtypes.Key
	copy(k[:], buf[:n])
	return k, nil
}

// clearPSK wipes the preshared key a peer's config carries, once it has been sent.
func clearPSK(cfg *wgtypes.PeerConfig) {
	if cfg.PresharedKey != nil {
		clear(cfg.PresharedKey[:])
	}
}
