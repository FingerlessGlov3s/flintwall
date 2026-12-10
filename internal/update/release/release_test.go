package release

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trust"
)

func gen(t *testing.T) sign.SecretKey {
	t.Helper()
	k, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func manifest(channel string) *Manifest {
	return &Manifest{
		Product: "flintwall", Arch: "x86_64", Version: "1.4.2", Channel: channel, Counter: 12,
		Released: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC), Severity: "security", Advisories: []string{"CVE-2026-0001"},
		Alpine: "v3.24", AlpineEOL: time.Date(2028, 6, 1, 0, 0, 0, 0, time.UTC), Kernel: "6.18.60-0-lts", ZFS: "2.4.4",
		ZBMVersion: "v3.1.0", ZBMZFS: "2.4.0", ZBMSHA256: strings.Repeat("ab", 32), PoolCompat: []string{"openzfs-2.3-linux"},
		Schema: 3, AddonAPI: 1, AddonAPIMin: 1, MinPrevious: "1.2.0", SteppingStone: "1.2.5", ExtractedSize: 160 << 20,
		ESPBytes: 70 << 20, MinRAM: 2 << 30, CmdlineAdd: []string{"foo=1"}, BuildCommit: "c614f5a",
	}
}

func pack(t *testing.T, m *Manifest, chain []trust.Statement, payload []byte, signers ...sign.SecretKey) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Pack(&out, m, chain, bytes.NewReader(payload), signers); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func setOf(keys ...trust.Key) *trust.Set { return trust.New(keys) }

func imageKey(sk sign.SecretKey, channels ...string) trust.Key {
	return trust.Key{Public: sk.Public(), Roles: []string{trust.RoleImage, trust.RoleKeychain}, Channels: channels, Source: "image"}
}

func open(file []byte, set *trust.Set) (*Header, error) {
	h, err := Open(bytes.NewReader(file), set)
	if err != nil {
		return nil, err
	}
	return h, h.Payload(bytes.NewReader(file), int64(len(file)))
}

func TestPackAndOpen(t *testing.T) {
	k := gen(t)
	payload := bytes.Repeat([]byte("payload "), 1000)
	file := pack(t, manifest("testing"), nil, payload, k)
	h, err := open(file, setOf(imageKey(k, "testing")))
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	m := h.Manifest
	if m.Version != "1.4.2" || m.Counter != 12 || m.PayloadSize != int64(len(payload)) || !m.Released.Equal(manifest("").Released) ||
		m.SteppingStone != "1.2.5" || len(m.CmdlineAdd) != 1 || m.AlpineEOL.Year() != 2028 || h.Signer.Public.ID != k.ID {
		t.Errorf("%+v", m)
	}
	if !bytes.Equal(file[PayloadOffset:], payload) || PayloadOffset != 75792 {
		t.Errorf("the payload isn't at %d", PayloadOffset)
	}
	if err := h.CheckArch("x86_64"); err != nil {
		t.Error(err)
	}
	if err := h.CheckArch("aarch64"); Code(err) != ErrArch {
		t.Errorf("another arch: %v", err)
	}
	// By hand: the manifest block and its .minisig check with the public key alone.
	mb, sigs := h.Minisig()
	s, err := sign.ParseMinisig(sigs[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Public().Verify(mb, s); err != nil {
		t.Errorf("checked by hand: %v", err)
	}
}

// T-UPD-3's unit half: each part of the file changed by one byte is refused, with its code, and the
// untampered file is the control above.
func TestTamperedFilesAreRefused(t *testing.T) {
	k := gen(t)
	payload := bytes.Repeat([]byte("x"), 4096)
	file := pack(t, manifest("testing"), nil, payload, k)
	set := func() *trust.Set { return setOf(imageKey(k, "testing")) }
	cases := []struct {
		name string
		at   int
		code string
	}{
		{"magic", 0, ErrFormat},
		{"format version", 9, ErrFormat},
		{"reserved", 12, ErrFormat},
		{"slot's algorithm", HeaderSize, ErrFormat},
		{"slot's key id", HeaderSize + 3, ErrKey},
		{"slot's signature", HeaderSize + 20, ErrSig},
		{"slot's trusted comment", HeaderSize + 80, ErrSig},
		{"slot's padding", HeaderSize + 500, ErrFormat},
		{"empty slot", HeaderSize + sign.SlotSize + 5, ErrFormat},
		{"key-chain block", KeychainOffset + 100, ErrFormat},
		{"key-chain block's last byte", ManifestOffset - 1, ErrFormat},
		{"manifest", ManifestOffset + 10, ErrSig},
		{"manifest's padding", ManifestOffset + ManifestSize - 1, ErrSig},
		{"payload's first byte", PayloadOffset, ErrPayload},
		{"payload's last byte", len(file) - 1, ErrPayload},
	}
	for _, c := range cases {
		bad := append([]byte{}, file...)
		bad[c.at] ^= 0x01
		_, err := open(bad, set())
		if Code(err) != c.code {
			t.Errorf("%s changed: %v, want %s", c.name, err, c.code)
		}
	}
	if _, err := open(file[:len(file)-1], set()); Code(err) != ErrPayload || !strings.Contains(err.Error(), "cut short") {
		t.Errorf("truncated payload: %v", err)
	}
	if _, err := open(file[:PayloadOffset-1], set()); Code(err) != ErrFormat {
		t.Errorf("truncated header: %v", err)
	}
	if _, err := open(file[:10], set()); Code(err) != ErrFormat {
		t.Errorf("ten bytes: %v", err)
	}
	if _, err := open(append(append([]byte{}, file...), 0), set()); Code(err) != ErrPayload {
		t.Errorf("a byte after the payload: %v", err)
	}
	// The format version a newer build would write, refused from the first 16 bytes alone.
	newer := append([]byte{}, file[:HeaderSize]...)
	newer[9] = 2
	if _, err := ReadFormat(newer); Code(err) != ErrFormat || !strings.Contains(err.Error(), "stepping-stone") {
		t.Errorf("format 2: %v", err)
	}
}

func TestKeysAndChannels(t *testing.T) {
	k, other := gen(t), gen(t)
	file := pack(t, manifest("stable"), nil, []byte("p"), k)
	// Signed by a key the box doesn't know.
	if _, err := open(file, setOf(imageKey(other, "testing", "stable"))); Code(err) != ErrKey {
		t.Errorf("an unknown key: %v", err)
	}
	// A testing key can't sign a stable image.
	if _, err := open(file, setOf(imageKey(k, "testing"))); Code(err) != ErrKey || !strings.Contains(err.Error(), "stable") {
		t.Errorf("a testing key on a stable image: %v", err)
	}
	// An index key can't sign an image.
	idx := trust.Key{Public: k.Public(), Roles: []string{trust.RoleIndex}, Source: "image"}
	if _, err := open(file, setOf(idx)); Code(err) != ErrKey {
		t.Errorf("an index key: %v", err)
	}
	// The control: a stable key.
	if _, err := open(file, setOf(imageKey(k, "testing", "stable"))); err != nil {
		t.Errorf("control: %v", err)
	}
	// Two signatures, one unknown: the trusted one carries it.
	both := pack(t, manifest("testing"), nil, []byte("p"), other, k)
	if h, err := open(both, setOf(imageKey(k, "testing"))); err != nil || h.Signer.Public.ID != k.ID {
		t.Errorf("two signatures: %v", err)
	}
	// Five signers don't fit.
	var out bytes.Buffer
	if err := Pack(&out, manifest("testing"), nil, bytes.NewReader([]byte("p")), []sign.SecretKey{k, k, k, k, k}); err == nil {
		t.Error("five signatures were packed")
	}
}

// A box that never saw a rotation installs a file signed only by the new key, from the file's own
// key-chain block (A-602), and a file signed by a revoked key is refused (T-UPD-9's unit half).
func TestKeyChainInTheFile(t *testing.T) {
	k1, k2 := gen(t), gen(t)
	all := []string{trust.RoleImage, trust.RoleIndex, trust.RoleKeychain}
	addK2 := trust.Statement{Seq: 1, Action: "add", Key: trust.Key{Public: k2.Public(), Roles: all, Channels: []string{"testing"}}, Time: time.Now()}
	_ = addK2.SignStatement(k1)
	_ = addK2.SignStatement(k2)
	revK1 := trust.Statement{Seq: 2, Action: "revoke", Key: trust.Key{Public: k1.Public()}, Time: time.Now()}
	_ = revK1.SignStatement(k2)
	chain := []trust.Statement{addK2, revK1}

	box := func() *trust.Set {
		return setOf(trust.Key{Public: k1.Public(), Roles: all, Channels: []string{"testing"}, Source: "image"})
	}
	newer := pack(t, manifest("testing"), chain, []byte("p"), k2)
	set := box()
	h, err := open(newer, set)
	if err != nil {
		t.Fatalf("a file signed by a key the chain adds: %v", err)
	}
	if h.Signer.Public.ID != k2.ID || set.Seq != 2 || len(set.Applied) != 2 {
		t.Errorf("signer %s, seq %d", h.Signer.Public.ID, set.Seq)
	}
	// The control: with no chain in the file, the same key is unknown.
	if _, err := open(pack(t, manifest("testing"), nil, []byte("p"), k2), box()); Code(err) != ErrKey {
		t.Errorf("no chain: %v", err)
	}
	// Signed by the revoked key, carrying the chain that revokes it.
	old := pack(t, manifest("testing"), chain, []byte("p"), k1)
	if _, err := open(old, box()); Code(err) != ErrKey || !strings.Contains(err.Error(), "revoked") {
		t.Errorf("a revoked key: %v", err)
	}
	// A valid statement written into a file's key-chain block after signing: it walks, and the file
	// is still refused, as the manifest names the block's hash.
	plain := pack(t, manifest("testing"), nil, []byte("p"), k1)
	if _, err := open(plain, box()); err != nil {
		t.Fatalf("control: %v", err)
	}
	text, _ := trust.EncodeChain([]trust.Statement{addK2})
	copy(plain[KeychainOffset:], text)
	if _, err := open(plain, box()); Code(err) != ErrSig || !strings.Contains(err.Error(), "key-chain block") {
		t.Errorf("a key chain added after signing: %v", err)
	}
	// A chain that doesn't verify is said, and the file still fails on its key.
	broken := addK2
	broken.Sigs = broken.Sigs[1:]
	bad := pack(t, manifest("testing"), []trust.Statement{broken}, []byte("p"), k2)
	if _, err := open(bad, box()); Code(err) != ErrKey || !strings.Contains(err.Error(), "key chain stopped") {
		t.Errorf("a broken chain: %v", err)
	}
}

func TestManifestStrict(t *testing.T) {
	m := manifest("testing")
	m.PayloadSize, m.PayloadSHA256, m.KeychainSHA256 = 1, strings.Repeat("0", 64), strings.Repeat("1", 64)
	text := string(m.Encode())
	if _, err := ParseManifest([]byte(text)); err != nil {
		t.Fatalf("control: %v", err)
	}
	m.Extra = map[string]string{"future-field": "kept"}
	if back, err := ParseManifest(m.Encode()); err != nil || back.Extra["future-field"] != "kept" {
		t.Errorf("an unknown field is kept: %v %v", back, err)
	}
	for name, bad := range map[string]string{
		"a field twice":      text + "version=1.4.3\n",
		"no version":         strings.Replace(text, "version=1.4.2\n", "", 1),
		"bad channel":        strings.Replace(text, "channel=testing", "channel=nightly", 1),
		"bad counter":        strings.Replace(text, "counter=12", "counter=-1", 1),
		"bad hash":           strings.Replace(text, "payload-sha256=0000", "payload-sha256=XXXX", 1),
		"bad severity":       strings.Replace(text, "severity=security", "severity=urgent", 1),
		"another manifest":   strings.Replace(text, "manifest=1", "manifest=2", 1),
		"a control char":     strings.Replace(text, "kernel=6.18.60-0-lts", "kernel=6.18\x07", 1),
		"bad cmdline":        strings.Replace(text, "cmdline-add=foo=1", "cmdline-add=foo=$(reboot)", 1),
		"a NUL inside":       strings.Replace(text, "\nkernel", "\x00\nkernel", 1),
		"not key=value":      text + "hello\n",
		"bad pool-compat":    strings.Replace(text, "pool-compat=openzfs-2.3-linux", "pool-compat=../../etc", 1),
		"bad stepping-stone": strings.Replace(text, "stepping-stone=1.2.5", "stepping-stone=latest", 1),
	} {
		if _, err := ParseManifest([]byte(bad)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// A-810: the floor is signed with the rest, read back, and refused where it can't be right: above
// the release's own version, which would refuse itself, or at it on anything but a security release.
func TestSecurityFloorInManifest(t *testing.T) {
	base := func(sev, floor string) []byte {
		m := manifest("testing")
		m.PayloadSize, m.PayloadSHA256, m.KeychainSHA256 = 1, strings.Repeat("0", 64), strings.Repeat("1", 64)
		m.Severity, m.SecurityFloor = sev, floor
		return m.Encode()
	}
	for _, c := range []struct {
		sev, floor string
		ok         bool
	}{
		{"security", "", true}, {"security", "1.4.2", true}, {"bugfix", "1.4.1", true}, {"feature", "1.3.0", true},
		{"bugfix", "1.4.2", false}, {"security", "1.4.3", false}, {"security", "1.5.0-rc1", false}, {"bugfix", "latest", false},
	} {
		m, err := ParseManifest(base(c.sev, c.floor))
		switch {
		case c.ok && (err != nil || m.SecurityFloor != c.floor):
			t.Errorf("%s with floor %q: %v, read %q", c.sev, c.floor, err, m.SecurityFloor)
		case !c.ok && err == nil:
			t.Errorf("%s with floor %q was accepted", c.sev, c.floor)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.4.2", "1.4.2", 0}, {"1.4.2", "1.4.10", -1}, {"1.10.0", "1.9.9", 1}, {"1.4.0-rc1", "1.4.0", -1},
		{"1.4.0", "1.4.0-rc1", 1}, {"1.4.0-rc1", "1.4.0-rc2", -1},
		// Digits inside a pre-release compare as numbers, not text.
		{"1.4.0-rc2", "1.4.0-rc10", -1}, {"1.4.0-rc10", "1.4.0-rc2", 1}, {"1.4.0-rc10", "1.4.0-rc10", 0},
		{"1.4.0-beta.2", "1.4.0-beta.11", -1}, {"1.4.0-beta", "1.4.0-beta.1", -1}, {"1.4.0-alpha9", "1.4.0-beta1", -1},
		{"1.4.0-rc01", "1.4.0-rc1", -1}, {"2.0.0", "1.99.99", 1},
	} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// A release stamped before 2020 (a build with no SOURCE_DATE_EPOCH made 1970) reads as
// ancient to the index, which rates it critical; the manifest is refused, and the next year is the control.
func TestManifestRefusesAnImplausibleReleaseTime(t *testing.T) {
	for _, c := range []struct {
		at time.Time
		ok bool
	}{
		{time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC), true},
		{time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), true},
		{time.Date(2019, 12, 31, 23, 59, 59, 0, time.UTC), false},
		{time.Unix(1, 0).UTC(), false},
	} {
		m := manifest("testing")
		m.Released = c.at
		k := gen(t)
		var out bytes.Buffer
		err := Pack(&out, m, nil, bytes.NewReader([]byte("payload")), []sign.SecretKey{k})
		if c.ok != (err == nil) {
			t.Errorf("released %s: err %v, want ok=%v", c.at, err, c.ok)
		}
	}
}
