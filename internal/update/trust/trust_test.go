package trust

import (
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/sign"
)

func gen(t *testing.T) sign.SecretKey {
	t.Helper()
	k, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func projectKey(sk sign.SecretKey, roles, channels []string) Key {
	return Key{Public: sk.Public(), Roles: roles, Channels: channels, Source: "image"}
}

func add(t *testing.T, seq int, k Key, signers ...sign.SecretKey) Statement {
	t.Helper()
	s := Statement{Seq: seq, Action: "add", Key: k, Time: time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)}
	for _, sk := range signers {
		if err := s.SignStatement(sk); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func revoke(t *testing.T, seq int, p sign.PublicKey, signers ...sign.SecretKey) Statement {
	t.Helper()
	s := Statement{Seq: seq, Action: "revoke", Key: Key{Public: p}, Time: time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)}
	for _, sk := range signers {
		if err := s.SignStatement(sk); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

var all = []string{RoleImage, RoleIndex, RoleKeychain}

// A box two rotations behind follows both, and ends trusting only the newest key, which is what an
// offline install of a much newer file needs (T-UPD-9's unit half).
func TestWalkFollowsRotations(t *testing.T) {
	k1, k2, k3 := gen(t), gen(t), gen(t)
	chain := []Statement{
		add(t, 1, projectKey(k2, all, []string{"testing"}), k1, k2),
		revoke(t, 2, k1.Public(), k2, k1),
		add(t, 3, projectKey(k3, all, []string{"testing", "stable"}), k2, k3),
		revoke(t, 4, k2.Public(), k3),
	}
	text, err := EncodeChain(chain)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseChain(text)
	if err != nil {
		t.Fatal(err)
	}
	s := New([]Key{projectKey(k1, all, []string{"testing"})})
	if err := s.Walk(parsed); err != nil {
		t.Fatal(err)
	}
	if s.Seq != 4 || len(s.Applied) != 4 {
		t.Errorf("seq %d, applied %d", s.Seq, len(s.Applied))
	}
	if _, ok := s.Lookup(k1.ID); ok {
		t.Error("k1 is still trusted after its revocation")
	}
	if _, ok := s.Lookup(k2.ID); ok {
		t.Error("k2 is still trusted after its revocation")
	}
	k, ok := s.Lookup(k3.ID)
	if !ok || !k.Can(RoleImage, "stable") || k.Source != "keychain 3" {
		t.Errorf("k3: %+v %v", k, ok)
	}
	if n, ok := s.Revoked(k1.ID); !ok || n != 2 {
		t.Errorf("k1 revoked by %d %v", n, ok)
	}
	// Walking again, with the stored chain first and the same statements from a file, changes nothing.
	again := New([]Key{projectKey(k1, all, []string{"testing"})})
	if err := again.Walk(append(append([]Statement{}, chain...), chain...)); err != nil || again.Seq != 4 {
		t.Errorf("walking twice: %v, seq %d", err, again.Seq)
	}
}

func TestWalkRefuses(t *testing.T) {
	k1, k2, stranger := gen(t), gen(t), gen(t)
	base := func() *Set { return New([]Key{projectKey(k1, all, []string{"testing"})}) }
	newKey := projectKey(k2, all, []string{"testing"})

	cases := []struct {
		name  string
		chain []Statement
		want  string
	}{
		{"signed by the incoming key alone", []Statement{add(t, 1, newKey, k2)}, "isn't signed by a key trusted"},
		{"signed by the old key alone", []Statement{add(t, 1, newKey, k1)}, "also be signed by the key it adds"},
		{"signed by a stranger and the new key", []Statement{add(t, 1, newKey, stranger, k2)}, "isn't signed by a key trusted"},
		{"a gap", []Statement{add(t, 2, newKey, k1, k2)}, "statement 1 is missing"},
		{"revoking the last chain key", []Statement{revoke(t, 1, k1.Public(), k1)}, "no key that can sign the chain"},
		{"revoking an unknown key", []Statement{revoke(t, 1, stranger.Public(), k1)}, "isn't a project key"},
	}
	for _, c := range cases {
		s := base()
		err := s.Walk(c.chain)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if _, ok := s.Lookup(k2.ID); ok && c.name != "a gap" {
			t.Errorf("%s: k2 became trusted", c.name)
		}
	}
	// The control: the same add with both signatures goes in.
	s := base()
	if err := s.Walk([]Statement{add(t, 1, newKey, k1, k2)}); err != nil {
		t.Fatalf("control: %v", err)
	}

	// A key whose role doesn't include the chain can't sign it.
	imageOnly := New([]Key{projectKey(k1, []string{RoleImage}, []string{"testing"})})
	if err := imageOnly.Walk([]Statement{add(t, 1, newKey, k1, k2)}); err == nil {
		t.Error("a key without the keychain role signed the chain")
	}

	// A signature moved from another statement doesn't count: its trusted comment names the other.
	s1 := add(t, 1, newKey, k1, k2)
	other := add(t, 1, projectKey(stranger, all, []string{"testing"}), k1, stranger)
	s1.Sigs = []sign.Signature{other.Sigs[0], s1.Sigs[1]}
	if err := base().Walk([]Statement{s1}); err == nil {
		t.Error("a signature from another statement was accepted")
	}

	// A revoked key can't come back, by the chain or as an operator key.
	s = base()
	k3 := gen(t)
	if err := s.Walk([]Statement{
		add(t, 1, newKey, k1, k2),
		revoke(t, 2, k1.Public(), k2),
		add(t, 3, projectKey(k1, all, []string{"testing"}), k2, k1),
	}); err == nil || !strings.Contains(err.Error(), "revoked by statement 2") {
		t.Errorf("re-adding a revoked key: %v", err)
	}
	if err := s.AddOperator([]Key{{Public: k1.Public(), Roles: []string{RoleImage}, Channels: []string{"testing"}}}); err == nil {
		t.Error("a revoked key came back as an operator key")
	}
	if err := s.AddOperator([]Key{{Public: k3.Public(), Roles: []string{RoleKeychain}}}); err == nil {
		t.Error("an operator key may sign the chain")
	}
	if err := s.AddOperator([]Key{{Public: k3.Public(), Roles: []string{RoleImage}, Channels: []string{"testing"}}}); err != nil {
		t.Errorf("control, an operator key: %v", err)
	}
	// An operator key can't sign the chain however it got its roles.
	s2 := New([]Key{projectKey(k1, all, []string{"testing"})})
	_ = s2.AddOperator([]Key{{Public: k3.Public(), Roles: []string{RoleImage}, Channels: []string{"testing"}}})
	if err := s2.Walk([]Statement{add(t, 1, newKey, k3, k2)}); err == nil {
		t.Error("an operator key signed the chain")
	}
}

func TestTwoStatementsWithOneNumber(t *testing.T) {
	k1, k2, k3 := gen(t), gen(t), gen(t)
	s := New([]Key{projectKey(k1, all, []string{"testing"})})
	err := s.Walk([]Statement{add(t, 1, projectKey(k2, all, []string{"testing"}), k1, k2), add(t, 1, projectKey(k3, all, []string{"testing"}), k1, k3)})
	if err == nil || !strings.Contains(err.Error(), "two different statements") {
		t.Errorf("%v", err)
	}
}

func TestChannels(t *testing.T) {
	k := Key{Roles: []string{RoleImage, RoleIndex}, Channels: []string{"testing"}}
	if !k.Can(RoleImage, "testing") || k.Can(RoleImage, "stable") || !k.Can(RoleIndex, "") || k.Can(RoleKeychain, "") {
		t.Error("Can is wrong")
	}
}

func TestParseList(t *testing.T) {
	k1, k2 := gen(t), gen(t)
	text := "# the project's first keys\n" +
		"key=" + k1.Public().String() + " roles=image,index,keychain channels=testing name=testing-2026\n\n" +
		"key=" + k2.Public().String() + " roles=index\n"
	keys, err := ParseList(text, "image", AllRoles)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0].Name != "testing-2026" || !keys[0].Can(RoleImage, "testing") || keys[1].Can(RoleImage, "testing") {
		t.Errorf("%+v", keys)
	}
	back, err := ParseList(keys[0].String()+"\n"+keys[1].String(), "image", AllRoles)
	if err != nil || len(back) != 2 {
		t.Errorf("round trip: %v", err)
	}
	for _, bad := range []string{
		"key=" + k1.Public().String() + " roles=image",                                               // no channels
		"key=" + k1.Public().String() + " roles=index channels=testing",                              // channels on an index key
		"key=" + k1.Public().String() + " roles=image channels=nightly",                              // unknown channel
		"key=" + k1.Public().String() + " roles=root",                                                // unknown role
		"key=" + k1.Public().String() + " roles=index colour=blue",                                   // unknown field
		"key=" + k1.Public().String() + " roles=index name=has/slash",                                // bad name
		"key=" + k1.Public().String() + " roles=index\nkey=" + k1.Public().String() + " roles=index", // twice
		"roles=index",
	} {
		if _, err := ParseList(bad, "image", AllRoles); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
	if _, err := ParseList("key="+k1.Public().String()+" roles=keychain", "operator", OperatorRoles); err == nil {
		t.Error("an operator list granted the chain")
	}
}

func TestParseChainRefuses(t *testing.T) {
	k1, k2 := gen(t), gen(t)
	good, _ := add(t, 1, projectKey(k2, all, []string{"testing"}), k1, k2).Encode()
	if _, err := ParseChain(good); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, text := range map[string]string{
		"an extra field":     strings.Replace(good, "time=", "colour=blue\ntime=", 1),
		"no signatures":      good[:strings.Index(good, "sig=")] + "\n",
		"reordered fields":   strings.Replace(strings.Replace(good, "seq=1\naction=add\n", "action=add\nseq=1\n", 1), "", "", 0),
		"a damaged sig":      strings.Replace(good, "sig=", "sig=!!", 1),
		"a bad action":       strings.Replace(good, "action=add", "action=promote", 1),
		"another head":       strings.Replace(good, "statement v1", "statement v2", 1),
		"text after the sig": strings.TrimSuffix(good, "\n") + "seq=2\n\n",
	} {
		if _, err := ParseChain(text); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	many := strings.Repeat(good, MaxStatements+1)
	if _, err := ParseChain(many); err == nil {
		t.Error("an unbounded chain was accepted")
	}
}
