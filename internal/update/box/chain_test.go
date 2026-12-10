package box

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trust"
)

// A walk that stopped part-way must not shrink the stored chain, because the statements
// after the stop point may be a revocation.
func TestKeepChainNeverShrinks(t *testing.T) {
	k1, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := sign.Generate()
	all := []string{trust.RoleImage, trust.RoleIndex, trust.RoleKeychain}
	add := trust.Statement{Seq: 1, Action: "add", Key: trust.Key{Public: k2.Public(), Roles: all, Channels: []string{"testing"}}, Time: time.Now()}
	_ = add.SignStatement(k1)
	_ = add.SignStatement(k2)
	rev := trust.Statement{Seq: 2, Action: "revoke", Key: trust.Key{Public: k1.Public()}, Time: time.Now()}
	_ = rev.SignStatement(k2)

	p := Paths{State: t.TempDir()}
	full := &trust.Set{Applied: []trust.Statement{add, rev}}
	if err := p.KeepChain(full); err != nil {
		t.Fatal(err)
	}
	read := func() string { b, _ := readText(filepath.Join(p.State, chainFile)); return b }
	want := read()
	if !strings.Contains(want, "action=revoke") {
		t.Fatalf("control: the revocation was not stored:\n%s", want)
	}
	// A later walk that stopped after statement 1.
	if err := p.KeepChain(&trust.Set{Applied: []trust.Statement{add}}); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != want {
		t.Fatalf("the stored chain shrank:\n%s", got)
	}
	// A longer walk still extends it.
	add3 := trust.Statement{Seq: 3, Action: "add", Key: trust.Key{Public: k1.Public(), Roles: all}, Time: time.Now()}
	_ = add3.SignStatement(k2)
	if err := p.KeepChain(&trust.Set{Applied: []trust.Statement{add, rev, add3}}); err != nil {
		t.Fatal(err)
	}
	if got := read(); !strings.Contains(got, "seq=3") || !strings.Contains(got, "action=revoke") {
		t.Fatalf("a longer chain was not stored:\n%s", got)
	}
}
