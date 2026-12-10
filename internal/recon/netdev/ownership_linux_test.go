//go:build linux

package netdev

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func testLinks(t *testing.T) *Links {
	t.Helper()
	set, err := New(Options{Root: t.TempDir(), IprouteDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range set.Subsystems {
		if l, ok := s.(*Links); ok {
			return l
		}
	}
	t.Fatal("no links subsystem")
	return nil
}

func recorded(s *Links, id string) (o OwnedLink, ok bool) {
	s.k.read(func(st *record) { o, ok = st.Links[id] })
	return
}

func TestRemoveOwnedLeavesAnotherKindAlone(t *testing.T) {
	s := testLinks(t)
	spec := LinkSpec{ID: "r1", Name: "vlan10", Kind: "vlan", Path: "/interface/vlan"}
	put := func() {
		if err := s.k.update(func(st *record) {
			st.Links["r1"] = OwnedLink{Name: "vlan10", Kind: "vlan", Path: "/interface/vlan", Index: 7, Boot: "b1"}
		}); err != nil {
			t.Fatal(err)
		}
	}
	var deleted []int
	del := func(i int) error { deleted = append(deleted, i); return nil }

	// Control: the interface Flintwall made is deleted, and the record goes.
	put()
	if err := s.removeOwned(spec, map[string]LinkInfo{"vlan10": {Index: 7, Kind: "vlan"}}, del, "b1"); err != nil || len(deleted) != 1 || deleted[0] != 7 {
		t.Fatalf("our own: err %v, deleted %v", err, deleted)
	}
	if _, ok := recorded(s, "r1"); ok {
		t.Error("our own: the record stays")
	}

	// An operator's bridge of that name is not deleted. The record goes, and the error says why.
	put()
	deleted = nil
	err := s.removeOwned(spec, map[string]LinkInfo{"vlan10": {Index: 9, Kind: "bridge"}}, del, "b1")
	if err == nil || !strings.Contains(err.Error(), "bridge") || len(deleted) != 0 {
		t.Errorf("a foreign bridge: err %v, deleted %v", err, deleted)
	}
	if _, ok := recorded(s, "r1"); ok {
		t.Error("a foreign bridge: the record stays, so every pass would try again")
	}

	// Gone already: only the record is dropped.
	put()
	deleted = nil
	if err := s.removeOwned(spec, map[string]LinkInfo{}, del, "b1"); err != nil || len(deleted) != 0 {
		t.Errorf("gone: err %v, deleted %v", err, deleted)
	}
}

func TestCreateRecordedDropsTheRecordOnEEXIST(t *testing.T) {
	spec := LinkSpec{ID: "r2", Name: "vlan20", Kind: "vlan", Path: "/interface/vlan"}
	read := func() (map[string]LinkInfo, error) {
		return map[string]LinkInfo{"vlan20": {Index: 12, Kind: "vlan"}}, nil
	}

	// The name was taken in between: the record must not claim the other interface.
	s := testLinks(t)
	taken := func(LinkSpec, map[string]LinkInfo) error { return fmt.Errorf("creating vlan20: %w", unix.EEXIST) }
	if err := s.createRecorded(spec, nil, taken, read, "b1"); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("err %v", err)
	}
	if o, ok := recorded(s, "r2"); ok {
		t.Errorf("record kept after EEXIST: %+v", o)
	}

	// Controls: a made link is recorded with its index, and another failure keeps the record (a
	// crash-safe order: the interface may exist).
	s = testLinks(t)
	if err := s.createRecorded(spec, nil, func(LinkSpec, map[string]LinkInfo) error { return nil }, read, "b1"); err != nil {
		t.Fatal(err)
	}
	if o, _ := recorded(s, "r2"); o.Index != 12 || o.Boot != "b1" || o.Kind != "vlan" {
		t.Errorf("record after making: %+v", o)
	}
	s = testLinks(t)
	if err := s.createRecorded(spec, nil, func(LinkSpec, map[string]LinkInfo) error { return unix.EPERM }, read, "b1"); !errors.Is(err, unix.EPERM) {
		t.Fatalf("err %v", err)
	}
	if _, ok := recorded(s, "r2"); !ok {
		t.Error("record dropped on a failure that isn't EEXIST")
	}

	// A veth pair: both ends are dropped together on EEXIST.
	pair := LinkSpec{ID: "v1", Name: "veth0", Kind: "veth", Peer: &LinkSpec{ID: "v1/peer", Name: "veth1", Kind: "veth"}}
	s = testLinks(t)
	if err := s.createRecorded(pair, nil, taken, read, "b1"); !errors.Is(err, unix.EEXIST) {
		t.Fatal(err)
	}
	for _, id := range []string{"v1", "v1/peer"} {
		if _, ok := recorded(s, id); ok {
			t.Errorf("%s kept after EEXIST", id)
		}
	}
}
