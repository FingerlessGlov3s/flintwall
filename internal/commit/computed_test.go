package commit_test

import (
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A field the schema flags as computed is the box's to make: a client that gives it is refused whoever it is
// and whatever the object, and the field beside it that is not flagged is taken (M8-2-BOXSET).
var computedObj = schema.Object{
	Path: "/test/computed", Title: "Test computed", Help: "A row with a field the box makes.",
	Kind: schema.Collection, Key: "name",
	Fields: []schema.Field{
		{Name: "name", Type: schema.Label, Required: true, Impact: schema.Live, Group: "General", Help: "Name."},
		{Name: "note", Type: schema.String(40), Impact: schema.Live, Group: "General", Help: "A note."},
		{Name: "assigned", Type: schema.String(40), Computed: true, Impact: schema.Live, Group: "General", Help: "Made by the box."},
	},
}

func computedProblem(t *testing.T, err error, field string) {
	t.Helper()
	var ce *commit.Error
	if !errors.As(err, &ce) || len(ce.Problems) != 1 || ce.Problems[0].Code != "E-COMPUTED" || ce.Problems[0].Field != field {
		t.Fatalf("want E-COMPUTED on %s, got %v", field, err)
	}
}

func TestComputedFieldIsRefusedFromAClient(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&computedObj}})
	root := b.Session("root")
	c := b.Candidate(root)
	// Control: the row without the computed field is taken, with its ordinary field.
	id, _, err := b.Engine.Add(root, c, "/test/computed", F{"name": "a", "note": "n"}, commit.Placement{})
	if err != nil {
		t.Fatalf("a row without the computed field: %v", err)
	}
	// The computed field is refused on add, with the field named.
	_, _, err = b.Engine.Add(root, c, "/test/computed", F{"name": "b", "assigned": "x"}, commit.Placement{})
	computedProblem(t, err, "assigned")
	// And on a change, while the ordinary field beside it changes.
	if _, _, err = b.Engine.Set(root, c, "/test/computed", id, F{"assigned": "x"}, false); err == nil {
		t.Fatal("a computed field was changed by a client")
	} else {
		computedProblem(t, err, "assigned")
	}
	if changed, _, err := b.Engine.Set(root, c, "/test/computed", id, F{"note": "m"}, false); err != nil || !changed {
		t.Fatalf("the ordinary field beside it: %v %v", changed, err)
	}
	// A whole-form save that leaves it out does not ask for it to go.
	if _, _, err := b.Engine.Set(root, c, "/test/computed", id, F{"name": "a", "note": "m2"}, true); err != nil {
		t.Fatalf("a whole-form save: %v", err)
	}
}

// The token's id and creation time are flagged, so the same refusal is the token's, and the box still makes them.
func TestTokenIDAndCreatedAreRefusedFromTheFlag(t *testing.T) {
	for _, n := range []string{"token-id", "created"} {
		if f := system.Token.Field(n); f == nil || !f.Computed {
			t.Fatalf("%s is not flagged computed", n)
		}
	}
	if f := system.Token.Field("comment"); f == nil || f.Computed {
		t.Fatal("control: comment must not be computed")
	}
	x := newTokenBox(t)
	for _, n := range []string{"token-id", "created"} {
		c := x.Candidate(x.root)
		_, _, err := x.Engine.Add(x.root, c, system.TokenPath, F{"name": "x", "user": "olga", "scope": strs("/test:read"), "allowed-from": strs("192.0.2.0/24"), n: "2026-01-01"}, commit.Placement{})
		computedProblem(t, err, n)
	}
	// Control: the same row without them is made, and the box fills them in.
	_, id := x.token("ok", nil)
	_, cfg := x.Engine.Running()
	row, _ := cfg.Row(system.TokenPath, id)
	if row.Get("token-id").IsZero() || row.Get("created").IsZero() {
		t.Fatalf("the box did not make the id and created: %v", row)
	}
}

// A computed field that is required or has a default is a contradiction the registry refuses.
func TestComputedFieldCannotBeRequiredOrDefaulted(t *testing.T) {
	for name, f := range map[string]schema.Field{
		"required": {Name: "x", Type: schema.String(8), Computed: true, Required: true, Impact: schema.Live, Help: "h"},
		"default":  {Name: "x", Type: schema.String(8), Computed: true, Default: "a", Impact: schema.Live, Help: "h"},
	} {
		o := schema.Object{Path: "/test/bad", Title: "t", Help: "h", Kind: schema.Singleton, Fields: []schema.Field{f}}
		if _, err := testbox.Registry(&o); err == nil {
			t.Errorf("%s: a computed field was accepted", name)
		}
	}
	ok := schema.Object{Path: "/test/ok", Title: "t", Help: "h", Kind: schema.Singleton, Fields: []schema.Field{{Name: "x", Type: schema.String(8), Computed: true, Impact: schema.Live, Help: "h"}}}
	if _, err := testbox.Registry(&ok); err != nil {
		t.Errorf("control: %v", err)
	}
}
