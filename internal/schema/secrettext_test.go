package schema

import (
	"encoding/json"
	"strings"
	"testing"
)

func secretTextObject(arg Field) *Object {
	return &Object{Path: "/st", Title: "S", Help: "S.", Kind: Singleton,
		Fields:  []Field{{Name: "n", Type: String(8), Help: "N."}},
		Actions: []Action{{Name: "go", Scope: ScopeObject, Help: "Go.", Args: []Field{arg}}}}
}

// An action argument marked secret-text is published with the flag; the registry refuses the mark where it
// has no meaning. Controls: an unmarked argument carries no flag, and the plain marked string is accepted.
func TestSecretTextIsPublishedAndChecked(t *testing.T) {
	reg, err := NewRegistry([]*Object{secretTextObject(Field{Name: "pw", Type: String(64), SecretText: true, Help: "P."})})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(reg.Meta())
	if !strings.Contains(string(b), `"name":"pw"`) || !strings.Contains(string(b), `"secret-text":true`) {
		t.Errorf("the flag is not published: %s", b)
	}
	reg, _ = NewRegistry([]*Object{secretTextObject(Field{Name: "pw", Type: String(64), Help: "P."})})
	if b, _ = json.Marshal(reg.Meta()); strings.Contains(string(b), "secret-text") {
		t.Errorf("an unmarked argument carries the flag: %s", b)
	}
	// Refused: on a stored field, on a non-text type, with a default.
	field := secretTextObject(Field{Name: "pw", Type: String(64), Help: "P."})
	field.Fields[0].SecretText = true
	for name, o := range map[string]*Object{
		"field":   field,
		"bool":    secretTextObject(Field{Name: "pw", Type: Bool, SecretText: true, Help: "P."}),
		"default": secretTextObject(Field{Name: "pw", Type: String(64), Default: "x", SecretText: true, Help: "P."}),
	} {
		if _, err := NewRegistry([]*Object{o}); err == nil {
			t.Errorf("%s: secret-text was accepted", name)
		}
	}
}

// A secret-text argument's type carries no example, so no form fills in a placeholder password
// (A-3730). The control: the same type on an ordinary argument keeps its example.
func TestSecretTextHasNoExample(t *testing.T) {
	o := secretTextObject(Field{Name: "pw", Type: String(64), SecretText: true, Help: "P."})
	o.Actions[0].Args = append(o.Actions[0].Args, Field{Name: "plain", Type: String(64), Help: "P."})
	reg, err := NewRegistry([]*Object{o})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range reg.Meta()[0].Actions[0].Args {
		got[f.Name] = f.Type.Example
	}
	if got["pw"] != "" {
		t.Errorf("a secret-text argument has the example %q", got["pw"])
	}
	if got["plain"] == "" {
		t.Error("control: an ordinary string argument lost its example")
	}
}
