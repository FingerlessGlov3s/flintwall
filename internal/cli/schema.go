package cli

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// TypeMeta is a field's type as the core describes it.
type TypeMeta struct {
	Kind      string    `json:"kind"`
	Values    []string  `json:"values"`
	Elem      *TypeMeta `json:"elem"`
	Min       *int64    `json:"min"`
	Max       *int64    `json:"max"`
	MinLen    int       `json:"min-len"`
	MaxLen    int       `json:"max-len"`
	Ref       string    `json:"ref"`
	MinText   string    `json:"min-text"`
	MaxText   string    `json:"max-text"`
	Family    string    `json:"family"`
	Unit      string    `json:"unit"`
	Pattern   string    `json:"pattern"`
	Unique    bool      `json:"unique"`
	AllowHost bool      `json:"allow-host"`
	Places    int       `json:"places"`
	Precision string    `json:"precision"`
	Format    string    `json:"format"`
	Untrusted bool      `json:"untrusted"`
	// States are a state's words with the tone each is coloured in.
	States []struct {
		Value string `json:"value"`
		Tone  string `json:"tone"`
	} `json:"states"`
	// Fields are a record's parts, each typed (A-4660).
	Fields []StatusField `json:"fields"`
}

// Field is a setting.
type Field struct {
	Name      string          `json:"name"`
	Type      TypeMeta        `json:"type"`
	Default   json.RawMessage `json:"default"`
	Required  bool            `json:"required"`
	Impact    string          `json:"impact"`
	Group     string          `json:"group"`
	Help      string          `json:"help"`
	Immutable bool            `json:"immutable"`
	// Computed is a field the box makes: no command takes it, and completion leaves it out.
	Computed bool `json:"computed"`
	Secret   bool `json:"secret"`
	// SecretText is an action argument that holds a secret as plain text: asked for with no echo when
	// it is required and left off the line, and kept out of history.
	SecretText bool `json:"secret-text"`
	// Masked is shown as set, not as its value.
	Masked bool `json:"masked"`
	// Positional is an action's argument that may be the first bare word, with no name= (A-5500).
	Positional bool `json:"positional"`
}

// StatusField is a live value.
type StatusField struct {
	Name string   `json:"name"`
	Type TypeMeta `json:"type"`
	Help string   `json:"help"`
}

// Action is a command beyond the standard ones.
type Action struct {
	Name string  `json:"name"`
	Help string  `json:"help"`
	Args []Field `json:"args"`
	// What the schema declares about how it runs (A-3472): the CLI reads these, not the action's name.
	Needs    string `json:"needs"`
	ReadOnly bool   `json:"read-only"`
	Impact   string `json:"impact"`
	Scope    string `json:"scope"`
	Run      string `json:"run"`
	Cancel   bool   `json:"cancel"`
	Upload   bool   `json:"upload"`
	Result   string `json:"result"`
}

// Object is an object type.
type Object struct {
	Path  string `json:"path"`
	Title string `json:"title"`
	Help  string `json:"help"`
	Kind  string `json:"kind"`
	Key   string `json:"key"`
	View  bool   `json:"view"`
	// KernelView says print kernel lists the kernel's own table of this kind.
	KernelView bool `json:"kernel-view"`
	// Personal is the user's own, written at once, in no candidate.
	Personal bool `json:"personal"`
	// Runs is the action the path itself runs: the menu is a command, offering its actions and none of the
	// standard verbs (A-5500).
	Runs    string        `json:"runs"`
	Fields  []Field       `json:"fields"`
	Status  []StatusField `json:"status"`
	Actions []Action      `json:"actions"`
}

// Field finds a field.
func (o *Object) Field(name string) *Field {
	for i := range o.Fields {
		if o.Fields[i].Name == name {
			return &o.Fields[i]
		}
	}
	return nil
}

// Action finds an action.
func (o *Object) Action(name string) *Action {
	for i := range o.Actions {
		if o.Actions[i].Name == name {
			return &o.Actions[i]
		}
	}
	return nil
}

// Runner is the action the menu's path runs, or nil for a menu that is not a command.
func (o *Object) Runner() *Action {
	if o.Runs == "" {
		return nil
	}
	return o.Action(o.Runs)
}

// Positional is an action's argument that may be the first bare word, or nil.
func (a *Action) Positional() *Field {
	for i := range a.Args {
		if a.Args[i].Positional {
			return &a.Args[i]
		}
	}
	return nil
}

// Singleton reports a one-row object.
func (o *Object) Singleton() bool { return o.Kind == "singleton" }

// DefaultText is a field's default as typed.
func (f *Field) DefaultText() string {
	if len(f.Default) == 0 || string(f.Default) == "null" {
		return ""
	}
	return valueText(f.Type, rawValue(f.Default))
}

func rawValue(r json.RawMessage) any {
	var v any
	d := json.NewDecoder(strings.NewReader(string(r)))
	d.UseNumber()
	d.Decode(&v)
	return v
}

// Node is a menu: a path, an object if one is declared there, and menus below it.
type Node struct {
	Name     string
	Path     string
	Object   *Object
	Children map[string]*Node
	Parent   *Node
}

// Schema is the core's schema, as a tree of menus.
type Schema struct {
	Version int
	Objects map[string]*Object
	Root    *Node
	secrets map[string]bool
	// secretActions names the actions that take a secret-text argument, on any object.
	secretActions map[string]bool
}

// ParseSchema reads /rest/schema.
func ParseSchema(data []byte) (*Schema, error) {
	var doc struct {
		Version int       `json:"schema-version"`
		Objects []*Object `json:"objects"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("the schema can't be read: %w", err)
	}
	s := &Schema{Version: doc.Version, Objects: map[string]*Object{}, Root: &Node{Path: "/", Children: map[string]*Node{}},
		secrets: map[string]bool{"passphrase": true, "current-password": true}, secretActions: map[string]bool{}}
	for _, o := range doc.Objects {
		s.Objects[o.Path] = o
		n := s.Root
		for _, seg := range strings.Split(strings.TrimPrefix(o.Path, "/"), "/") {
			c := n.Children[seg]
			if c == nil {
				p := n.Path + "/" + seg
				if n.Path == "/" {
					p = "/" + seg
				}
				c = &Node{Name: seg, Path: p, Children: map[string]*Node{}, Parent: n}
				n.Children[seg] = c
			}
			n = c
		}
		n.Object = o
		for _, f := range o.Fields {
			if f.Secret {
				s.secrets[f.Name] = true
			}
		}
		// An action's argument that holds a secret as plain text is no config field: the schema marks it
		// secret-text. A name that says what it is counts too, so an argument a box did not mark (an
		// addon's) is still kept out of history.
		for _, a := range o.Actions {
			for _, x := range a.Args {
				if x.SecretText {
					s.secretActions[a.Name] = true
				}
				if x.SecretText || secretWord(x.Name) {
					s.secrets[x.Name] = true
				}
			}
		}
	}
	return s, nil
}

// Find returns the node at a path.
func (s *Schema) Find(path string) *Node {
	n := s.Root
	if path == "/" || path == "" {
		return n
	}
	for _, seg := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		n = n.Children[seg]
		if n == nil {
			return nil
		}
	}
	return n
}

// ChildNames lists a node's menus, sorted.
func (n *Node) ChildNames() []string {
	out := make([]string, 0, len(n.Children))
	for k := range n.Children {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// IsSecret reports whether a field name is a secret anywhere, for keeping it out of history.
func (s *Schema) IsSecret(name string) bool { return s.secrets[name] }

// LooksSecret says whether a name typed on a line is, or may be meant as, a secret's: the name itself, a
// shortened one that a secret's name starts with (the CLI takes a unique prefix on a terminal, so pass=
// is password=), or a mistyped one close to a secret's (the line is kept before it runs, so a refused
// line is in history too). Too much is scrubbed rather than too little: a value in history that was not
// a secret costs a retype, and one that was costs the secret.
func (s *Schema) LooksSecret(name string) bool {
	if name == "" {
		return false
	}
	if s.secrets[name] {
		return true
	}
	names := make([]string, 0, len(s.secrets))
	for n := range s.secrets {
		names = append(names, n)
		if len(name) >= 2 && strings.HasPrefix(n, name) {
			return true
		}
	}
	return nearest(name, names) != ""
}

// secretWord says whether an action argument's name is that of a secret held as plain text.
func secretWord(name string) bool {
	for _, w := range []string{"password", "passphrase", "current-code", "secret", "private-key", "recovery-key", "pkcs12", "token"} {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

// Title is a node's name for help: its object's title, or what's under it.
func (n *Node) Title() string {
	if n.Object != nil {
		return n.Object.Title
	}
	return strings.Join(n.ChildNames(), ", ")
}
