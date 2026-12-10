package schema

import (
	"regexp"
	"slices"
	"strings"
)

// A secret field may name a /system/secret row instead of holding a stored value's reference: the
// config holds secret-name:N, so history holds a name and never a value, and the name is turned into
// the row's value reference, from the same revision, only when a config is applied (A-1489).

// NamedSecretPath is /system/secret, the object whose rows are named secrets.
const NamedSecretPath = "/system/secret"

// SecretNamePrefix starts a field's reference to a named secret.
const SecretNamePrefix = "secret-name:"

var secretName = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)

// ValidSecretName reports whether s is a secret-name:N reference.
func ValidSecretName(s string) bool {
	n, ok := strings.CutPrefix(s, SecretNamePrefix)
	return ok && secretName.MatchString(n)
}

// ValidSecretNameOnly reports whether n is a secret's name, without the prefix.
func ValidSecretNameOnly(n string) bool { return secretName.MatchString(n) }

// SecretNameOf is the name in a secret-name:N value, or "" when s is not one.
func SecretNameOf(s string) string {
	if !ValidSecretName(s) {
		return ""
	}
	return strings.TrimPrefix(s, SecretNamePrefix)
}

// NamedSecretRow finds the /system/secret row called name.
func NamedSecretRow(c *Config, name string) (Row, bool) {
	for _, r := range c.Rows(NamedSecretPath) {
		if r.Get("name").Str() == name {
			return r, true
		}
	}
	return Row{}, false
}

// ResolveSecretNames returns the config with each secret-name:N turned into the value reference of the
// /system/secret row called N, in this same config. A name with no row, or a row with no value, leaves
// the field unset, so the subsystem finds a missing secret as it would any other. A config with no
// name in it is returned as it is.
func (c *Config) ResolveSecretNames(reg *Registry) *Config {
	type edit struct {
		path string
		row  Row
	}
	var edits []edit
	for _, p := range c.Paths() {
		o := reg.Object(p)
		if o == nil || p == NamedSecretPath {
			continue
		}
		for _, r := range c.Rows(p) {
			changed := r
			for _, name := range r.Names() {
				f := o.Field(name)
				if f == nil || !f.Secret() {
					continue
				}
				n := SecretNameOf(r.Get(name).Str())
				if n == "" {
					continue
				}
				row, ok := NamedSecretRow(c, n)
				ref := row.Get("value")
				if !ok || ref.IsZero() {
					changed = changed.With(name, Value{})
					continue
				}
				changed = changed.With(name, ref)
			}
			if !changed.Equal(r) {
				edits = append(edits, edit{p, changed})
			}
		}
	}
	if len(edits) == 0 {
		return c
	}
	b := c.Edit()
	for _, e := range edits {
		b.Put(e.path, e.row)
	}
	return b.Done()
}

// NamedSecretUsers lists the secret fields of c that name the secret called name, as "path id field".
func (c *Config) NamedSecretUsers(reg *Registry, name string) []string {
	var out []string
	for _, p := range c.Paths() {
		o := reg.Object(p)
		if o == nil {
			continue
		}
		for _, r := range c.Rows(p) {
			for _, fn := range r.Names() {
				if f := o.Field(fn); f != nil && f.Secret() && SecretNameOf(r.Get(fn).Str()) == name {
					out = append(out, p+" "+r.ID+" "+fn)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}
