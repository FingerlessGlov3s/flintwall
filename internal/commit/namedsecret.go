package commit

import (
	"errors"
	"fmt"
	"strings"

	"flintwall.org/flintwall/internal/bird/conf"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// A named secret (A-1489): a secret field holds secret-name:N, the name of a /system/secret row, and
// the apply turns it into that row's value from the same revision.

// pathUnder reports whether a path is at or below a prefix, on whole segments.
func pathUnder(path, prefix string) bool {
	return prefix == "/" || path == prefix || strings.HasPrefix(path, prefix+"/")
}

func secretCoded(code, rule, format string, args ...any) error {
	return &codedError{code: code, rule: rule, msg: fmt.Sprintf(format, args...)}
}

// birdPaths are the areas whose secrets go into BIRD's config file.
var birdPaths = []string{"/routing/bgp", "/routing/ospf", "/routing/bfd", "/routing/bird"}

// birdSecretProblem is the refusal of a value BIRD's file cannot carry (a quote, a control character or a line break)
// for a field of a routing area, at the write that gives or binds it rather than when the file is rendered
// (SECRET-BIRD-SCHEMA-1). It names what is wrong and never quotes the value.
func birdSecretProblem(path string, plain []byte) error {
	for _, p := range birdPaths {
		if pathUnder(path, p) {
			if bad := conf.UnwritableInString(string(plain)); bad != "" {
				return secretCoded("E-SECRET-7", "secret-bird", "the value holds %s, which the routing daemon's configuration can't carry: choose another value", bad)
			}
			return nil
		}
	}
	return nil
}

// secretStoreProblem refuses a write to a named secret's value that a routing field already uses, when BIRD's file
// couldn't carry it.
func (e *Engine) secretStoreProblem(view *schema.Config, row schema.Row, plain []byte) error {
	name := row.Get("name").Str()
	if name == "" {
		return nil
	}
	for _, u := range view.NamedSecretUsers(e.reg, name) {
		path, _, _ := strings.Cut(u, " ")
		if err := birdSecretProblem(path, plain); err != nil {
			return secretCoded("E-SECRET-7", "secret-bird", "secret %s is used by %s, and its new value can't go there: %s", name, u, strings.TrimPrefix(err.Error(), "the value "))
		}
	}
	return nil
}

// namedSecretProblem checks one field's use of a named secret against a config, and returns the coded
// error that says what is wrong, or nil. It never quotes a value. path and the field decide usable-by;
// the value is decrypted only to run the field's own check.
func (e *Engine) namedSecretProblem(cfg *schema.Config, path string, f *schema.Field, t schema.SecretType, name string) error {
	if t.Hash != nil {
		return secretCoded("E-SECRET-6", "named-hashed", "a password is stored hashed, and never takes a named secret: give the password itself")
	}
	if !schema.ValidSecretNameOnly(name) {
		return secretCoded("E-SECRET-2", "secret-name", "secret-name must be the name of a /system/secret")
	}
	row, ok := schema.NamedSecretRow(cfg, name)
	if !ok {
		return secretCoded("E-SECRET-2", "secret-missing", "there is no secret called %s: add it to /system/secret first", name)
	}
	allowed := false
	for _, u := range row.Get("usable-by").Items() {
		if pathUnder(path, u.Str()) {
			allowed = true
		}
	}
	if !allowed {
		return secretCoded("E-SECRET-3", "usable-by", "secret %s may not be used by fields of %s: its usable-by does not cover it", name, path)
	}
	ref := row.Get("value").Str()
	if ref == "" {
		return secretCoded("E-SECRET-2", "secret-unset", "secret %s has no value yet", name)
	}
	plain, err := e.secrets.Get(ref)
	if err != nil {
		return secretCoded("E-SECRET-4", "secret-unreadable", "secret %s can't be read now, so it can't be used or checked", name)
	}
	if err := birdSecretProblem(path, plain); err != nil {
		return secretCoded("E-SECRET-7", "secret-bird", "secret %s can't be used by %s: the value %s", name, f.Name, strings.TrimPrefix(err.Error(), "the value "))
	}
	if t.Check != nil {
		if err := t.Check(plain); err != nil {
			return secretCoded("E-SECRET-5", "secret-check", "secret %s is not a valid value for %s: %s", name, f.Name, err.Error())
		}
	}
	return nil
}

// namedSecret handles a write of secret-name:N to a secret field.
func (e *Engine) namedSecret(a Actor, o *schema.Object, f *schema.Field, t schema.SecretType, name string, current schema.Value, view *schema.Config) (schema.Value, bool, *store.AuditEntry, error) {
	if a.Owner != "" {
		return schema.Value{}, false, nil, errors.New("a managed write gives a secret's value, not the name of a stored secret")
	}
	if err := e.namedSecretProblem(view, o.Path, f, t, name); err != nil {
		return schema.Value{}, false, nil, err
	}
	v, err := f.Type.Normalize(schema.SecretNamePrefix + name)
	if err != nil {
		return schema.Value{}, false, nil, err
	}
	if v == current {
		return schema.Value{}, true, nil, nil
	}
	return v, false, nil, nil
}

// namedSecretProblems checks every use of a named secret in a config at commit: the secret is there,
// the field is in its usable-by, the value passes the field's own check.
func (e *Engine) namedSecretProblems(prev, c *schema.Config) []schema.Problem {
	var out []schema.Problem
	for _, path := range c.Paths() {
		o := e.reg.Object(path)
		if o == nil || path == schema.NamedSecretPath {
			continue
		}
		for _, r := range c.Rows(path) {
			for _, fname := range r.Names() {
				f := o.Field(fname)
				if f == nil || !f.Secret() {
					continue
				}
				name := schema.SecretNameOf(r.Get(fname).Str())
				if name == "" {
					continue
				}
				// What did not change is left alone: a locked master key must not refuse an unrelated commit.
				if old, ok := prev.Row(path, r.ID); ok && old.Get(fname) == r.Get(fname) {
					was, wasOK := schema.NamedSecretRow(prev, name)
					now, _ := schema.NamedSecretRow(c, name)
					if wasOK && was.Equal(now) {
						continue
					}
				}
				t, _ := f.Type.(schema.SecretType)
				if err := e.namedSecretProblem(c, path, f, t, name); err != nil {
					p := schema.Problem{Severity: schema.SevError, Code: "E-SECRET-2", Rule: "secret", Path: path, ID: r.ID, Field: fname, Message: err.Error()}
					var ce *codedError
					if errors.As(err, &ce) {
						p.Code, p.Rule = ce.code, ce.rule
					}
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// namedSecretRemoval is E-SECRET-2: a secret that fields still use can't be removed.
func namedSecretRemoval(reg *schema.Registry, view *schema.Config, row schema.Row) error {
	name := row.Get("name").Str()
	if users := view.NamedSecretUsers(reg, name); len(users) > 0 {
		return refuse(ErrConflict, "E-SECRET-2", "referenced", schema.NamedSecretPath,
			fmt.Sprintf("secret %s is still used by %s: change those fields first", name, strings.Join(users, ", ")))
	}
	return nil
}

// secretStatus is a named secret's status: whether it is set and readable, when it last changed,
// what uses it, and how many retained revisions still name an older value (A-1489). Never the value.
func (e *Engine) secretStatus(cfg *schema.Config, id string) map[string]any {
	row, _ := cfg.Row(schema.NamedSecretPath, id)
	ref := row.Get("value").Str()
	out := map[string]any{"is-set": ref != "", "last-changed": "", "readable": false, "referenced-by": "", "held-by-history": 0}
	if ref != "" {
		if t, ok := e.secrets.Created(ref); ok {
			out["last-changed"] = t.UTC().Format("2006-01-02T15:04:05Z")
		}
		_, err := e.secrets.Get(ref)
		out["readable"] = err == nil
	}
	out["referenced-by"] = strings.Join(cfg.NamedSecretUsers(e.reg, row.Get("name").Str()), ", ")
	held := 0
	// Each revision's named secrets are read from what was kept of it, not decoded again.
	for _, rev := range e.commits.Revisions() {
		d, err := e.revisionData(rev, false)
		if err != nil {
			continue
		}
		if v := d.named[id]; v != "" && v != ref {
			held++
		}
	}
	out["held-by-history"] = held
	return out
}

// secretAffected lists, as notices for the preview, every field that uses a secret whose value this
// commit changes: its subsystem gets the new value as it would a direct edit (A-1489).
func (e *Engine) secretAffected(prev, next *schema.Config) []schema.Problem {
	var out []schema.Problem
	for _, row := range next.Rows(schema.NamedSecretPath) {
		old, ok := prev.Row(schema.NamedSecretPath, row.ID)
		if !ok || old.Get("value") == row.Get("value") {
			continue
		}
		name := row.Get("name").Str()
		for _, u := range next.NamedSecretUsers(e.reg, name) {
			parts := strings.SplitN(u, " ", 3)
			out = append(out, schema.Problem{Severity: schema.SevNotice, Code: "N-SECRET-1", Rule: "secret-affected", Path: parts[0], ID: parts[1], Field: parts[2],
				Message: "affected by /system/secret " + name + ", whose value changes"})
		}
	}
	return out
}

// secretRuleProblems runs the objects' SecretRule against each secret field of a row that is new or
// changed in the config, the value read from the store (a named secret's too), so a rule that needs
// the value and another field of the row, such as a key's length against its type, is a refusal at
// commit and not a failure at apply. A row that did not change is left alone, so a value from before
// the rule does not refuse an unrelated commit.
func (e *Engine) secretRuleProblems(prev, c *schema.Config) []schema.Problem {
	var out []schema.Problem
	for _, path := range c.Paths() {
		o := e.reg.Object(path)
		if o == nil || o.SecretRule == nil {
			continue
		}
		for _, r := range c.Rows(path) {
			old, had := prev.Row(path, r.ID)
			for _, fname := range r.Names() {
				f := o.Field(fname)
				if f == nil || !f.Secret() || r.Get(fname).IsZero() {
					continue
				}
				ref := r.Get(fname).Str()
				named := schema.SecretNameOf(ref)
				if named != "" {
					nr, ok := schema.NamedSecretRow(c, named)
					if !ok {
						continue
					}
					ref = nr.Get("value").Str()
					if on, ok := schema.NamedSecretRow(prev, named); had && ok && old.Equal(r) && on.Equal(nr) {
						continue
					}
				} else if had && old.Equal(r) {
					continue
				}
				plain, err := e.secrets.Get(ref)
				if err != nil {
					continue
				}
				if code, rule, err := o.SecretRule(r, fname, plain); err != nil {
					out = append(out, schema.Problem{Severity: schema.SevError, Code: code, Rule: rule, Path: path, ID: r.ID, Field: fname, Message: err.Error()})
				}
			}
		}
	}
	return out
}
