package commit

import (
	"bytes"
	"encoding/json"
	"fmt"

	"flintwall.org/flintwall/internal/schema"
)

// A candidate staged before an update that moves the schema names fields and words the new registry does
// not know. It is carried over by the same rename tables as the config (A-3966, A-4072): its
// changes are migrated as rows of the old schema, so a staged enabled=no still means what it said.

// migrateStaged brings changes written at schema version from to this build's. A change to a row a migration
// moved comes back on its new path, and one a migration split comes back as one change for each part (A-5220).
// locate says where this build's running config has a row of an id, or nil for nowhere.
func migrateStaged(cfs []changeFile, from int, locate func(id string) string) ([]changeFile, error) {
	in := make([]schema.StagedChange, len(cfs))
	for i, cf := range cfs {
		set := make(map[string]any, len(cf.Set))
		for k, raw := range cf.Set {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			var v any
			if err := dec.Decode(&v); err != nil {
				return nil, fmt.Errorf("%s %s: %w", cf.Path, k, err)
			}
			set[k] = v
		}
		in[i] = schema.StagedChange{Path: cf.Path, ID: cf.ID, Set: set, Unset: cf.Unset}
	}
	out, err := schema.MigrateStaged(in, from, locate)
	if err != nil {
		return nil, fmt.Errorf("a staged change, from schema version %d: %w", from, err)
	}
	res := make([]changeFile, len(out))
	for i, o := range out {
		res[i] = cfs[o.Src]
		res[i].Path, res[i].ID = o.Path, o.ID
		res[i].Unset = o.Unset
		res[i].Set = nil
		if len(o.Set) > 0 {
			res[i].Set = make(map[string]json.RawMessage, len(o.Set))
		}
		for k, v := range o.Set {
			b, err := json.Marshal(v)
			if err != nil {
				return nil, err
			}
			res[i].Set[k] = b
		}
	}
	return res, nil
}

// locateRow is where the running config has a row of this id among the tables a migration moves rows
// between, or "" for none: a staged change to an address that doesn't give the address goes where its row went.
func (e *Engine) locateRow(id string) string {
	c := e.runningConfig()
	if c == nil {
		return ""
	}
	for _, p := range []string{"/ip/address", "/ipv6/address", "/ip/neighbor", "/ipv6/neighbor", "/ip/route", "/ipv6/route", "/interface/pppoe-client"} {
		if _, ok := c.Row(p, id); ok {
			return p
		}
	}
	return ""
}

// stagedVersion reads changes that do not say which schema they are in (a candidate of format 1 or 2):
// as this build's words when they all decode, else as each older schema's in turn, newest first. It
// returns that version and the changes in this build's words. A set that no version reads is the error of
// reading it as this build's.
func (e *Engine) stagedVersion(cfs []changeFile) (int, []changeFile, error) {
	var first error
	for v := schema.Version; v >= 2; v-- {
		m := cfs
		if v < schema.Version {
			var err error
			if m, err = migrateStaged(cfs, v, e.locateRow); err != nil {
				continue
			}
		}
		err := e.decodesAll(m)
		if err == nil {
			return v, m, nil
		}
		if first == nil {
			first = err
		}
	}
	return 0, nil, first
}

func (e *Engine) decodesAll(cfs []changeFile) error {
	for _, cf := range cfs {
		if _, _, err := e.decodeChange(cf); err != nil {
			return err
		}
	}
	return nil
}
