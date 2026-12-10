package commit

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// RestoreConfigSnapshot stages the config a snapshot held in a candidate, through Import, so it has
// the same diff, validation and preview as anything else, and nothing is applied: the commit and
// the rollback are the caller's (A-1420). tree is the snapshot's last applied config. A newer schema
// than this build's is refused (E-SNAP-4). A secret the store no longer holds is refused (E-SNAP-5);
// the snapshot's own store is not read, as it lives on the state dataset, which is never rolled back.
// A change to users, passwords, keys or tokens is refused until the caller says ack=auth (W-SNAP-1).
// An empty candID makes a new candidate.
func (e *Engine) RestoreConfigSnapshot(a Actor, candID, snapshot string, tree []byte, ack string) (map[string]any, error) {
	if err := a.require(PermWrite, system.SnapshotPath); err != nil {
		return nil, err
	}
	denied := func(why string) {
		en := a.entry("snapshot.restore")
		en.Path, en.Result, en.Detail = system.SnapshotPath, "denied", snapshot+": "+why
		e.mustAudit(en)
	}
	top, err := schema.DecodeStoredObject(tree)
	if err != nil {
		denied("unreadable")
		return nil, refuse(ErrInvalid, "E-SNAP-4", "config", system.SnapshotPath, "the config in this snapshot can't be read: "+err.Error())
	}
	ver, ok := top["schema-version"].(json.Number)
	if !ok {
		if f, isf := top["schema-version"].(float64); isf {
			ver = json.Number(fmt.Sprint(int(f)))
		}
	}
	if n, err := ver.Int64(); err == nil && int(n) > schema.Version {
		denied("newer schema")
		return nil, refuse(ErrInvalid, "E-SNAP-4", "version", system.SnapshotPath,
			fmt.Sprintf("this snapshot's config is version %d and this image supports up to %d: update the box first", n, schema.Version))
	}
	cfg, problems, err := schema.DecodeConfig(e.reg, tree)
	if err != nil {
		denied("undecodable")
		return nil, refuse(ErrInvalid, "E-SNAP-4", "config", system.SnapshotPath, err.Error())
	}
	if len(problems) > 0 {
		denied("invalid")
		return nil, &Error{Kind: ErrInvalid, Problems: problems}
	}
	if missing := e.checkSecrets(cfg); len(missing) > 0 {
		denied("secrets gone")
		var what []string
		for _, p := range missing {
			what = append(what, strings.TrimSpace(p.Path+" "+p.ID+" "+p.Field))
		}
		sort.Strings(what)
		return nil, refuse(ErrInvalid, "E-SNAP-5", "secret-missing", system.SnapshotPath,
			fmt.Sprintf("%d secret(s) in this snapshot are no longer in the secret store and need entering again first: %s", len(missing), strings.Join(what, "; ")))
	}
	_, latest := e.Running()
	var authChanges []string
	for _, d := range schema.Diff(e.reg, latest, cfg) {
		if d.Path == system.UserPath || strings.HasPrefix(d.Path, system.UserPath+"/") {
			authChanges = append(authChanges, d.Op+" "+d.Path+" "+d.ID)
		}
	}
	if len(authChanges) > 0 && ack != "auth" {
		denied("auth changes not acknowledged")
		err := refuse(ErrInvalid, "W-SNAP-1", "auth", system.SnapshotPath,
			fmt.Sprintf("this restore changes users, passwords, keys or tokens (%d changes, such as %s): ack=auth to go on", len(authChanges), authChanges[0]))
		err.Problems[0].Severity = schema.SevWarning
		return nil, err
	}
	if candID == "" {
		ci, err := e.NewCandidate(a)
		if err != nil {
			return nil, err
		}
		candID = ci.ID
	}
	bare, err := json.Marshal(map[string]any{"format": exportFormat, "schema-version": top["schema-version"], "objects": top["objects"]})
	if err != nil {
		return nil, err
	}
	res, err := e.Import(a, candID, bare, ImportOptions{boxOwn: true, FromBackup: true})
	if err != nil {
		return nil, err
	}
	en := a.entry("snapshot.restore")
	en.Path, en.Result = system.SnapshotPath, "success"
	en.Detail = fmt.Sprintf("%s into candidate %s", snapshot, res.Candidate.ID)
	e.mustAudit(en)
	out := map[string]any{"candidate": res.Candidate, "auth-changes": len(authChanges), "note": "commit the candidate to restore; rollback undoes it"}
	if len(res.Problems) > 0 {
		out["problems"] = res.Problems
	}
	return out, nil
}
