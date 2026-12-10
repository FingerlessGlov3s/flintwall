package commit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// firstConfigFormat names the file. It isn't a config export: an export is whole rows with their
// ids, and this is what an operator would have typed, going through the same checks as if they had.
const firstConfigFormat = "flintwall-first-config"

// firstConfigDoc is a fresh install's config, in the order its rows go in.
type firstConfigDoc struct {
	Format string           `json:"format"`
	Rows   []firstConfigRow `json:"rows"`
}

type firstConfigRow struct {
	Path   string         `json:"path"`
	Fields map[string]any `json:"fields"`
}

// firstConfigActor is who a fresh install's config is from: the box, on what the installer recorded.
var firstConfigActor = Actor{User: "system", Via: "system", Perms: AllPerms()}

// FirstConfig puts a fresh install's config in the commit log, with every check a commit has, and
// touches nothing in the kernel. Boot then applies it, as it applies the running revision on every
// boot, so a first boot and a later one run the same code. Call it after Open and before Boot.
//
// It only acts on a box with no applied revision. read is only called then, so a later config is
// never rewritten, whatever has happened to the file.
//
// An error here means there's no config the core should run: nothing has reached the kernel, and an
// empty config must not either. That would deny management as well as everything else, and replace
// the boot's fixed table, which is the one thing still letting anyone in. So the caller stops.
func (e *Engine) FirstConfig(ctx context.Context, read func() ([]byte, error)) (int, error) {
	if err := e.acquire(ctx); err != nil {
		return 0, err
	}
	defer e.release()
	if e.commits.Running() != 0 {
		return 0, nil
	}
	// A crash after the record and before its outcome. Nothing has been applied in any case, and it
	// passed every check. Boot would otherwise finish it as an ordinary commit, whose way out of a
	// failed apply is reverting to revision 0, the empty config this is here to avoid.
	if rev, ok := e.commits.InFlight(); ok {
		rec, err := e.commits.Record(rev)
		if err != nil {
			return 0, fmt.Errorf("in-flight revision %d: %w", rev, err)
		}
		if rec.Source != store.SourceFirstConfig {
			return 0, nil
		}
		cfg, err := e.configAt(rev)
		if err != nil {
			return 0, fmt.Errorf("first config, revision %d: %w", rev, err)
		}
		return rev, e.finish(rev, cfg, firstConfigActor, nil)
	}

	data, err := read()
	if err != nil {
		return 0, fmt.Errorf("nothing has ever been committed here, and there's no first config to start from: %w", err)
	}
	doc, err := decodeFirstConfig(data)
	if err != nil {
		return 0, fmt.Errorf("the first config can't be read: %w", err)
	}

	a := firstConfigActor
	info, err := e.NewCandidate(a)
	if err != nil {
		return 0, err
	}
	for i, row := range doc.Rows {
		if err := e.firstPasswordHash(&row); err != nil {
			e.dropFirstCandidate(info.ID)
			return 0, fmt.Errorf("the first config's row %d, %s: %w", i+1, row.Path, err)
		}
		o := e.reg.Object(row.Path)
		switch {
		case o == nil:
			err = fmt.Errorf("no object %s", row.Path)
		case o.Kind == schema.Singleton:
			_, _, err = e.Set(a, info.ID, row.Path, "", row.Fields, false)
		default:
			_, _, err = e.Add(a, info.ID, row.Path, row.Fields, Placement{})
		}
		if err != nil {
			e.dropFirstCandidate(info.ID)
			return 0, fmt.Errorf("the first config's row %d, %s: %w", i+1, row.Path, err)
		}
	}

	req := Request{Actor: a, Candidate: info.ID, Message: "the first config, from what the installer recorded", first: true}
	p, rep := e.prepare(ctx, req)
	if rep.Status == StatusNeedsAck {
		// Nobody is here to answer. A warning is still shown, and it's in the audit log below.
		for _, pr := range rep.Problems {
			if pr.Severity == schema.SevWarning {
				req.Acknowledge = append(req.Acknowledge, pr.Code)
			}
		}
		e.clearCommitting(p)
		p, rep = e.prepare(ctx, req)
	}
	e.clearCommitting(p)
	switch rep.Status {
	case StatusOK:
	case StatusNoChange:
		// Nothing asked for, such as a box with no management port and the default name.
		e.dropFirstCandidate(info.ID)
		return 0, nil
	default:
		e.dropFirstCandidate(info.ID)
		e.auditAttempt(req, rep)
		return 0, fmt.Errorf("the first config was refused, %s: %s", rep.Status, describeRefusal(rep))
	}
	return e.recordFirstConfig(p, rep)
}

// recordFirstConfig is a commit's record and outcome, with no apply between them.
func (e *Engine) recordFirstConfig(p *prepared, rep *Report) (int, error) {
	a := p.req.Actor
	start := a.entry("commit.start")
	start.Detail, start.Result = p.req.Message, "success"
	if err := e.audit.Append(start); err != nil {
		return 0, err
	}
	for _, pr := range rep.Problems {
		if pr.Severity == schema.SevWarning {
			w := a.entry("commit.warning")
			w.Path, w.Detail, w.Result = pr.Path, pr.Code+": "+pr.Message, "acknowledged"
			if err := e.audit.Append(w); err != nil {
				return 0, err
			}
		}
	}
	if err := e.ids.Commit(p.alloc); err != nil {
		return 0, err
	}
	rec, err := e.newRecord(p.prevRev, p.previous, p.target, a, store.SourceFirstConfig, p.req.Message, nil, p.snap)
	if err != nil {
		return 0, err
	}
	if p.cand != nil {
		rec.Candidate = p.cand.id
	}
	if err := e.appendRecord(rec); err != nil {
		return 0, err
	}
	e.Probe("first-config:recorded")
	hash, err := e.commits.RecordHash(rec.Rev)
	if err != nil {
		return 0, err
	}
	rc := a.entry("commit.record")
	rc.Commit, rc.Detail, rc.Result = rec.Rev, "sha256 "+hash, "success"
	if err := e.audit.Append(rc); err != nil {
		return 0, err
	}
	return rec.Rev, e.finish(rec.Rev, p.target, a, p.cand)
}

func (e *Engine) clearCommitting(p *prepared) {
	if p != nil && p.cand != nil {
		p.cand.mu.Lock()
		p.cand.committing = false
		p.cand.mu.Unlock()
	}
}

func (e *Engine) dropFirstCandidate(id string) {
	if err := e.Discard(firstConfigActor, id); err != nil {
		e.log.Error("removing the first config's candidate", "error", err)
	}
}

func describeRefusal(rep *Report) string {
	var parts []string
	for _, pr := range rep.Problems {
		if pr.Severity == schema.SevError {
			parts = append(parts, strings.TrimSpace(pr.Path+" "+pr.Field+": "+pr.Message))
		}
	}
	if rep.Failed != nil {
		parts = append(parts, rep.Failed.Step+": "+rep.Failed.Error)
	}
	if len(parts) == 0 {
		return "no reason given"
	}
	return strings.Join(parts, "; ")
}

// firstPasswordHash turns a /system/user row's password-hash, which only a first config may carry,
// into its password: the argon2id hash the installer made from the installer's password (A-460) goes
// to the secret store as it is, and the row names it. The plaintext never reaches the box.
func (e *Engine) firstPasswordHash(row *firstConfigRow) error {
	h, ok := row.Fields["password-hash"]
	if !ok {
		return nil
	}
	s, _ := h.(string)
	if row.Path != "/system/user" || !login.ValidHash(s) {
		return errors.New("password-hash must be an argon2id hash, on a user")
	}
	ref, err := e.secrets.Put([]byte(s))
	if err != nil {
		return errors.New("the secret store can't be written")
	}
	fields := make(map[string]any, len(row.Fields))
	for k, v := range row.Fields {
		fields[k] = v
	}
	delete(fields, "password-hash")
	fields["password"] = map[string]any{"secret-ref": ref}
	row.Fields = fields
	return nil
}

func decodeFirstConfig(data []byte) (*firstConfigDoc, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	d.DisallowUnknownFields()
	var doc firstConfigDoc
	if err := d.Decode(&doc); err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("there's more after the document")
	}
	if doc.Format != firstConfigFormat {
		return nil, fmt.Errorf("the format is %q, not %s", doc.Format, firstConfigFormat)
	}
	return &doc, nil
}
