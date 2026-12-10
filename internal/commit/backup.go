package commit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/totp"
)

// totpBackup is the TOTP enrolments in a backup that has secrets. The whole payload is sealed
// under the passphrase, so the secrets are in it as they are, and go back into the secret store
// under the restoring box's own key.
type totpBackup struct {
	Records map[string]*totpRecord `json:"records"`
	Secrets map[string][]byte      `json:"secrets,omitempty"`
}

// MakeBackup builds a backup file of the running config in memory: the export with the secrets
// sealed under the passphrase when withSecrets is set (A-503), the users' preferences, and with
// secrets their TOTP enrolments. The master key is never in it. A backup with secrets needs
// backup-secrets. It holds no container volumes; MakeBackupTo does.
func (e *Engine) MakeBackup(a Actor, passphrase string, withSecrets bool) ([]byte, backup.Header, error) {
	var buf bytes.Buffer
	h, err := e.MakeBackupTo(a, &buf, passphrase, withSecrets, nil, nil)
	if err != nil {
		return nil, h, err
	}
	return buf.Bytes(), h, nil
}

// MakeBackupTo writes a backup file to w, with container volumes in it (BACKUP-CT-1). A volume
// holds whatever its container wrote, secrets included, so a backup with volumes needs
// backup-secrets as one with secrets does. datasets lists the volumes, without streams, and send
// writes volume i's stream; with volumes the file is streamed (version 3, A-2710), and without, it
// is version 1, which every image reads. On an error, what was written to w is not a backup.
func (e *Engine) MakeBackupTo(a Actor, w io.Writer, passphrase string, withSecrets bool, datasets []backup.DatasetImage, send func(i int, w io.Writer) error) (backup.Header, error) {
	var h backup.Header
	if err := a.requirePath(PermRead, system.BackupPath); err != nil {
		return h, err
	}
	if !e.readsAll(a) {
		// A backup is the whole config (A-794).
		return h, refuse(ErrForbidden, "E-PERM", "permission", system.BackupPath, "a backup is the whole config, and this user can't read all of it")
	}
	if len(passphrase) < backup.MinPassphrase {
		return h, refuse(ErrInvalid, "E-PASSPHRASE", "passphrase", system.BackupPath, fmt.Sprintf("a backup is sealed under a passphrase of at least %d bytes", backup.MinPassphrase))
	}
	if withSecrets || len(datasets) > 0 {
		if err := a.require(PermSecrets, system.BackupPath); err != nil {
			return h, err
		}
	}
	if len(datasets) > 0 && send == nil {
		return h, errors.New("a backup with volumes needs their streams")
	}
	exportPass := ""
	if withSecrets {
		exportPass = passphrase
	}
	// The revision and the document are read together, so the name says what the file holds.
	doc, rev, cfg, err := e.exportRunning(a, exportPass)
	if err != nil {
		return h, err
	}
	p := backup.Payload{Config: doc, Personal: &backup.Personal{}, Datasets: datasets}
	prefs, err := e.loadPersonal()
	if err != nil {
		return h, fmt.Errorf("reading preferences: %w", err)
	}
	if p.Personal.Preferences, err = json.Marshal(prefs); err != nil {
		return h, err
	}
	if withSecrets {
		tb, err := e.totpForBackup()
		if err != nil {
			return h, err
		}
		if p.Personal.TOTP, err = json.Marshal(tb); err != nil {
			return h, err
		}
	}
	box := "flintwall"
	if r, ok := cfg.Row("/system/identity", schema.SingletonID); ok && r.Get("name").Str() != "" {
		box = r.Get("name").Str()
	}
	h = backup.Header{Box: box, SchemaVersion: cfg.Snapshot().SchemaVersion, Revision: rev, Time: e.now(), HasSecrets: withSecrets}
	var streamed int64
	if len(datasets) == 0 {
		data, err := backup.Seal(h, p, passphrase)
		if err != nil {
			return h, err
		}
		if h, err = backup.ReadHeader(data); err != nil {
			return h, err
		}
		if _, err := w.Write(data); err != nil {
			return h, err
		}
	} else {
		bw, hdr, err := backup.NewWriter(w, h, p, passphrase)
		if err != nil {
			return h, err
		}
		h = hdr
		for i := range datasets {
			if _, err := bw.Volume(func(vw io.Writer) error { return send(i, vw) }); err != nil {
				return h, err
			}
		}
		if err := bw.Close(); err != nil {
			return h, err
		}
		for _, n := range bw.VolumeBytes() {
			streamed += n
		}
	}
	en := a.entry("backup.make")
	en.Path, en.Commit, en.Result = system.BackupPath, rev, "success"
	if withSecrets {
		en.Detail = "with secrets, sealed under a passphrase"
	}
	if len(datasets) > 0 {
		if en.Detail != "" {
			en.Detail += "; "
		}
		en.Detail += fmt.Sprintf("with %d container volumes (%d bytes of stream)", len(datasets), streamed)
	}
	e.mustAudit(en)
	return h, nil
}

func (e *Engine) totpForBackup() (*totpBackup, error) {
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	if err != nil {
		return nil, fmt.Errorf("reading TOTP enrolments: %w", err)
	}
	tb := &totpBackup{Records: map[string]*totpRecord{}, Secrets: map[string][]byte{}}
	for user, r := range m {
		if r.Secret == "" {
			continue // an enrolment not yet confirmed is not one
		}
		plain, err := e.secrets.Get(r.Secret)
		if err != nil {
			return nil, fmt.Errorf("TOTP secret of %s: %w", user, err)
		}
		c := *r
		c.Pending = ""
		tb.Records[user] = &c
		tb.Secrets[r.Secret] = plain
	}
	return tb, nil
}

// RestoreBackup opens a backup file and stages it in a candidate through Import, so it gets the
// same diff, validation and preview as anything else, and nothing is applied. The secrets in it go
// into this box's secret store, under this box's master key. A file with secrets needs
// backup-secrets, and a wrong passphrase stores nothing.
//
// The file is read as it comes (A-2711): every frame of a streamed file, the volumes' included, is read
// and authenticated before anything is staged, so a damaged or cut file stages nothing.
func (e *Engine) RestoreBackup(a Actor, candID string, r io.Reader, passphrase string, keepNodeSpecific bool) (map[string]any, error) {
	if err := a.require(PermWrite, system.BackupPath); err != nil {
		return nil, err
	}
	f, err := backup.ReadFrom(r)
	if err != nil {
		return nil, refuse(ErrInvalid, "E-BACKUP", "format", system.BackupPath, err.Error())
	}
	h := f.Header
	if h.HasSecrets {
		if err := a.require(PermSecrets, system.BackupPath); err != nil {
			return nil, err
		}
	}
	p, err := e.openBackup(a, "backup.restore", f, passphrase)
	if err != nil {
		return nil, err
	}
	if err := e.finishBackup(a, "backup.restore", f); err != nil {
		return nil, err
	}
	if h.SchemaVersion > schema.Version {
		return nil, refuse(ErrInvalid, "E-BACKUP", "version", system.BackupPath,
			fmt.Sprintf("this backup has config version %d and this image supports up to %d: update the box first", h.SchemaVersion, schema.Version))
	}
	imp := ""
	if h.HasSecrets {
		imp = passphrase
	}
	res, err := e.Import(a, candID, p.Config, ImportOptions{Passphrase: imp, KeepNodeSpecific: keepNodeSpecific, FromBackup: true})
	if err != nil {
		return nil, err
	}
	en := a.entry("backup.restore")
	en.Path, en.Result = system.BackupPath, "success"
	en.Detail = fmt.Sprintf("revision %d of %s into candidate %s", h.Revision, h.Box, res.Candidate.ID)
	e.mustAudit(en)
	out := map[string]any{"candidate": res.Candidate, "box": h.Box, "revision": h.Revision, "time": h.Time, "has-secrets": h.HasSecrets,
		"personal": p.Personal != nil}
	if len(p.Datasets) > 0 {
		// Not restored here: the volumes go back once the restored config is committed, with
		// restore-datasets, as their containers have to exist.
		vols := []string{}
		sizes := f.VolumeBytes()
		for i, d := range p.Datasets {
			size := "size not known"
			if i < len(sizes) {
				size = fmt.Sprintf("%d bytes", sizes[i])
			}
			vols = append(vols, fmt.Sprintf("%s/%s: %s, %s", d.ContainerName, d.MountName, d.Snapshot, size))
		}
		out["datasets"] = vols
	}
	if len(res.Problems) > 0 {
		out["problems"] = res.Problems
	}
	if !h.HasSecrets {
		out["note"] = "this backup has no secrets: every secret setting needs its value again"
	}
	return out, nil
}

// RestoreDatasets opens a backup and hands the container volumes in it to apply, which puts them
// back (BACKUP-CT-1). They are data a container wrote and may hold secrets, so it needs
// backup-secrets as well as write permission. A wrong passphrase, or a file with no volumes, applies
// nothing.
//
// apply gets the payload's list and the file, which gives the streams in order, each byte
// authenticated, and must not use what it received until the file's Finish succeeds (A-2711).
func (e *Engine) RestoreDatasets(a Actor, r io.Reader, passphrase string, apply func([]backup.DatasetImage, backup.VolumeSource) (map[string]any, error)) (map[string]any, error) {
	if err := a.require(PermWrite, system.BackupPath); err != nil {
		return nil, err
	}
	if err := a.require(PermSecrets, system.BackupPath); err != nil {
		return nil, err
	}
	f, err := backup.ReadFrom(r)
	if err != nil {
		return nil, refuse(ErrInvalid, "E-BACKUP", "format", system.BackupPath, err.Error())
	}
	h := f.Header
	p, err := e.openBackup(a, "backup.restore-datasets", f, passphrase)
	if err != nil {
		return nil, err
	}
	if len(p.Datasets) == 0 {
		return nil, refuse(ErrInvalid, "E-BACKUP", "datasets", system.BackupPath, "this backup holds no container volumes")
	}
	// The entry goes first, and with it unwritable nothing is replaced: containers are stopped and
	// their data put back. The result is a second entry.
	begin := a.entry("backup.restore-datasets")
	begin.Path, begin.Result = system.BackupPath, "started"
	begin.Detail = fmt.Sprintf("revision %d of %s: %d volumes in the backup", h.Revision, h.Box, len(p.Datasets))
	if err := e.audit.Append(begin); err != nil {
		return nil, refuse(ErrFailure, "E-BACKUP", "audit", system.BackupPath, "the volumes were not restored: the audit log can't be written: "+err.Error())
	}
	res, aerr := apply(p.Datasets, f)
	en := a.entry("backup.restore-datasets")
	en.Path, en.Result = system.BackupPath, "success"
	en.Detail = fmt.Sprintf("revision %d of %s: %d volumes in the backup", h.Revision, h.Box, len(p.Datasets))
	if aerr != nil {
		en.Result, en.Detail = "failed", en.Detail+": "+aerr.Error()
	}
	e.mustAudit(en)
	return res, aerr
}

// RestorePersonal puts the users' preferences, and the TOTP enrolments of a backup with secrets,
// back, for the users this box has. They are not config and are in no commit, so they are restored
// on their own, after the restored config is committed and its users exist. Users the box does
// not have are listed and left out. Everything is checked before anything is written, so a file
// that is refused changes nothing, and backup-secrets is needed only for a file that holds TOTP.
func (e *Engine) RestorePersonal(a Actor, r io.Reader, passphrase string) (map[string]any, error) {
	if err := a.require(PermWrite, system.BackupPath); err != nil {
		return nil, err
	}
	f, err := backup.ReadFrom(r)
	if err != nil {
		return nil, refuse(ErrInvalid, "E-BACKUP", "format", system.BackupPath, err.Error())
	}
	h := f.Header
	p, err := e.openBackup(a, "backup.restore-personal", f, passphrase)
	if err != nil {
		return nil, err
	}
	// The whole file, read and authenticated, before any of it is used.
	if err := e.finishBackup(a, "backup.restore-personal", f); err != nil {
		return nil, err
	}
	if p.Personal == nil {
		return nil, refuse(ErrInvalid, "E-BACKUP", "personal", system.BackupPath, "this backup holds no user state")
	}
	if len(p.Personal.TOTP) > 0 {
		if err := a.require(PermSecrets, system.BackupPath); err != nil {
			return nil, err
		}
	}
	_, cfg := e.Running()
	users := map[string]bool{}
	for _, r := range cfg.Rows(system.UserPath) {
		users[r.Get("name").Str()] = true
	}
	var skipped []string
	bad := func(what string) error {
		return refuse(ErrInvalid, "E-BACKUP", "personal", system.BackupPath, what)
	}

	// Pass one: read and check both halves.
	var prefs map[string]map[string]map[string]any // object path, user, field
	nPrefs := 0
	if len(p.Personal.Preferences) > 0 {
		var in map[string]map[string]map[string]any
		if err := json.Unmarshal(p.Personal.Preferences, &in); err != nil {
			return nil, bad("the preferences in this backup can't be read")
		}
		prefs = map[string]map[string]map[string]any{}
		restored := map[string]bool{}
		for _, path := range sortedKeys(in) {
			o := e.reg.Object(path)
			if o == nil || !o.Personal {
				return nil, bad("the preferences in this backup are for " + path + ", which isn't a personal object on this box")
			}
			for _, u := range sortedKeys(in[path]) {
				vals := map[string]any{}
				for _, name := range sortedKeys(in[path][u]) {
					f := o.Field(name)
					if f == nil || name == "id" {
						return nil, bad(fmt.Sprintf("the preferences of %s have a field %s that %s doesn't have", u, name, path))
					}
					raw := in[path][u][name]
					if n, ok := raw.(float64); ok {
						raw = json.Number(strconv.FormatFloat(n, 'f', -1, 64))
					}
					v, err := f.Type.Normalize(raw)
					if err != nil {
						return nil, bad(fmt.Sprintf("the preference %s of %s: %v", name, u, err))
					}
					vals[name] = v
				}
				if !users[u] {
					skipped = append(skipped, u)
					continue
				}
				if prefs[path] == nil {
					prefs[path] = map[string]map[string]any{}
				}
				prefs[path][u] = vals
				restored[u] = true
			}
		}
		nPrefs = len(restored)
	}
	var tb totpBackup
	haveTOTP := len(p.Personal.TOTP) > 0
	if haveTOTP {
		if err := json.Unmarshal(p.Personal.TOTP, &tb); err != nil {
			return nil, bad("the TOTP enrolments in this backup can't be read")
		}
		for _, u := range sortedKeys(tb.Records) {
			r := tb.Records[u]
			if r == nil {
				return nil, bad("the TOTP enrolment of " + u + " is empty")
			}
			if users[u] {
				if _, ok := tb.Secrets[r.Secret]; !ok {
					return nil, bad("the backup has no secret for the TOTP enrolment of " + u)
				}
			}
		}
		// An enrolment is how its user logs in, so it is written under the rule every other change of a
		// login is (A-2261): a token never, and for another user only an actor whose group
		// holds all that the user's does. All of the file is judged before any of it is written.
		en := a.entry("backup.restore-personal")
		en.Path = system.BackupPath
		for _, u := range sortedKeys(tb.Records) {
			if !users[u] {
				continue
			}
			if err := refuseToken(a, system.BackupPath, "restoring a TOTP enrolment"); err != nil {
				return nil, err
			}
			for _, row := range cfg.Rows(system.UserPath) {
				if row.Get("name").Str() == u {
					if err := e.refuseEscalation(a, cfg, row, en); err != nil {
						return nil, err
					}
				}
			}
		}
	}

	// The entry goes first, and with it unwritable nothing is written. The result is a second entry.
	begin := a.entry("backup.restore-personal")
	begin.Path, begin.Result = system.BackupPath, "started"
	begin.Detail = fmt.Sprintf("revision %d of %s", h.Revision, h.Box)
	if err := e.audit.Append(begin); err != nil {
		return nil, refuse(ErrFailure, "E-BACKUP", "audit", system.BackupPath, "nothing was restored: the audit log can't be written: "+err.Error())
	}

	failed := func(err error) (map[string]any, error) {
		en := a.entry("backup.restore-personal")
		en.Path, en.Result, en.Detail = system.BackupPath, "failed", err.Error()
		e.mustAudit(en)
		return nil, err
	}

	// Pass two: write. The TOTP half goes first, as it is the one that can fail on the secret
	// store; each half takes the lock its writers take.
	nTOTP, nCodes := 0, 0
	var totpUsers []string
	if haveTOTP {
		totpMu.Lock()
		m, err := e.loadTOTP()
		if err == nil {
			for _, u := range sortedKeys(tb.Records) {
				if !users[u] {
					skipped = append(skipped, u)
					continue
				}
				in := tb.Records[u]
				// The secret goes under a reference of this box's own, never the file's: a reference in a
				// file can name any secret in the store, and storing under it answers whether a guess at
				// that secret is right (A-3016). The record takes what a backup is meant to carry; the
				// counters of wrong codes are this box's, kept as they are.
				var ref string
				if ref, err = e.secrets.Put(tb.Secrets[in.Secret]); err != nil {
					break
				}
				// The last step used is kept so a restore reopens no replay, but not beyond the step after the
				// present one: a file with a step far ahead would refuse every later code.
				r := &totpRecord{Secret: ref, Enrolled: in.Enrolled, Recovery: slices.Clone(in.Recovery), LastStep: min(in.LastStep, totp.Counter(e.now())+1)}
				if cur := m[u]; cur != nil {
					r.LastStep, r.Wrong, r.WrongAt = max(r.LastStep, cur.LastStep), cur.Wrong, cur.WrongAt
				}
				r.Changed = e.changeStamp(m[u]) // newer than the peer's, so the restore reaches it
				m[u] = r
				nTOTP++
				nCodes += len(r.Recovery)
				totpUsers = append(totpUsers, u)
			}
		}
		if err == nil && nTOTP > 0 {
			err = e.saveTOTP(m)
		}
		totpMu.Unlock()
		if err != nil {
			return failed(err)
		}
	}
	if nPrefs > 0 {
		prefMu.Lock()
		all, err := e.loadPersonal()
		if err == nil {
			for path, byUser := range prefs {
				if all[path] == nil {
					all[path] = map[string]map[string]any{}
				}
				for u, vals := range byUser {
					all[path][u] = vals
				}
			}
			err = e.stateDir.Save(preferencesFile, all)
		}
		prefMu.Unlock()
		if err != nil {
			return failed(err)
		}
	}
	slices.Sort(skipped)
	skipped = slices.Compact(skipped)
	en := a.entry("backup.restore-personal")
	en.Path, en.Result = system.BackupPath, "success"
	en.Detail = fmt.Sprintf("revision %d of %s: preferences of %d users, TOTP of %d (%s), %d recovery codes", h.Revision, h.Box, nPrefs, nTOTP, strings.Join(totpUsers, ", "), nCodes)
	if err := e.audit.Append(en); err != nil {
		return nil, err
	}
	return map[string]any{"preferences": nPrefs, "totp": nTOTP, "totp-users": totpUsers, "recovery-codes": nCodes, "skipped-users": skipped}, nil
}

// openBackup opens a file with the passphrase. A wrong one, or a changed file, is refused, and on the
// audit record as denied.
func (e *Engine) openBackup(a Actor, event string, f *backup.File, passphrase string) (backup.Payload, error) {
	p, err := f.Unlock(passphrase)
	if err != nil {
		en := a.entry(event)
		en.Path, en.Result, en.Detail = system.BackupPath, "denied", err.Error()
		e.mustAudit(en)
		if errors.Is(err, backup.ErrPassphrase) {
			return p, refuseField(ErrInvalid, "E-PASSPHRASE", "passphrase", system.BackupPath, "passphrase", err.Error())
		}
		return p, refuse(ErrInvalid, "E-BACKUP", "format", system.BackupPath, err.Error())
	}
	return p, nil
}

// finishBackup reads the rest of an opened file and checks it whole: a damaged or cut file is refused,
// and on the audit record as denied.
func (e *Engine) finishBackup(a Actor, event string, f *backup.File) error {
	if err := f.Finish(); err != nil {
		en := a.entry(event)
		en.Path, en.Result, en.Detail = system.BackupPath, "denied", err.Error()
		e.mustAudit(en)
		return refuse(ErrInvalid, "E-BACKUP", "format", system.BackupPath, err.Error())
	}
	return nil
}
