package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/update/bootenv"
)

// The boot environments' actions (update-flow-design.md, "Boot environments"; A-1522). The work is
// fw-update's; what the core adds is the preview an activation owes the operator: the commits the
// older version would not have, and every user, password or key that would come back as it was.

// configSchema is this build's config schema version, which a keep-auth file is written in: a variable
// so a test can be a build of a later one.
var configSchema = schema.Version

// ackAuth is the acknowledgement that goes ahead although users, passwords or keys would be restored.
const ackAuth = "auth"

// authPaths are the objects whose rows grant a way in.
var authPaths = []string{system.UserPath, system.SSHKeyPath, system.RootKeyPath}

// Preview is what activating a version would do.
type Preview struct {
	BE      string
	Version string
	Since   int // the revision of the config it holds
	Now     int // the running revision
	Commits []recon.CommitInfo
	// Restored are the changes an acknowledgement is needed for: what the older config would bring
	// back. Lost are rows made since, which the older version does not have.
	Restored []string
	Lost     []string
	Capped   string
	// Kept is what keep-auth=yes carries over in place of Restored and Lost: this box's users and keys
	// as they are, which the older version applies at its start.
	Kept []string
	// KeepAuth says keep-auth=yes was asked for.
	KeepAuth bool
}

// previewOf works out the preview from the commits since the version's config was cloned.
func previewOf(be bootenv.BE, now int, commits []recon.CommitInfo) Preview {
	p := Preview{BE: be.Name, Version: be.Version, Since: be.ConfigRevision, Now: now, Commits: commits}
	for _, c := range commits {
		for _, d := range c.Diff {
			if !slices.Contains(authPaths, d.Path) {
				continue
			}
			what := rowWhat(d)
			switch d.Op {
			case "remove":
				p.Restored = append(p.Restored, fmt.Sprintf("%s was removed (revision %d, %s): activating %s brings it back", what, c.Rev, c.Author, be.Version))
			case "add":
				p.Lost = append(p.Lost, fmt.Sprintf("%s was added (revision %d, %s): %s does not have it, so it will not exist", what, c.Rev, c.Author, be.Version))
			case "update":
				for _, f := range d.Fields {
					switch {
					case d.Path == system.UserPath && f.Name == "password":
						p.Restored = append(p.Restored, fmt.Sprintf("%s's password was changed (revision %d, %s): activating %s restores the old one", what, c.Rev, c.Author, be.Version))
					case d.Path == system.UserPath && f.Name == "disabled" && f.New.Bool():
						p.Restored = append(p.Restored, fmt.Sprintf("%s was disabled (revision %d, %s): activating %s enables it again", what, c.Rev, c.Author, be.Version))
					case d.Path == system.UserPath && f.Name == "group":
						p.Restored = append(p.Restored, fmt.Sprintf("%s's group was changed (revision %d, %s): activating %s restores the old one", what, c.Rev, c.Author, be.Version))
					}
				}
			}
		}
	}
	return p
}

func rowWhat(d schema.RowDiff) string {
	kind := map[string]string{system.UserPath: "user", system.SSHKeyPath: "ssh key", system.RootKeyPath: "root key"}[d.Path]
	n := d.Name
	if n == "" {
		n = d.ID
	}
	return kind + " " + n
}

// Lines is the preview as text, one line a fact.
func (p Preview) Lines() []string {
	out := []string{fmt.Sprintf("%s holds the config of revision %d; this box is at revision %d: %d commits since", p.BE, p.Since, p.Now, len(p.Commits))}
	for _, c := range p.Commits {
		l := fmt.Sprintf("revision %d, %s, %s", c.Rev, c.Time.UTC().Format("2006-01-02T15:04:05Z"), c.Author)
		if c.Message != "" {
			l += ": " + c.Message
		}
		l += fmt.Sprintf(" (%d rows changed)", len(c.Diff))
		out = append(out, l)
	}
	if p.Capped != "" {
		out = append(out, p.Capped)
	}
	if p.KeepAuth {
		out = append(out, fmt.Sprintf("keep-auth: %s takes this box's users and keys as they are at its start, before any login, in place of its own; each one after this is what it gets", p.Version))
		for _, k := range p.Kept {
			out = append(out, "kept: "+k)
		}
		return out
	}
	for _, r := range p.Restored {
		out = append(out, "needs ack=auth: "+r)
	}
	for _, r := range p.Lost {
		out = append(out, "lost: "+r)
	}
	if len(p.Restored) > 0 || len(p.Lost) > 0 {
		out = append(out, "keep-auth=yes carries this box's users and keys over instead, as they are")
	}
	return out
}

// beByName finds a boot environment in the last status.
func (s *Subsystem) beByName(ctx context.Context, name string) (bootenv.BE, error) {
	if !beName.MatchString(name) {
		return bootenv.BE{}, badArg("name", "E-UPDATE-9", "boot environment %q: must be a name such as fw-1.1.0", name)
	}
	s.refreshStatus(ctx)
	b := s.fwState()
	if b == nil {
		return bootenv.BE{}, errors.New("fw-update can't be read, so the boot environments are not known")
	}
	for _, e := range b.Environments {
		if e.Name == name {
			return e, nil
		}
	}
	return bootenv.BE{}, badArg("name", "E-UPDATE-10", "no boot environment %s", name)
}

func (s *Subsystem) beAction(ctx context.Context, env *recon.ActionEnv, name, selector string, args map[string]any) (map[string]any, error) {
	be, err := s.beByName(ctx, selector)
	if err != nil {
		return nil, err
	}
	str := func(k string) string { v, _ := args[k].(string); return v }
	flag := func(k string, def bool) bool {
		if v, ok := args[k].(bool); ok {
			return v
		}
		return def
	}
	switch name {
	case "pin", "unpin", "remove":
		if name == "remove" {
			if be.Running || be.Default {
				return nil, refused("E-UPDATE-11", "%s is the %s one: it is not removed", be.Name, map[bool]string{true: "running", false: "default"}[be.Running])
			}
			// An update that is armed, or on trial, holds a version of its own.
			s.mu.Lock()
			s.loadFlow()
			busy := s.flow.Install != nil && s.flow.Install.BE == be.Name && s.flow.Install.State != StIdle && s.flow.Install.State != StFailed
			s.mu.Unlock()
			// An install from a file or the index never names its version in the flow's state; the
			// preparation fw-update holds does.
			if fs := s.fwState(); fs != nil && fs.Prepared != nil && fs.Prepared.BE == be.Name {
				busy = true
			}
			if busy {
				return nil, &stateError{"E-UPDATE-BUSY", be.Name + " is in use by an update that is in progress: cancel it first"}
			}
			out, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, "be", "remove", be.Name)
			if err != nil {
				return nil, fmt.Errorf("fw-update be remove: %s", failReason(err, errOut))
			}
			s.refreshStatus(ctx)
			return map[string]any{"removed": be.Name, "steps": strings.Split(strings.TrimSpace(string(out)), "\n")}, nil
		}
		if _, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, "be", name, be.Name); err != nil {
			return nil, fmt.Errorf("fw-update be %s: %s", name, failReason(err, errOut))
		}
		s.refreshStatus(ctx)
		return map[string]any{name + "ned": be.Name}, nil
	case "note":
		text := strings.TrimSpace(str("text"))
		argv := []string{"be", "note", be.Name}
		if text != "" {
			argv = append(argv, text)
		}
		if _, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, argv...); err != nil {
			return nil, fmt.Errorf("fw-update be note: %s", failReason(err, errOut))
		}
		s.refreshStatus(ctx)
		return map[string]any{"note": text}, nil
	case "activate":
		if be.Running {
			return nil, refused("E-UPDATE-11", "%s is the one running", be.Name)
		}
		// keep-auth=yes (A-1882): this box's users and keys go to a file on the state dataset, which the
		// older core applies at its start. A version whose config schema is older than this one's can't
		// read the rows, so it is refused here rather than set aside there.
		keep := flag("keep-auth", false)
		if keep {
			if env == nil || env.KeepAuth == nil {
				return nil, refused("E-UPDATE-KEEPAUTH", "this core can't carry users and keys over to another version")
			}
			// A version whose schema is not known may not read the file either: refused
			// the same, and the way out is the same.
			if be.Schema == 0 {
				return nil, refused("E-UPDATE-KEEPAUTH", "%s's config schema version is not known, so it can't be told whether it reads the users and keys this version keeps (version %d): activate it without keep-auth, and ack=auth to have its own users and keys as they were", be.Name, configSchema)
			}
			if be.Schema < configSchema {
				return nil, refused("E-UPDATE-KEEPAUTH", "%s reads config schema version %d, and this version keeps users and keys in version %d, which it can't read: activate it without keep-auth, and ack=auth to have its own users and keys as they were", be.Name, be.Schema, configSchema)
			}
		}
		var commits []recon.CommitInfo
		capped := ""
		if env != nil && env.CommitsSince != nil && be.HasConfig {
			commits, err = env.CommitsSince(be.ConfigRevision)
			if err != nil {
				if !errors.Is(err, recon.ErrViewTooBig) {
					return nil, err
				}
				capped = err.Error()
			}
		}
		now := 0
		if env != nil && env.Revision != nil {
			now = env.Revision()
		}
		p := previewOf(be, now, commits)
		p.Capped = capped
		if keep {
			kept, err := env.KeepAuth(be.Version, be.Name, false)
			if err != nil {
				return nil, refused("E-UPDATE-KEEPAUTH", "%v", err)
			}
			p.KeepAuth, p.Kept, p.Restored, p.Lost = true, kept, nil, nil
		}
		if flag("preview", false) {
			return map[string]any{"preview": p.Lines(), "commits": len(p.Commits), "needs-ack": len(p.Restored) > 0}, nil
		}
		// A commit waiting for /confirm would have the update's own pre-flight cancel the activation
		// after it was accepted (OS-53-REFUSAL-1, A-3287): refused up front, before anything is written.
		if env != nil && env.ConfirmWaiting != nil && env.ConfirmWaiting() {
			return nil, &stateError{"E-UPDATE-BUSY", "a commit is waiting for its confirmation: confirm it, or let it revert, then activate " + be.Name}
		}
		if env != nil && env.SafeModeHeld != nil && env.SafeModeHeld() {
			return nil, &stateError{"E-UPDATE-BUSY", "safe mode is held, and the activation's trial would be refused at its arm: confirm or discard the commit, or leave safe mode, then activate " + be.Name}
		}
		acks, err := ackList(args["ack"])
		if err != nil {
			return nil, err
		}
		if len(p.Restored) > 0 && !slices.Contains(acks, ackAuth) {
			return nil, refused("E-UPDATE-AUTH", "activating %s would restore access as it was at revision %d. %s. Say ack=auth to go ahead, or preview=yes for the whole list", be.Name, be.ConfigRevision, strings.Join(p.Restored, "; "))
		}
		if capped != "" {
			// A version too far behind to list is not activated without being looked at.
			if !slices.Contains(acks, ackAuth) {
				return nil, refused("E-UPDATE-AUTH", "%s, so what would come back cannot be listed. Say ack=auth to go ahead", capped)
			}
		}
		// An install that is still going on would arm its own trial and boot over this activation: the
		// firmware's one-shot entry wins over the default dataset, and nothing would say so (found by
		// update-pair's abort, OS test 47, UPD-PAIR-ABORT-1). Refused, naming it.
		if why := s.installUnderway(); why != "" {
			return nil, &stateError{"E-UPDATE-BUSY", why + ": its trial would boot over this activation. Cancel it first, or wait for it to end"}
		}
		by := byOf(env)
		// The file is written before the version is made the one to boot, so it is there whenever it
		// boots, and kept up to date by each commit until then. An activation without keep-auth takes
		// away one an earlier activation left, so it is not applied.
		if keep {
			if _, err := env.KeepAuth(be.Version, be.Name, true); err != nil {
				return nil, refused("E-UPDATE-KEEPAUTH", "%v", err)
			}
		} else if env != nil && env.DropKeepAuth != nil {
			env.DropKeepAuth()
		}
		undo := func() {
			if keep && env.DropKeepAuth != nil {
				env.DropKeepAuth()
			}
		}
		if !flag("trial", true) {
			argv := []string{"be", "activate", be.Name, "-no-trial", "-by", by}
			if flag("force", false) {
				argv = append(argv, "-force")
			}
			if _, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, argv...); err != nil {
				undo()
				return nil, fmt.Errorf("fw-update be activate: %s", failReason(err, errOut))
			}
			s.refreshStatus(ctx)
			res := map[string]any{"activated": be.Name, "trial": false, "boots": "at the next reboot, with no trial"}
			if keep {
				res["keep-auth"] = p.Kept
			}
			return res, nil
		}
		// Through a trial it goes the way a retried version does: the same countdown, hold and cancel.
		id, from := newID(), s.runningVersion()
		if err := s.transition(EvRetry, func(in *installState) {
			*in = installState{ID: id, BE: be.Name, Version: be.Version, By: by, How: "activate", Activate: true, Force: flag("force", false), Acks: acks,
				Started: s.o.Now(), From: from, Stage: "preparing", File: be.Name}
		}); err != nil {
			undo()
			return nil, err
		}
		s.mu.Lock()
		s.flow.Missed = ""
		s.saveFlow()
		s.mu.Unlock()
		s.startJob(id, func(jctx context.Context) { s.runArm(jctx, env, id) })
		res := s.startedReply()
		res["preview"] = p.Lines()
		return res, nil
	}
	return nil, recon.ErrNoAction
}

// installUnderway says what an install that has not ended is doing, or empty when there is none: a
// check-only run changes nothing and doesn't count.
func (s *Subsystem) installUnderway() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadFlow()
	in := s.flow.Install
	if in == nil || in.Check {
		return ""
	}
	switch in.State {
	case StPreparing, StPrepared, StScheduled, StArmed, StRebooting, StDownloading:
		return fmt.Sprintf("an install of %s is %s here", in.Version, in.State)
	}
	return ""
}

func (s *Subsystem) runningVersion() string {
	if b := s.fwState(); b != nil {
		return b.Version
	}
	return ""
}

// verifyRootFiles compares the running version with the file list of its release, through fw-update, which
// mounts the dataset read only to look at it. deep hashes every file; without it size, mode, owner and
// links are compared. A version with no list kept says so, and shows what changed since its image.
func (s *Subsystem) verifyRootFiles(ctx context.Context, deep bool) (map[string]any, error) {
	argv := []string{"verify-be"}
	if deep {
		argv = append(argv, "-deep")
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	out, errOut, err := s.o.Exec(cctx, s.o.FWUpdate, argv...)
	var res struct {
		BE       string   `json:"be"`
		Deep     bool     `json:"deep"`
		Listed   int      `json:"listed"`
		Problems []string `json:"problems"`
		Diff     []string `json:"diff"`
		NoList   string   `json:"no-list"`
		Capped   bool     `json:"capped"`
	}
	if jerr := json.Unmarshal(out, &res); jerr != nil {
		return nil, fmt.Errorf("E-UPDATE-VERIFY: %s", failReason(err, errOut))
	}
	if err != nil || len(res.Problems) > 0 {
		shown := res.Problems
		if len(shown) > 10 {
			shown = append(slices.Clone(shown[:10]), fmt.Sprintf("and %d more", len(res.Problems)-10))
		}
		return nil, refused("E-UPDATE-VERIFY", "%s differs from its release's file list in %d places: %s", res.BE, len(res.Problems), strings.Join(shown, "; "))
	}
	m := map[string]any{"be": res.BE, "deep": res.Deep, "checked": res.Listed, "differences": 0}
	if res.NoList != "" {
		m["note"] = res.NoList
		m["changed-since-image"] = res.Diff
	}
	return m, nil
}

// selfTest starts the board self-test, which reboots the box (internal/update/box/selftestrun.go). It is
// asked for with confirm=yes and only on an idle box: nothing in progress, nothing on trial.
func (s *Subsystem) selfTest(ctx context.Context, env *recon.ActionEnv, args map[string]any) (map[string]any, error) {
	if drv, _ := args["accept"].(string); drv != "" {
		return s.selfTestAccept(ctx, env, drv, args)
	}
	if ok, _ := args["confirm"].(bool); !ok {
		return nil, badArg("confirm", "E-UPDATE-12", "self-test reboots the box, once to prove BootNext and again for each watchdog timer that resets it, and the box is out of service meanwhile: say confirm=yes")
	}
	s.refreshStatus(ctx)
	b := s.fwState()
	if b == nil {
		return nil, errors.New("fw-update can't be read, so it is not known that the box is idle")
	}
	s.mu.Lock()
	s.loadFlow()
	state := StIdle
	if s.flow.Install != nil {
		state = s.flow.Install.State
	}
	s.mu.Unlock()
	if state != StIdle && state != StFailed {
		return nil, &stateError{"E-UPDATE-BUSY", "an update is " + state + ": a self-test waits for an idle box"}
	}
	if b.State != "idle" && b.State != "committed" && b.State != "reverted" {
		return nil, &stateError{"E-UPDATE-BUSY", "the update state is " + b.State + ": a self-test waits for an idle box"}
	}
	out, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, "self-test", "-yes")
	if err != nil {
		return nil, fmt.Errorf("fw-update self-test: %s", failReason(err, errOut))
	}
	return map[string]any{"state": "rebooting", "output": strings.TrimSpace(string(out))}, nil
}

// selfTestAccept records a watchdog timer that resets the board but reports no reset flag, once two
// self-tests have seen it do so (A-2375). It is on the audit trail before it acts, and refused when
// that cannot be written. confirm is not needed: the box does not reboot.
func (s *Subsystem) selfTestAccept(ctx context.Context, env *recon.ActionEnv, driver string, args map[string]any) (map[string]any, error) {
	if ok, _ := args["confirm"].(bool); ok {
		return nil, badArg("confirm", "E-UPDATE-12", "accept takes a driver and nothing else: confirm is for starting the self-test")
	}
	if env == nil || env.Audit == nil {
		return nil, errors.New("accepting a watchdog timer is audited, and the audit trail is not available")
	}
	if err := env.Audit("update.self-test-accept", "/system/update", "accepted watchdog driver "+driver+" as this board's timer: two self-tests restarted the box and the driver reports no reset flag"); err != nil {
		return nil, fmt.Errorf("the audit entry could not be written, so nothing was accepted: %v", err)
	}
	out, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, "self-test", "accept", driver, byOf(env))
	if err != nil {
		return nil, fmt.Errorf("fw-update self-test accept: %s", failReason(err, errOut))
	}
	// The status cache held the self-test record from before the acceptance: it is emptied so the next
	// read asks fw-update again and shows the timer as accepted at once (A-2724).
	s.mu.Lock()
	s.snap = snapshot{}
	s.mu.Unlock()
	return map[string]any{"accepted": driver, "output": strings.TrimSpace(string(out))}, nil
}
