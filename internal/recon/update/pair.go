package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/ha/update"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/fetch"
	"flintwall.org/flintwall/internal/update/preflight"
	"flintwall.org/flintwall/internal/update/release"
)

// update-pair's hands (A-396, A-654, A-1403): the Driver the HA procedure runs, and the peer's side it
// talks to. The order, the freeze and the aborts are internal/ha/update's; what each step does to an
// image, to the peer or to this box is here.

// PairLink is the pair's channel, as update-pair uses it (internal/ha/replica).
type PairLink interface {
	SendFile(ctx context.Context, name string, size int64, sha string, rate int64, open func(offset int64) (io.ReadCloser, error)) error
	PeerInstall(ctx context.Context, name, sha, version, by string, acks []string) ([]string, error)
	PeerRevert(ctx context.Context, by string) error
	// PeerRunning is the release the peer runs and what its update is doing, and whether its heartbeat
	// is recent.
	PeerRunning() (version, state string, reachable bool)
}

// PairHA is the HA subsystem's side: the readiness the procedure waits on.
type PairHA interface {
	// Ready says both boxes are healthy, in sync, with no commit waiting to be confirmed, this box
	// active and the peer its standby; or why not.
	Ready() error
	// PeerStandbySynced says the peer is the standby, not preempting, with its config and connection
	// state in sync.
	PeerStandbySynced() bool
	// PeerActiveHealthy says the peer is the active and healthy.
	PeerActiveHealthy() bool
	// SelfActive says this box holds the active role now.
	SelfActive() bool
}

// SyncNoter is a PairHA that says, after PeerStandbySynced, when it counted the peer as in sync on
// something other than the two boxes' trees agreeing (A-4091).
type SyncNoter interface {
	PeerSyncNote() string
}

// PairDriver is update.Driver for this box.
type PairDriver struct {
	s    *Subsystem
	env  func() *recon.ActionEnv
	link PairLink
	ha   PairHA
	// acks are what update-pair was told to acknowledge, for both boxes' installs.
	acks []string
	// syncNote is what peer-ready's record says when the peer's tree was not compared (A-4091).
	syncNote string
	// the file update-pair works with
	file string
	size int64
	sha  string
}

// NewPairDriver makes the Driver. env gives an environment that may run actions as the system.
func (s *Subsystem) NewPairDriver(env func() *recon.ActionEnv, link PairLink, ha PairHA) *PairDriver {
	return &PairDriver{s: s, env: env, link: link, ha: ha}
}

var _ update.Driver = (*PairDriver)(nil)

// pairAcks are the acknowledgements update-pair may carry to an install: the ones preflight asks an
// operator for, and nothing else, so a peer's request can't name one it does not offer.
var pairAcks = []string{preflight.AckNoWatchdog, preflight.AckDegraded, preflight.AckAddons, preflight.AckEncrypted}

// SetAcks sets what the next update-pair acknowledges on both boxes (UPD-PAIR-ACK-1).
func (d *PairDriver) SetAcks(acks []string) { d.acks = cleanPairAcks(acks) }

func cleanPairAcks(acks []string) []string {
	var out []string
	for _, a := range acks {
		if slices.Contains(pairAcks, a) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// Version implements update.Driver. It is asked when the pair's state is restored at the core's start,
// before the subsystem has read fw-update's status once, so it reads it then rather than answer with
// nothing and have a pair update that worked recorded as one that didn't hold.
func (d *PairDriver) Version() string {
	if v := d.s.runningVersion(); v != "" {
		return v
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d.s.refreshStatus(ctx)
	return d.s.runningVersion()
}

// Precheck implements update.Driver.
func (d *PairDriver) Precheck(ctx context.Context) error {
	d.s.refreshStatus(ctx)
	b := d.s.fwState()
	if b == nil {
		return errors.New("fw-update can't be read, so it is not known that this box is idle")
	}
	if st := d.s.flowState(); st != StIdle && st != StFailed {
		return fmt.Errorf("an update is %s here: finish or cancel it first", st)
	}
	if b.State != "idle" && b.State != "committed" && b.State != "reverted" {
		return fmt.Errorf("the update state here is %s: it must be idle", b.State)
	}
	// A box that needs an acknowledgement says so now, before commits are frozen and an image is sent,
	// and not at its install (UPD-PAIR-ACK-1). This box's is known here; the peer's install says so in
	// its own words and stops the update with the freeze lifted.
	if b.Watchdog == "" && !slices.Contains(b.Acked, preflight.AckNoWatchdog) && !slices.Contains(d.acks, preflight.AckNoWatchdog) {
		return errors.New("this box has no timer proved by a self-test, and it hasn't been acknowledged: run update-pair with ack=no-watchdog, which is kept on this box and given to the peer's install too")
	}
	peerVer, peerState, ok := d.link.PeerRunning()
	if !ok {
		return errors.New("the peer's heartbeat is not arriving")
	}
	// A peer on another release than this box's is a pair on mixed versions, left by an update-pair that
	// stopped part-way or an install by hand. Going on would take the peer's heartbeat for "installed"
	// before it had installed anything, so it says what to do instead.
	if mine := b.Version; mine != "" && peerVer != "" && peerVer != mine {
		return fmt.Errorf("the peer runs %s and this box %s, so the pair is on mixed versions: install on this box with ack=pair, or revert the peer, before running update-pair", peerVer, mine)
	}
	if peerState != "idle" && peerState != "" && peerState != "reverted" {
		return fmt.Errorf("the peer's update is %s: it must be idle", peerState)
	}
	return d.ha.Ready()
}

// Fetch implements update.Driver: the newest release the last check offers as available, fetched here
// and verified, held in staging for the send and for this box's own install.
func (d *PairDriver) Fetch(ctx context.Context) (update.Image, error) {
	env := d.env()
	st := d.s.settingsNow(env)
	if d.s.o.ExecUpdater == nil {
		return update.Image{}, errors.New("this daemon cannot run the updater as its own user, so it will not download")
	}
	b := d.s.fwState()
	if b == nil || b.Check == nil {
		return update.Image{}, errors.New("no check has run: run /system/update check first")
	}
	if err := d.s.offersUsable(b); err != nil {
		return update.Image{}, err
	}
	var offer *fetch.Offer
	for i := range b.Check.Available {
		o := &b.Check.Available[i]
		if o.Status == "available" && release.CompareVersions(o.Version, b.Version) > 0 &&
			(offer == nil || release.CompareVersions(o.Version, offer.Version) > 0) {
			offer = o
		}
	}
	if offer == nil {
		return update.Image{}, errors.New("no release newer than this box's is available")
	}
	ent := fetch.Entry{Version: offer.Version, Channel: offer.Channel, File: offer.File, Size: offer.Size, SHA256: offer.SHA256}
	if err := ent.Validate(); err != nil {
		return update.Image{}, err
	}
	if err := d.s.fetchFile(ctx, st, ent); err != nil {
		return update.Image{}, err
	}
	// Verified here: signature, manifest, preflight, nothing changed. The peer verifies it again.
	path := filepath.Join(d.s.o.Staging, ent.File)
	if _, errOut, err := d.s.o.Exec(ctx, d.s.o.FWUpdate, "verify", path); err != nil {
		return update.Image{}, fmt.Errorf("E-UPDATE-VERIFY: %s", failReason(err, errOut))
	}
	// This box's own preflight, as its install would run it, now: the peer's says nothing of this box's
	// pool, addons and space, and a refusal found only at update-self is found after the peer was
	// updated, the role moved and the soak ran.
	argv := []string{"install", path, "-by", ByPair, "-how", "pair", "-source", ent.File}
	argv = append(argv, (&expectDoc{SHA256: ent.SHA256, Version: ent.Version, Channel: ent.Channel}).args()...)
	argv = append(argv, ackArgs(d.acks)...)
	argv = append(argv, settingsArgs(st)...)
	argv = append(argv, "-check")
	cctx, cancel := context.WithTimeout(ctx, prepTimeout)
	defer cancel()
	if _, errOut, err := d.s.o.Exec(cctx, d.s.o.FWUpdate, argv...); err != nil {
		return update.Image{}, fmt.Errorf("this box's own preflight refuses %s, so nothing was sent and the peer was not touched: %s", ent.Version, failReason(err, errOut))
	}
	d.file, d.size, d.sha = ent.File, ent.Size, ent.SHA256
	return update.Image{Version: ent.Version, Digest: ent.SHA256}, nil
}

// selfRebootWatch is how long update-pair watches, after this box's install is armed, for the reboot not
// being started: the box goes down within seconds, so a reboot still not begun after this has failed.
var selfRebootWatch = 3 * time.Minute

var _ update.SelfWatcher = (*PairDriver)(nil)

// WatchSelfReboot implements update.SelfWatcher: it follows this box's install until it fails or ends
// without a reboot, which it says, or the box goes down, or the time is up.
func (d *PairDriver) WatchSelfReboot(ctx context.Context) error {
	end := d.s.o.Now().Add(selfRebootWatch)
	for {
		d.s.mu.Lock()
		d.s.loadFlow()
		in := d.s.flow.Install
		state, reason := StIdle, ""
		if in != nil {
			state, reason = in.State, in.Reason
		}
		d.s.mu.Unlock()
		switch state {
		case StFailed:
			return fmt.Errorf("this box's install did not reboot it: %s", reason)
		case StIdle:
			return errors.New("this box's install ended without rebooting it")
		}
		if !d.s.o.Now().Before(end) {
			return nil
		}
		if err := d.s.sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}

// Send implements update.Driver.
func (d *PairDriver) Send(ctx context.Context, img update.Image) error {
	if d.file == "" || img.Digest != d.sha {
		return errors.New("the image to send is not the one fetched")
	}
	path := filepath.Join(d.s.o.Staging, d.file)
	st := d.s.settingsNow(d.env())
	return d.link.SendFile(ctx, d.file, d.size, d.sha, st.Rate, func(off int64) (io.ReadCloser, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			f.Close()
			return nil, err
		}
		return f, nil
	})
}

// UpdatePeer implements update.Driver: the peer runs its own install of the file it received, with its
// own preflight, and says what that found. The peer arms its trial and reboots at once, and its answer
// can be lost with the link as it goes down, which left this step waiting out the request's 45 minutes
// with the peer already back on the new release (OS test 47, A-1707). So the peer's heartbeat ends the
// wait too: armed or rebooting, or running the release, is the install done.
func (d *PairDriver) UpdatePeer(ctx context.Context, img update.Image) error {
	type answer struct {
		rows []string
		err  error
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// A peer that already runs the release proves nothing by saying so: its heartbeat counts as the
	// install done only when it ran something else when this started.
	before, _, beforeOK := d.link.PeerRunning()
	already := beforeOK && before == img.Version
	got := make(chan answer, 1)
	go func() {
		rows, err := d.link.PeerInstall(cctx, d.file, d.sha, img.Version, ByPair, d.acks)
		got <- answer{rows, err}
	}()
	for {
		select {
		case a := <-got:
			if a.err != nil {
				return fmt.Errorf("the peer's install: %w%s", a.err, peerAckHint(a.err))
			}
			d.s.o.Log.Info("update-pair: the peer is installing", "version", img.Version, "preflight", strings.Join(a.rows, "; "))
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(peerPoll):
		}
		if v, state, ok := d.link.PeerRunning(); ok && (state == StArmed || state == StRebooting || (v == img.Version && !already)) {
			d.s.o.Log.Info("update-pair: the peer is installing, by its heartbeat", "version", img.Version, "peer-runs", v, "peer-update", state)
			return nil
		}
	}
}

// peerPoll is how often UpdatePeer reads the peer's heartbeat while it waits for the install's answer.
var peerPoll = time.Second

// PeerReady implements update.Driver.
func (d *PairDriver) PeerReady(ctx context.Context, img update.Image) (bool, error) {
	v, state, ok := d.link.PeerRunning()
	if ok && state == "reverted" && v != img.Version {
		// Its trial failed and it went back to what it ran: no release is coming, and commits are frozen
		// on both boxes while this waits, so it stops now and says why, and does not run out its time.
		return false, fmt.Errorf("the peer's update to %s was reverted by the peer, which runs %s again: its /system/update says why", img.Version, v)
	}
	if !ok || v != img.Version {
		return false, nil
	}
	if state != "idle" && state != "" {
		return false, nil
	}
	ok = d.ha.PeerStandbySynced()
	if n, is := d.ha.(SyncNoter); ok && is {
		d.syncNote = n.PeerSyncNote()
	}
	return ok, nil
}

var _ update.StepNoter = (*PairDriver)(nil)

// StepNote implements update.StepNoter.
func (d *PairDriver) StepNote(step string) string {
	if step == update.StepPeerReady {
		return d.syncNote
	}
	return ""
}

// Failover implements update.Driver.
func (d *PairDriver) Failover(ctx context.Context) error {
	_, err := d.env().RunAction(ctx, "/system/ha", "", "failover", nil)
	return err
}

// PeerHealthy implements update.Driver.
func (d *PairDriver) PeerHealthy(ctx context.Context) (bool, error) {
	return d.ha.PeerActiveHealthy(), nil
}

// PeerRolledBack implements update.RollbackWatcher: the peer's heartbeat shows the release and its update
// idle (or reverted), which an activation through a trial reaches only after its trial has passed.
func (d *PairDriver) PeerRolledBack(ctx context.Context, version string) (bool, error) {
	v, state, ok := d.link.PeerRunning()
	return ok && v == version && (state == "idle" || state == "" || state == "reverted" || state == "committed"), nil
}

// UpdateOutcome implements update.OutcomeReader from fw-update's own status.
func (d *PairDriver) UpdateOutcome(ctx context.Context, version string) string {
	d.s.refreshStatus(ctx)
	b := d.s.fwState()
	if b == nil {
		return update.OutcomeUnknown
	}
	for _, e := range b.Environments {
		if !e.Running {
			continue
		}
		switch {
		case e.Version != version:
			return update.OutcomeReverted
		case e.State == bootenv.Committed:
			return update.OutcomeCommitted
		default:
			return update.OutcomeTrial
		}
	}
	return update.OutcomeUnknown
}

// FailBack implements update.Driver: this box may take the role again. With preempt off that moves
// nothing by itself, so RevertPeer has the peer give the role up first and waits for this box to hold
// it.
func (d *PairDriver) FailBack(ctx context.Context) error {
	_, err := d.env().RunAction(ctx, "/system/ha", "", "clear-failover", nil)
	return err
}

// RevertPeer implements update.Driver.
func (d *PairDriver) RevertPeer(ctx context.Context) error {
	if err := d.link.PeerRevert(ctx, ByPair); err != nil {
		return err
	}
	// The roll back has returned only after the peer gave the role up (its Revert refuses while it is
	// the active): the result is written from this box holding it, not from the steps returning.
	deadline := time.Now().Add(selfActiveWait)
	for !d.ha.SelfActive() {
		if time.Now().After(deadline) {
			return errors.New("the peer gave the role up and is rolling back, but this box doesn't hold the active role yet")
		}
		if err := d.s.sleep(ctx, selfActivePoll); err != nil {
			return err
		}
	}
	return nil
}

// How long, and how often, RevertPeer looks for this box to be the active, and how long the peer waits
// for its own give-up. Variables so a test can shorten them.
var (
	selfActiveWait = 60 * time.Second
	selfActivePoll = time.Second
	giveUpWait     = 45 * time.Second
)

// UpdateSelf implements update.Driver: this box installs the file it fetched and reboots at once.
func (d *PairDriver) UpdateSelf(ctx context.Context, img update.Image) error {
	if d.file == "" {
		return errors.New("there is no fetched image to install")
	}
	_, err := d.s.pairInstall(ctx, d.env(), d.file, d.sha, img.Version, ByPair, d.acks, true)
	return err
}

func (s *Subsystem) flowState() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadFlow()
	if s.flow.Install == nil {
		return StIdle
	}
	return s.flow.Install.State
}

// fetchFile downloads an entry's file into staging as the updater's user, three tries, with no wait for
// a route: update-pair would rather stop than wait with commits frozen.
func (s *Subsystem) fetchFile(ctx context.Context, st Settings, ent fetch.Entry) error {
	srcs, bad := s.sources(st)
	if bad != "" {
		return errors.New("E-UPDATE-INDEX-CONFIG: " + bad)
	}
	if err := s.prepareDownloadDir(); err != nil {
		return err
	}
	if ok, answers := s.routeOK(ctx, st, srcs); !ok {
		return fmt.Errorf("E-UPDATE-DOWNLOAD: no route download-via allows: %s", answerText(answers))
	}
	var last string
	for try := 0; try < downloadTries; try++ {
		if try > 0 {
			if err := s.sleep(ctx, time.Duration(try)*10*time.Second); err != nil {
				return err
			}
		}
		args, cleanup, err := s.dlNetArgs(st, srcs)
		if err != nil {
			return err
		}
		args = append([]string{"download", "-dir", s.downloadDir(), "-file", ent.File, "-size", fmt.Sprint(ent.Size),
			"-sha256", ent.SHA256, "-version", ent.Version, "-channel", ent.Channel}, args...)
		if st.Rate > 0 {
			args = append(args, "-rate", fmt.Sprint(st.Rate))
		}
		_, errOut, err := s.o.ExecUpdater(ctx, s.o.FWUpdate, args...)
		cleanup()
		if err == nil {
			last = ""
			break
		}
		last = failReason(err, errOut)
	}
	if last != "" {
		return errors.New(last)
	}
	if err := stageable(filepath.Join(s.downloadDir(), ent.File)); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(s.downloadDir(), ent.File), filepath.Join(s.o.Staging, ent.File)); err != nil {
		return err
	}
	s.writeMeta(ent.File, stagedMeta{Source: "index, " + ent.Version, Time: s.o.Now(), Version: ent.Version, SHA256: ent.SHA256})
	return nil
}

// pairInstall starts an install of a staged file for update-pair, with no reboot-delay, and waits until
// the box is armed (or is rebooting), or has failed. It returns the preflight rows.
func (s *Subsystem) pairInstall(ctx context.Context, env *recon.ActionEnv, name, sha, version, by string, acks []string, selfReboot bool) ([]string, error) {
	st := s.settingsNow(env)
	var exp *expectDoc
	if sha != "" {
		exp = &expectDoc{SHA256: sha, Version: version}
	}
	if _, err := s.install(ctx, env, st, InstallArgs{File: name, Acks: append([]string{ackPair}, acks...), By: by, How: "pair", NoDelay: true, Expect: exp}); err != nil {
		return nil, err
	}
	deadline := s.o.Now().Add(installTimeoutPair)
	for {
		s.mu.Lock()
		s.loadFlow()
		in := s.flow.Install
		state, reason := StIdle, ""
		var rows []string
		if in != nil {
			state, reason = in.State, in.Reason
		}
		if s.flow.Report != nil {
			rows = rowLines(s.flow.Report.Rows)
		}
		s.mu.Unlock()
		switch state {
		case StArmed, StRebooting:
			return rows, nil
		case StFailed:
			return rows, fmt.Errorf("%s", reason)
		case StIdle:
			// A restart cancelled it, or it was cancelled.
			return rows, errors.New("the install ended without arming")
		}
		if !s.o.Now().Before(deadline) {
			return rows, fmt.Errorf("the install was still %s after %s", state, installTimeoutPair)
		}
		if err := s.sleep(ctx, time.Second); err != nil {
			return rows, err
		}
	}
}

const installTimeoutPair = 40 * time.Minute

// The peer's side (replica.PeerUpdater).

// Held implements the peer's side: the bytes of a partial file, so a transfer resumes.
func (s *Subsystem) Held(name string, size int64, sha string) (int64, error) {
	if !stagedName.MatchString(name) {
		return 0, fmt.Errorf("%q is not a release file's name", name)
	}
	if !sha256Hex(sha) {
		return 0, errors.New("the file's SHA-256 is not a SHA-256")
	}
	if st := s.flowState(); st != StIdle && st != StFailed {
		return 0, fmt.Errorf("an update is %s here: it takes no file now", st)
	}
	s.upMu.Lock()
	defer s.upMu.Unlock()
	if used := s.stagingUsed(); used+size > s.quota()+s.heldBytes(name) {
		return 0, fmt.Errorf("staging has no room for %d bytes", size)
	}
	part := filepath.Join(s.o.Staging, partPrefix+name+".part")
	fi, err := os.Lstat(part)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > size {
		_ = os.Remove(part)
		return 0, nil
	}
	return fi.Size(), nil
}

func (s *Subsystem) heldBytes(name string) int64 {
	if fi, err := os.Lstat(filepath.Join(s.o.Staging, partPrefix+name+".part")); err == nil {
		return fi.Size()
	}
	return 0
}

func sha256Hex(s string) bool { return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" }

// Accept implements the peer's side: the rest of the file appended to the partial one, then the whole
// hashed against what the sender said, and staged. It trusts nothing about the sender's verification:
// the install verifies the release again.
func (s *Subsystem) Accept(name string, size int64, sha string, offset int64, r io.Reader) error {
	if !stagedName.MatchString(name) || !sha256Hex(sha) {
		return errors.New("the file's name or hash is not usable")
	}
	s.upMu.Lock()
	defer s.upMu.Unlock()
	part := filepath.Join(s.o.Staging, partPrefix+name+".part")
	var have int64
	if fi, err := os.Lstat(part); err == nil && fi.Mode().IsRegular() {
		have = fi.Size()
	}
	if offset != have {
		_ = os.Remove(part)
		return fmt.Errorf("the partial file is %d bytes here and the sender went on from %d: send it again", have, offset)
	}
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, size-offset+1))
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	if err != nil || offset+n != size {
		// What arrived is kept for a resume, however it ended short; a file that is too long is not.
		if offset+n > size {
			_ = os.Remove(part)
		}
		if err == nil {
			err = fmt.Errorf("%d of %d bytes arrived", offset+n, size)
		}
		return err
	}
	got, err := fileSum(part)
	if err != nil || got != sha {
		_ = os.Remove(part)
		return fmt.Errorf("the file's SHA-256 is %s, and the sender said %s", got, sha)
	}
	if err := os.Rename(part, filepath.Join(s.o.Staging, name)); err != nil {
		return err
	}
	s.writeMeta(name, stagedMeta{Source: "the peer, over the pair's channel", By: ByPair, Time: s.o.Now(), SHA256: got})
	return nil
}

// Install implements the peer's side: this box's own preflight, boot environment and arm, no countdown.
func (s *Subsystem) Install(ctx context.Context, name, sha, version, by string, acks []string) ([]string, error) {
	if s.o.PairEnv == nil {
		return nil, errors.New("this daemon has no way to act for the pair's update")
	}
	return s.pairInstall(ctx, s.o.PairEnv(), name, sha, version, by, cleanPairAcks(acks), false)
}

// Revert implements the peer's side: back to the version before this one, through a trial.
func (s *Subsystem) Revert(ctx context.Context, by string) error {
	if s.o.PairEnv == nil {
		return errors.New("this daemon has no way to act for the pair's update")
	}
	s.refreshStatus(ctx)
	b := s.fwState()
	if b == nil {
		return errors.New("fw-update can't be read, so the version before is not known")
	}
	runningVer, ranFrom := "", ""
	for _, e := range b.Environments {
		if e.Running {
			runningVer, ranFrom = e.Version, e.From
		}
	}
	var prev *bootenv.BE
	// The version the running one was installed from is the one it ran before; the newest committed
	// one is only the answer when that one is gone or was not committed.
	for i := range b.Environments {
		e := &b.Environments[i]
		if ranFrom != "" && e.Name == ranFrom && !e.Running && (e.State == bootenv.Committed || e.State == "") && (runningVer == "" || e.Version != runningVer) {
			prev = e
		}
	}
	for i := range b.Environments {
		if prev != nil {
			break
		}
		e := &b.Environments[i]
		// Empty is the installer's boot environment, as good as committed (bootenv's rule): a box's
		// first update after its install goes back to it (A-1708).
		if e.Running || (e.State != bootenv.Committed && e.State != "") {
			continue
		}
		// Another install of this same version is not the one before it: a retried update leaves
		// several, and going back to one of them changes nothing.
		if runningVer != "" && e.Version == runningVer {
			continue
		}
		if prev == nil || e.Installed.After(prev.Installed) {
			prev = e
		}
	}
	if prev == nil {
		return errors.New("there is no committed version before this one to go back to")
	}
	if slices.Contains([]string{StArmed, StRebooting}, s.flowState()) {
		return errors.New("an update is armed here already")
	}
	if err := s.giveUpActive(ctx); err != nil {
		return err
	}
	_, err := s.beAction(ctx, s.o.PairEnv(), "activate", prev.Name, map[string]any{"trial": true, "ack": []any{ackAuth, ackNoBackup, "degraded-pool"}})
	return err
}

// giveUpActive makes a box that holds the active role hand it to its peer before it goes back: the
// reboot of a revert on the active box is an unplanned failover, with none of the give-up steps
// (graceful shutdown of BGP, the active-only list). It asks for the planned failover, and refuses if
// the role is still held after a wait.
func (s *Subsystem) giveUpActive(ctx context.Context) error {
	if s.o.PairRole == nil {
		return nil
	}
	active := func() bool { r := s.o.PairRole(); return r == "active" || r == "mixed" }
	if !active() {
		return nil
	}
	// The peer is this box's own driver, which has only just let go of its failover hold: until it is
	// healthy again the planned failover is refused ("the peer is fault"), so a refusal is asked again for
	// a while before it counts.
	deadline := time.Now().Add(giveUpWait)
	for {
		_, err := s.o.PairEnv().RunAction(ctx, "/system/ha", "", "failover", nil)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("this box is the active, and giving the role up before going back failed: %w", err)
		}
		if err := s.sleep(ctx, selfActivePoll); err != nil {
			return err
		}
		if !active() {
			return nil
		}
	}
	deadline = time.Now().Add(giveUpWait)
	for active() {
		if time.Now().After(deadline) {
			return errors.New("this box gave the role up but still holds it, so it is not rolled back: its failover hold stays, and clear-failover lifts it")
		}
		if err := s.sleep(ctx, selfActivePoll); err != nil {
			return err
		}
	}
	return nil
}

// UpdateState is this box's update state for the heartbeat: idle, or what the update is doing.
func (s *Subsystem) UpdateState() string {
	st := s.flowState()
	if st == "" || st == StFailed {
		return StIdle
	}
	if b := s.fwState(); b != nil && st == StIdle {
		switch b.State {
		case "on-trial":
			return "on-trial"
		case "reverted":
			// The last update this box tried went back by itself: said in the heartbeat, so the box
			// running update-pair stops waiting for a release that is not coming (OS test 47's revert).
			return "reverted"
		}
	}
	return st
}

// SetPairEnv gives the subsystem the environment it acts in for the pair's update, once the engine
// exists.
func (s *Subsystem) SetPairEnv(f func() *recon.ActionEnv) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.o.PairEnv = f
}

// RunningVersion is the release this box runs.
func (s *Subsystem) RunningVersion() string { return s.runningVersion() }

// peerAckHint says what to do when the peer's install stopped for an acknowledgement update-pair could
// have given.
func peerAckHint(err error) string {
	for _, a := range pairAcks {
		if strings.Contains(err.Error(), "ack="+a) {
			return " (run update-pair with ack=" + a + ")"
		}
	}
	return ""
}

// SetPairRole gives the subsystem this box's HA role, once the HA subsystem exists.
func (s *Subsystem) SetPairRole(f func() string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.o.PairRole = f
}
