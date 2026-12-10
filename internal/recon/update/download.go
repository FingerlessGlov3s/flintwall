package update

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/safefs"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/fetch"
	"flintwall.org/flintwall/internal/update/release"
)

// The download (update-flow-design.md, "The download"; A-1394, A-1395). install version= looks the
// version up in the offers the last check kept, fetches its file as the updater's own user into a
// directory only that user owns, resuming what an earlier try left, and then goes on exactly as
// install file= does, with the index entry's hash, version and channel handed to root's install to
// check before and after it opens the file as a release.

const (
	downloadSubdir = box.DownloadDirName
	progressName   = "progress.json"
	routeRecheck   = time.Minute
	downloadTries  = 3
	// DownloadFailureAlarm is how many failed downloads in a row raise update-download.
	DownloadFailureAlarm = 3
	// WaitAlarm is how long a wait for a route may last before update-download is raised.
	WaitAlarm = time.Hour
)

// KindDownload is the alarm of a download that keeps failing or waits too long for a route.
const KindDownload = "update-download"

// expectDoc is the index entry a downloaded file was fetched for.
type expectDoc struct {
	SHA256  string `json:"sha256"`
	Version string `json:"version"`
	Channel string `json:"channel"`
}

// args are root's install flags for it; nil for a file put there by hand.
func (e *expectDoc) args() []string {
	if e == nil {
		return nil
	}
	return []string{"-expect-sha256", e.SHA256, "-expect-version", e.Version, "-expect-channel", e.Channel}
}

func (s *Subsystem) downloadDir() string {
	if s.o.DownloadDir != "" {
		return s.o.DownloadDir
	}
	return filepath.Join(s.o.Staging, downloadSubdir)
}

func (s *Subsystem) sleep(ctx context.Context, d time.Duration) error {
	if s.o.Sleep != nil {
		return s.o.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// prepareDownloadDir makes the directory the updater's user writes in and nobody else reads, given
// by its descriptor in a directory only root can change (A-1965).
func (s *Subsystem) prepareDownloadDir() error {
	uid := -1
	if s.o.ExecUpdater != nil {
		uid = UpdaterUID
	}
	if s.ownerFor != nil {
		uid = s.ownerFor(uid)
	}
	return safefs.MkdirOwned(s.downloadDir(), 0o700, uid, uid)
}

// inputDir is where root puts what the updater reads (a CA bundle, a proxy password): beside the
// download directory, root's and the updater's group's to read, so the updater can't change a name
// in it (A-1965). Its name starts with a dot, so fw-update's sweep of staging leaves it alone.
func (s *Subsystem) inputDir() string {
	return filepath.Join(filepath.Dir(s.downloadDir()), ".download-input")
}

// installVersion is install version=: the offer for the version, from the last check, is what is
// fetched. Only an offer that is "available" can be: a skipped, held or step-first release is not
// installed by a name, and the refusal says why.
// offersUsable says whether the offers kept from the last check may be installed from. A check that
// fails to fetch keeps the offers of the one before it, so the alarms still know of a security release;
// installing from them needs the index they came from to still be in date, by this clock, whatever code
// the last check ended with (A-340). install version= and update-pair both ask.
func (s *Subsystem) offersUsable(b *box.Status) error {
	if b.Check != nil && b.Check.Code == fetch.ErrExpired {
		return &stateError{"E-UPDATE-STATE", "the newest index has expired, so it offers nothing: " + b.Check.Error}
	}
	if b.Index != nil && !b.Index.Expires.IsZero() && !s.o.Now().Before(b.Index.Expires) {
		return &stateError{"E-UPDATE-STATE", "the newest index this box kept expired on " + b.Index.Expires.UTC().Format("2006-01-02") + ", so it offers nothing: run /system/update check to fetch a new one"}
	}
	if b.Index == nil {
		// The index the offers came from is missing or can't be read, so its date can't be asked: a freeze
		// protection that can't be checked is not given up.
		why := b.IndexError
		if why == "" {
			why = "the index the offers came from is not on this box"
		}
		return &stateError{"E-UPDATE-STATE", "the kept offers can't be installed from, as the index they came from can't be read (" + why + "): run /system/update check to fetch it again"}
	}
	return nil
}

func (s *Subsystem) installVersion(ctx context.Context, env *recon.ActionEnv, st Settings, a InstallArgs) (map[string]any, error) {
	if !versionName.MatchString(a.Version) {
		return nil, badArg("version", "E-UPDATE-14", "version %q: must be a version such as 1.1.0", a.Version)
	}
	if st.Channel == "none" {
		return nil, refused("E-UPDATE-15", "channel is none, so there is no index to take a release from: set it to testing or stable, or stage a file and use file=")
	}
	if s.o.ExecUpdater == nil {
		return nil, unavailable("E-UPDATE-DOWNLOAD", "this daemon cannot run the updater as its own user, so it will not download: stage a file and use file=")
	}
	if !st.Via.Empty() && s.o.Net == nil {
		return nil, unavailable("E-UPDATE-DOWNLOAD", "download-via is set and this daemon manages no rules for it, so it will not download")
	}
	if _, bad := s.sources(st); bad != "" {
		return nil, refused("E-UPDATE-INDEX-CONFIG", "%s", bad)
	}
	b := s.fwState()
	if b == nil || b.Check == nil {
		return nil, &stateError{"E-UPDATE-STATE", "no check has run, so there is no index entry for " + a.Version + ": run /system/update check first"}
	}
	if err := s.offersUsable(b); err != nil {
		return nil, err
	}
	var offer *fetch.Offer
	for i := range b.Check.Available {
		if b.Check.Available[i].Version == a.Version {
			offer = &b.Check.Available[i]
		}
	}
	switch {
	case offer == nil:
		return nil, &stateError{"E-UPDATE-STATE", a.Version + " is not on offer from the last check, which was of " + orWord(b.Check.Channel, "no channel") + ": run /system/update check, or stage a file and use file="}
	case release.CompareVersions(offer.Version, b.Version) <= 0:
		return nil, &stateError{"E-UPDATE-STATE", a.Version + " is not newer than this box's " + b.Version}
	case offer.Status != "available":
		why := offer.Status
		if offer.Status == "step-first" && offer.Step != "" {
			why = "install " + offer.Step + " first"
		}
		if offer.Reason != "" {
			why += ": " + offer.Reason
		}
		return nil, &stateError{"E-UPDATE-STATE", a.Version + " is " + why}
	}
	ent := fetch.Entry{Version: offer.Version, Channel: offer.Channel, File: offer.File, Size: offer.Size, SHA256: offer.SHA256}
	if err := ent.Validate(); err != nil {
		return nil, err
	}
	if a.Check && (a.Prepare || !a.At.IsZero()) {
		return nil, badArg("check", "E-UPDATE-8", "check=yes goes as far as the reboot and then discards everything: it can't be given with prepare=yes or at=")
	}
	if a.Prepare && !a.At.IsZero() {
		return nil, badArg("prepare", "E-UPDATE-8", "prepare=yes stops before arming and at= arms at a time: give one")
	}
	id := newID()
	if err := s.transition(EvInstallVersion, func(in *installState) {
		*in = installState{ID: id, File: ent.File, Version: ent.Version, By: a.By, How: "index", Check: a.Check, Prepare: a.Prepare, At: a.At, Acks: a.Acks,
			Started: s.o.Now(), From: b.Version, Stage: "downloading", Expect: &expectDoc{SHA256: ent.SHA256, Version: ent.Version, Channel: ent.Channel}}
	}); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.flow.Missed = ""
	s.saveFlow()
	s.mu.Unlock()
	s.startJob(id, func(jctx context.Context) { s.runDownload(jctx, env, id, ent) })
	return s.startedReply(), nil
}

// sourceHosts are the sources' addresses, a literal as it is and a name through the resolver.
func (s *Subsystem) sourceAddrs(ctx context.Context, srcs []string) []netip.Addr {
	var out []netip.Addr
	for _, src := range srcs {
		u, err := url.Parse(src)
		if err != nil || u.Hostname() == "" {
			continue
		}
		if a, err := netip.ParseAddr(u.Hostname()); err == nil {
			out = append(out, a.Unmap())
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		var addrs []netip.Addr
		if s.o.Resolve != nil {
			addrs, err = s.o.Resolve(rctx, u.Hostname())
		} else {
			var ips []net.IP
			ips, err = net.DefaultResolver.LookupIP(rctx, "ip", u.Hostname())
			for _, ip := range ips {
				if a, ok := netip.AddrFromSlice(ip); ok {
					addrs = append(addrs, a.Unmap())
				}
			}
		}
		cancel()
		if err == nil {
			out = append(out, addrs...)
		}
	}
	return out
}

// routeOK asks the kernel which way the updater's packets would go to each source, on each family
// the source has an address on, and says whether any is a way download-via allows. With no
// restriction it asks nothing.
func (s *Subsystem) routeOK(ctx context.Context, st Settings, srcs []string) (bool, []Answer) {
	if st.Via.Empty() {
		return true, nil
	}
	// With a proxy the updater's packets go to the proxy, and the sources are named only inside its
	// tunnel: it is the proxy's route the kernel gives that decides.
	if st.Proxy != "" {
		srcs = []string{st.Proxy}
	}
	var answers []Answer
	ok := false
	seen := map[netip.Addr]bool{}
	for _, a := range s.sourceAddrs(ctx, srcs) {
		if seen[a] {
			continue
		}
		seen[a] = true
		ans := s.askRoute(ctx, st.Via, a)
		answers = append(answers, ans)
		ok = ok || ans.Allowed
	}
	if len(answers) == 0 {
		msg := "none of the sources has an address"
		if st.Proxy != "" {
			msg = "the proxy has no address"
		}
		return false, []Answer{{Error: msg, Why: "no address"}}
	}
	return ok, answers
}

func (s *Subsystem) setRoute(a []Answer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.route = a
	s.routeAt = s.o.Now()
}

// dlNetArgs are the flags the two network commands share, from the settings: the sources, the CA and
// the proxy. The CA and the password go in files the updater's user can read.
func (s *Subsystem) dlNetArgs(st Settings, sources []string) (args []string, cleanup func(), err error) {
	all, cleanup, err := s.checkArgs(st, sources)
	if err != nil {
		return nil, nil, err
	}
	for i := 1; i < len(all); i++ {
		switch all[i] {
		case "-source", "-source-ca", "-proxy", "-proxy-password-file":
			args = append(args, all[i], all[i+1])
			i++
		}
	}
	return args, cleanup, nil
}

const (
	// downloadTryMin is how long one try may take at least; a try that is still moving is not cut off.
	downloadTryMin = 6 * time.Hour
	// downloadTimeMax is the longest one try is ever given, and so the longest a release may take at the
	// configured download-rate. A rate that needs longer is refused when the download begins.
	downloadTimeMax = 14 * 24 * time.Hour
)

// tryLimit is how long one try of the download may run: six hours, or, at a low download-rate, what
// the whole file needs at that rate with a quarter more and an hour. A rate at which the file
// cannot arrive within downloadTimeMax is refused, saying so, rather than failing after three tries
// that could never finish. A rate of 0 is no limit.
func tryLimit(size, rateBps int64) (time.Duration, error) {
	if rateBps <= 0 || size <= 0 {
		return downloadTryMin, nil
	}
	need := time.Duration(float64(size)*8/float64(rateBps)*1.25*float64(time.Second)) + time.Hour
	if need > downloadTimeMax {
		return 0, fmt.Errorf("download-rate %d bit/s is too low for this release (%d bytes): it would take about %s, and a download is given up after %s. Raise download-rate or clear it",
			rateBps, size, need.Round(time.Hour), downloadTimeMax)
	}
	return max(downloadTryMin, need), nil
}

// runDownload waits for a route download-via allows, fetches the file (three tries, each resuming
// where the last stopped), stages it, and goes on as an install of a file.
func (s *Subsystem) runDownload(ctx context.Context, env *recon.ActionEnv, id string, ent fetch.Entry) {
	st := s.settingsNow(env)
	srcs, bad := s.sources(st)
	if bad != "" {
		s.fail(id, "download", "E-UPDATE-INDEX-CONFIG: "+bad, nil)
		return
	}
	if err := s.prepareDownloadDir(); err != nil {
		s.fail(id, "download", "E-UPDATE-DOWNLOAD: the download directory can't be made: "+err.Error(), nil)
		return
	}
	// A route download-via allows, or wait for one, said every minute and not given up on.
	for {
		ok, answers := s.routeOK(ctx, st, srcs)
		s.setRoute(answers)
		if ok {
			if err := s.transition(EvRouteBack, nil); err == nil {
				s.refreshAlerts(ctx, env)
			}
			break
		}
		if err := s.transition(EvWaitRoute, func(in *installState) { in.Since = s.o.Now() }); err == nil {
			s.o.Log.Warn("update download waits for a route", "via", st.ViaItems, "answers", answerText(answers))
			s.refreshAlerts(ctx, env)
		}
		if err := s.sleep(ctx, routeRecheck); err != nil {
			return
		}
		s.refreshAlerts(ctx, env) // an hour of waiting raises update-download
		st = s.settingsNow(env)
		if !s.stillCurrent(id) {
			return
		}
	}

	limit, err := tryLimit(ent.Size, st.Rate)
	if err != nil {
		s.fail(id, "download", "E-UPDATE-DOWNLOAD: "+err.Error(), nil)
		return
	}
	var lastErr string
	for try := 0; try < downloadTries; try++ {
		if try > 0 {
			if err := s.sleep(ctx, time.Duration(try)*10*time.Second); err != nil {
				return
			}
		}
		args, cleanup, err := s.dlNetArgs(st, srcs)
		if err != nil {
			s.fail(id, "download", err.Error(), nil)
			return
		}
		args = append([]string{"download", "-dir", s.downloadDir(), "-file", ent.File, "-size", strconv.FormatInt(ent.Size, 10),
			"-sha256", ent.SHA256, "-version", ent.Version, "-channel", ent.Channel}, args...)
		if st.Rate > 0 {
			args = append(args, "-rate", strconv.FormatInt(st.Rate, 10))
		}
		cctx, cancel := context.WithTimeout(ctx, limit)
		_, errOut, err := s.o.ExecUpdater(cctx, s.o.FWUpdate, args...)
		cancel()
		cleanup()
		if err == nil {
			lastErr = ""
			break
		}
		if ctx.Err() != nil {
			return // cancelled: the partial stays for the next try
		}
		lastErr = failReason(err, errOut)
		s.o.Log.Warn("update download failed", "try", try+1, "error", lastErr)
	}
	if lastErr != "" {
		s.mu.Lock()
		s.flow.DownloadFailures += downloadTries
		s.flow.DownloadError = lastErr
		s.saveFlow()
		s.mu.Unlock()
		s.fail(id, "download", lastErr, nil)
		s.refreshAlerts(ctx, env)
		return
	}

	// Staged by root: a rename within the staging dataset. From here on the file is the install's.
	from, to := filepath.Join(s.downloadDir(), ent.File), filepath.Join(s.o.Staging, ent.File)
	if err := stageable(from); err != nil {
		s.fail(id, "download", "E-UPDATE-DOWNLOAD: the downloaded file can't be staged: "+err.Error(), nil)
		return
	}
	if err := os.Rename(from, to); err != nil {
		s.fail(id, "download", "E-UPDATE-DOWNLOAD: the downloaded file can't be staged: "+err.Error(), nil)
		return
	}
	s.writeMeta(ent.File, stagedMeta{Source: "index, " + ent.Version, By: "", Time: s.o.Now(), Version: ent.Version, SHA256: ent.SHA256})
	s.mu.Lock()
	s.flow.DownloadFailures, s.flow.DownloadError = 0, ""
	check := s.isCurrent(id) && s.flow.Install.Check
	s.mu.Unlock()
	ev := EvDownloaded
	if check {
		ev = EvDownloadedCheck
	}
	if err := s.transition(ev, func(i *installState) { i.Stage = "preparing"; i.Since = time.Time{} }); err != nil {
		s.o.Log.Error("update download", "error", err)
		return
	}
	s.refreshAlerts(ctx, env)
	s.runPrepare(ctx, env, id)
}

// stageable says a file the updater downloaded is a regular file, not a link or anything else the
// updater's uid could leave at its name, before root moves it to staging.
func stageable(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

func (s *Subsystem) stillCurrent(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isCurrent(id)
}

func answerText(a []Answer) string {
	var parts []string
	for _, x := range a {
		parts = append(parts, x.String())
	}
	return strings.Join(parts, "; ")
}

// progressText is the download's progress, for status while it runs.
func (s *Subsystem) progressText(in installState) string {
	if in.State != StDownloading && in.State != StWaitingRoute {
		return ""
	}
	// The updater's own file: a regular one of a few hundred bytes, never through a link (A-1965).
	b, err := safefs.ReadFile(filepath.Join(s.downloadDir(), progressName), 64<<10)
	if err != nil {
		return fmt.Sprintf("%s: starting", orWord(in.Version, in.File))
	}
	var p fetch.Progress
	if json.Unmarshal(b, &p) != nil || p.Total <= 0 {
		return fmt.Sprintf("%s: starting", orWord(in.Version, in.File))
	}
	t := fmt.Sprintf("%s: %d of %d bytes (%d%%)", orWord(p.Version, p.File), p.Done, p.Total, p.Done*100/p.Total)
	if p.Rate > 0 {
		t += fmt.Sprintf(", %d bytes/s", p.Rate)
		if left := p.Total - p.Done; left > 0 {
			t += fmt.Sprintf(", about %s left", (time.Duration(left/p.Rate) * time.Second).Round(time.Second))
		}
	}
	return t + ", from " + p.Source
}

// viaText is what download-via does now, for status: the setting, and the kernel's last answer for
// the updater, shown as it is.
func (s *Subsystem) viaText(st Settings) string {
	s.mu.Lock()
	ans, at := s.route, s.routeAt
	s.mu.Unlock()
	if st.Via.Empty() {
		return "any route"
	}
	t := "limited to " + strings.Join(st.ViaItems, ", ")
	if len(ans) > 0 {
		t += "; the kernel said at " + rfc(at) + ": " + answerText(ans)
	}
	return t
}
