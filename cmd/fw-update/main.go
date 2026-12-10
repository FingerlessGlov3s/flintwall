// Command fw-update is the box's update work (A-601). The core runs it for /system/update's
// actions, and the boot runs it for the trial and the report. Static Go, in the image beside
// fw-platform.
//
//	fw-update status [-history n]                      everything, as JSON
//	fw-update check -source <url>... [-channel c] [-source-ca f] [-proxy url] [-proxy-password-file f] [-skip v] [-hold-below v]
//	                                                   fetch the signed index, keep it, say what's available; installs nothing
//	fw-update fetch-index -source <url>... [-source-ca f] [-proxy url] [-proxy-password-file f]
//	                                                   the unprivileged half of check: fetch each source's index; check -fetched <file> reads it
//	fw-update download -dir <dir> -file <name> -size <n> -sha256 <hex> -source <url>... [-rate bps] [-source-ca f] [-proxy url] [-proxy-password-file f]
//	                                                   fetch one release file named by an index entry, as the updater's own user
//	fw-update verify <file.fwi>                        checks a file as an install would, changing nothing
//	fw-update install <file.fwi> [options]             verify, preflight, prepare, arm, reboot
//	fw-update arm [-no-reboot] [settings]              arm what's prepared, and reboot
//	fw-update retry <be> [-no-reboot] [-by] [-ack] [settings]   arm a version that failed its trial again, with its config cloned again
//	fw-update cancel                                   discard what's prepared or armed, before the reboot
//	fw-update trial                                    the health check, from the fw-trial service
//	fw-update keep | revert                            end a trial: commit it now, or go back
//	fw-update boot-report                              at every boot: report a trial that didn't commit
//	fw-update be list | activate <name> [-no-trial] [-force] [-below-floor] | remove <name> | pin <name> | unpin <name>
//	fw-update verify-be [-deep] [<be>]   a boot environment against its release's file list (the running one by default)
//	fw-update be note <name> [text]       set or clear a version's label
//	fw-update self-test -yes   the board self-test: BootNext, then each watchdog timer; it reboots the box
//	fw-update self-test accept <driver> [by]   accept a timer that resets the board but reports no reset flag, after two self-tests saw it
//	fw-update usb list | copy <dev> <name>   the release files on USB volumes, and one copied into staging
//	fw-update retain <n>                               keep n previous versions
//	fw-update trust-key <public key> -channels testing[,stable] [-name n] [-index]
//	fw-update distrust-key <key id>
//
// install's options: -expect-sha256, -expect-version, -expect-channel and -expect-arch (the index entry a downloaded file was fetched for, E-UPDATE-INDEX-MATCH), -by, -how, -ack <what> (repeat), -below-floor, -check, -prepare, -no-reboot, and
// the trial's settings -strictness, -confirm, -confirm-timeout, -grace, -timeout, -watchdog, -keep,
// -health-check <route check> (repeat) and -include-addons.
//
// -below-floor, on install and activate, goes below the security floor only once a one-time code,
// shown on the box's local consoles alone, is typed back on fw-update's own terminal (A-810). The
// core never passes it: an API or web caller has no way below the floor.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trial"
	"flintwall.org/flintwall/internal/update/trust"
	"flintwall.org/flintwall/internal/update/usb"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "fw-update:", err)
		var ref *box.Refusal
		if errors.As(err, &ref) {
			_ = json.NewEncoder(os.Stderr).Encode(ref.Rows)
			os.Exit(3)
		}
		os.Exit(1)
	}
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func settingsFlags(fs *flag.FlagSet) *trial.Settings {
	s := trial.Defaults
	fs.StringVar(&s.Strictness, "strictness", s.Strictness, "health-strictness: core or full")
	fs.StringVar(&s.Confirm, "confirm", s.Confirm, "auto or manual")
	fs.DurationVar(&s.ConfirmTimeout, "confirm-timeout", s.ConfirmTimeout, "manual-confirm-timeout")
	fs.DurationVar(&s.Grace, "grace", s.Grace, "health-grace")
	fs.DurationVar(&s.Timeout, "timeout", s.Timeout, "health-timeout")
	fs.DurationVar(&s.Watchdog, "watchdog", s.Watchdog, "trial-watchdog")
	fs.IntVar(&s.Keep, "keep", s.Keep, "keep-versions")
	fs.Var((*healthChecks)(&s.HealthChecks), "health-check", "a /routing/check that must be up after the reboot (health-checks; repeat)")
	fs.BoolVar(&s.IncludeAddons, "include-addons", s.IncludeAddons, "an addon that was running before the reboot has to be running after it (health-include-addons)")
	return &s
}

// healthChecks collects -health-check flags, refusing a name that can't be a /routing/check row's.
type healthChecks []string

func (h *healthChecks) String() string { return strings.Join(*h, ",") }
func (h *healthChecks) Set(v string) error {
	if !checkNameRe.MatchString(v) {
		return fmt.Errorf("-health-check %q: must be a /routing/check name, letters, digits, dots, - and _, starting with a letter or digit", v)
	}
	if slices.Contains(*h, v) {
		return fmt.Errorf("-health-check %q is given twice", v)
	}
	*h = append(*h, v)
	return nil
}

var checkNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func checkSettings(s *trial.Settings) error {
	switch {
	case s.Strictness != "core" && s.Strictness != "full":
		return errors.New("-strictness is core or full")
	case s.Confirm != "auto" && s.Confirm != "manual":
		return errors.New("-confirm is auto or manual")
	case s.Watchdog < 60*time.Second || s.Watchdog > 600*time.Second:
		return errors.New("-watchdog is 60s to 600s")
	case s.Grace > s.Timeout:
		return errors.New("-grace can't be longer than -timeout")
	case s.Keep < 1 || s.Keep > 10:
		return errors.New("-keep is 1 to 10")
	}
	return nil
}

// expectFrom is install's expectation, or nil for a file put there by hand. A version or a channel
// with no hash is refused: it would be checked against nothing the network could not have chosen.
func expectFrom(exp box.Expect) (*box.Expect, error) {
	if exp.SHA256 == "" && exp.Version == "" && exp.Channel == "" && exp.Arch == "" {
		return nil, nil
	}
	if exp.SHA256 == "" {
		return nil, errors.New("-expect-version, -expect-channel and -expect-arch need -expect-sha256: a file fetched for an index entry is checked by its hash first")
	}
	return &exp, nil
}

func printJSON(out io.Writer, v any) error {
	e := json.NewEncoder(out)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

// takesLock says whether a command changes boot environments or the trial, and so must not run
// beside another that does. trial isn't one: it runs for the whole trial, and keep and
// revert, which confirm it, would be refused for as long.
func takesLock(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "install", "arm", "retry", "cancel", "keep", "revert", "boot-report", "retain", "self-test":
		return true
	case "be":
		return len(args) > 1 && (args[1] == "activate" || args[1] == "remove" || args[1] == "pin" || args[1] == "unpin")
	}
	return false
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: fw-update status|check|fetch-index|download|self-test|usb|verify-be|verify|install|arm|retry|cancel|trial|keep|revert|boot-report|be|retain|trust-key|distrust-key")
	}
	switch args[0] {
	// These two need no box state and must not need root: they run as the updater's own user.
	case "download":
		return runDownload(ctx, args[1:], out)
	case "fetch-index":
		return runFetchIndex(ctx, args[1:], out)
	}
	u, err := newUpdater()
	if err != nil {
		return err
	}
	if takesLock(args) {
		unlock, err := u.Lock()
		if err != nil {
			return err
		}
		defer unlock()
	}
	a := args[1:]
	switch args[0] {
	case "status":
		fs := flag.NewFlagSet("status", flag.ContinueOnError)
		n := fs.Int("history", 10, "past attempts to include")
		if err := fs.Parse(a); err != nil {
			return err
		}
		s, err := u.Status(*n, u.Sys.BoardID())
		if err != nil {
			return err
		}
		return printJSON(out, s)
	case "check":
		return runCheck(ctx, u, a, out)
	case "verify":
		if len(a) == 2 && a[0] == "-header" {
			return verifyHeader(u, a[1], out)
		}
		if len(a) != 1 {
			return errors.New("usage: fw-update verify [-header] <file.fwi>")
		}
		h, f, err := u.Verify(a[0])
		if err != nil {
			return err
		}
		f.Close()
		rows, err := u.Preflight(ctx, h.Manifest, box.Options{})
		if err != nil {
			return err
		}
		return printJSON(out, map[string]any{"signer": h.Signer.Public.ID.String() + " (" + h.Signer.Source + ")",
			"manifest": string(h.Manifest.Encode()), "preflight": rows})
	case "verify-be":
		fs := flag.NewFlagSet("verify-be", flag.ContinueOnError)
		deep := fs.Bool("deep", false, "hash every file, not just its size and mode")
		pos, err := parseInterleaved(fs, a)
		if err != nil {
			return err
		}
		if len(pos) > 1 {
			return errors.New("usage: fw-update verify-be [-deep] [<boot environment>]")
		}
		name := ""
		if len(pos) == 1 {
			name = pos[0]
		}
		res, err := u.VerifyBE(ctx, name, *deep)
		if err != nil {
			return err
		}
		if err := printJSON(out, res); err != nil {
			return err
		}
		if len(res.Problems) > 0 {
			return fmt.Errorf("%d differences from the release's file list", len(res.Problems))
		}
		return nil
	case "self-test":
		return runSelfTest(ctx, u, a, out)
	case "usb":
		return runUSB(ctx, u, usb.Box(), a, out)
	case "install":
		fs := flag.NewFlagSet("install", flag.ContinueOnError)
		var o box.Options
		var acks multi
		fs.StringVar(&o.By, "by", "", "who")
		fs.StringVar(&o.How, "how", "file", "index, file, upload, sftp, usb")
		fs.StringVar(&o.Source, "source", "", "where the release came from, for the history")
		fs.Var(&acks, "ack", "an acknowledgement preflight asked for")
		fs.BoolVar(&o.BelowFloor, "below-floor", false, "install below the security floor, confirmed with a code shown on the local console")
		fs.BoolVar(&o.Check, "check", false, "everything up to the reboot, then discard it")
		fs.BoolVar(&o.Prepare, "prepare", false, "stop before arming")
		var exp box.Expect
		fs.StringVar(&exp.SHA256, "expect-sha256", "", "the index entry's SHA-256: the file must be that, checked before it is read as a release")
		fs.StringVar(&exp.Version, "expect-version", "", "the index entry's version: the signed manifest must say so")
		fs.StringVar(&exp.Channel, "expect-channel", "", "the index entry's channel")
		fs.StringVar(&exp.Arch, "expect-arch", "", "the index entry's architecture")
		fs.BoolVar(&o.NoReboot, "no-reboot", false, "arm, and leave the reboot to the caller")
		s := settingsFlags(fs)
		pos, err := parseInterleaved(fs, a)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: fw-update install <file.fwi> [options]")
		}
		if err := checkSettings(s); err != nil {
			return err
		}
		ex, err := expectFrom(exp)
		if err != nil {
			return err
		}
		o.Expect = ex
		o.Acks, o.Settings = acks, *s
		rows, err := u.Install(ctx, pos[0], o)
		if err != nil {
			return err
		}
		return printJSON(out, rows)
	case "arm":
		fs := flag.NewFlagSet("arm", flag.ContinueOnError)
		var o box.Options
		fs.BoolVar(&o.NoReboot, "no-reboot", false, "leave the reboot to the caller")
		fs.StringVar(&o.By, "by", "", "who")
		s := settingsFlags(fs)
		if err := fs.Parse(a); err != nil {
			return err
		}
		if err := checkSettings(s); err != nil {
			return err
		}
		o.Settings = *s
		if err := u.Arm(ctx, o); err != nil {
			return err
		}
		if u.ArmNote != "" {
			fmt.Fprintln(out, u.ArmNote)
		}
		return nil
	case "retry":
		fs := flag.NewFlagSet("retry", flag.ContinueOnError)
		var o box.Options
		var acks multi
		fs.StringVar(&o.By, "by", "", "who")
		fs.StringVar(&o.Source, "source", "", "where the release came from, for the history")
		fs.Var(&acks, "ack", "an acknowledgement preflight asked for")
		fs.BoolVar(&o.NoReboot, "no-reboot", false, "arm, and leave the reboot to the caller")
		s := settingsFlags(fs)
		pos, err := parseInterleaved(fs, a)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: fw-update retry <be> [options]")
		}
		if err := checkSettings(s); err != nil {
			return err
		}
		o.Acks, o.Settings = acks, *s
		return u.Retry(ctx, pos[0], o, func(m string) { fmt.Fprintln(out, m) })
	case "reboot":
		return u.Reboot()
	case "cancel":
		return u.Cancel()
	case "trial":
		return runTrial(ctx, u, out)
	case "keep":
		return u.Keep()
	case "revert":
		return u.Revert()
	case "boot-report":
		if err := selfTestContinue(ctx, u); err != nil {
			fmt.Fprintln(os.Stderr, "fw-update: self-test:", err)
		}
		o, err := u.BootReport(ctx)
		if err != nil {
			return err
		}
		if !o.None {
			fmt.Fprintf(out, "%s: %s\n", o.Severity, o.Reason)
		}
		return nil
	case "be":
		return be(ctx, u, a, out)
	case "retain":
		if len(a) != 1 {
			return errors.New("usage: fw-update retain <n>")
		}
		var n int
		if _, err := fmt.Sscan(a[0], &n); err != nil || n < 1 || n > 10 {
			return errors.New("retain takes 1 to 10")
		}
		gone, err := u.Retain(n)
		if len(gone) > 0 {
			fmt.Fprintf(out, "removed %s\n", strings.Join(gone, " "))
		}
		return err
	case "trust-key":
		return trustKey(u, a, out)
	case "distrust-key":
		if len(a) != 1 {
			return errors.New("usage: fw-update distrust-key <key id>")
		}
		keys, err := u.P.OperatorKeys()
		if err != nil {
			return err
		}
		var kept []trust.Key
		for _, k := range keys {
			if k.Public.ID.String() != strings.ToUpper(a[0]) {
				kept = append(kept, k)
			}
		}
		if len(kept) == len(keys) {
			return fmt.Errorf("no operator key %s: a project key is removed only by the key chain", a[0])
		}
		return u.P.SetOperatorKeys(kept)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// parseInterleaved parses flags and positional arguments in any order, with the standard library's
// own rules: Parse reads flags until the first argument that isn't one, that argument is taken as a
// positional, and Parse goes on from the next. "--" ends flags. It returns the positionals in order.
// An unknown flag is an error, never taken as a positional, and nothing reads standard input.
func parseInterleaved(fs *flag.FlagSet, a []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(a); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		// After "--", Parse leaves everything as positionals.
		if len(a) > len(rest) && a[len(a)-len(rest)-1] == "--" {
			return append(pos, rest...), nil
		}
		pos = append(pos, rest[0])
		a = rest[1:]
	}
}

func be(ctx context.Context, u *box.Updater, a []string, out io.Writer) error {
	if len(a) == 0 {
		return errors.New("usage: fw-update be list|activate|remove|pin|unpin|note")
	}
	switch a[0] {
	case "list":
		s, err := u.Status(0, u.Sys.BoardID())
		if err != nil {
			return err
		}
		return printJSON(out, s.Environments)
	case "activate":
		fs := flag.NewFlagSet("activate", flag.ContinueOnError)
		noTrial := fs.Bool("no-trial", false, "boot it next with no trial")
		force := fs.Bool("force", false, "even one that failed its trial")
		below := fs.Bool("below-floor", false, "one below the security floor, confirmed with a code shown on the local console")
		by := fs.String("by", "", "who")
		noReboot := fs.Bool("no-reboot", false, "arm the trial and leave the reboot to the caller, after its reboot-delay")
		var acks multi
		fs.Var(&acks, "ack", "an acknowledgement the pool row asked for (degraded-pool)")
		s := settingsFlags(fs)
		pos, err := parseInterleaved(fs, a[1:])
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: fw-update be activate <name>")
		}
		return u.Activate(ctx, pos[0], !*noTrial, box.Options{Force: *force, BelowFloor: *below, By: *by, NoReboot: *noReboot, Acks: acks, Settings: *s})
	case "remove":
		if len(a) != 2 {
			return errors.New("usage: fw-update be remove <name>")
		}
		running, err := u.P.Running()
		if err != nil {
			return err
		}
		plan, err := u.Remove(a[1], running)
		for _, s := range plan.Steps {
			fmt.Fprintln(out, s)
		}
		return err
	case "pin", "unpin":
		if len(a) != 2 {
			return fmt.Errorf("usage: fw-update be %s <name>", a[0])
		}
		return u.Pin(a[1], a[0] == "pin")
	case "note":
		if len(a) < 2 {
			return errors.New("usage: fw-update be note <name> [text]")
		}
		return u.Note(a[1], strings.Join(a[2:], " "))
	}
	return fmt.Errorf("unknown be command %q", a[0])
}

// parseTrustKey reads trust-key's arguments into the operator key it describes. Nothing here reads
// standard input: a missing key is a usage error at once.
func parseTrustKey(a []string) ([]trust.Key, error) {
	fs := flag.NewFlagSet("trust-key", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	channels := fs.String("channels", "testing", "testing, or testing,stable")
	name := fs.String("name", "", "a name for it")
	index := fs.Bool("index", false, "may sign the index too")
	const usage = "usage: fw-update trust-key <public key, or the .pub file's contents> [-channels testing[,stable]] [-index] [-name <name>]"
	pos, err := parseInterleaved(fs, a)
	if err != nil {
		return nil, fmt.Errorf("%v. %s", err, usage)
	}
	if len(pos) != 1 {
		return nil, fmt.Errorf("%d arguments that aren't flags, %q, and trust-key takes the key alone. %s", len(pos), pos, usage)
	}
	p, err := sign.ParsePublicKey(pos[0])
	if err != nil {
		// Say what was received, so a shell's quoting gone wrong shows as such (rounds 7 and 8).
		return nil, fmt.Errorf("%w, from %d arguments, %q", err, len(a), shorten(a))
	}
	roles := "image"
	if *index {
		roles += ",index"
	}
	line := "key=" + p.String() + " roles=" + roles + " channels=" + *channels
	if *name != "" {
		line += " name=" + *name
	}
	return trust.ParseList(line, "operator", trust.OperatorRoles)
}

func shorten(a []string) []string {
	out := make([]string, len(a))
	for i, s := range a {
		if len(s) > 40 {
			s = s[:40] + "..."
		}
		out[i] = s
	}
	return out
}

func trustKey(u *box.Updater, a []string, out io.Writer) error {
	k, err := parseTrustKey(a)
	if err != nil {
		return err
	}
	keys, err := u.P.OperatorKeys()
	if err != nil {
		return err
	}
	set, _, err := u.P.Trust()
	if err != nil {
		return err
	}
	list, msg, changed, err := mergeOperatorKey(keys, set, k[0])
	if err != nil {
		return err
	}
	if changed {
		if err := u.P.SetOperatorKeys(list); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, msg)
	return nil
}

// mergeOperatorKey adds an operator key to the list kept. The same key with the same roles,
// channels and name is already there, and that's not an error, so trust-key can be run again (round
// 9). The same operator key with other settings replaces the old. A project key, or one the key
// chain revoked, is refused: an operator key can't change what those mean.
func mergeOperatorKey(keys []trust.Key, set *trust.Set, k trust.Key) ([]trust.Key, string, bool, error) {
	desc := fmt.Sprintf("%s for %s images", k.Public.ID, strings.Join(k.Channels, ","))
	for i, o := range keys {
		if o.Public.ID != k.Public.ID {
			continue
		}
		if o.String() == k.String() {
			return keys, "already trusted: " + desc, false, nil
		}
		out := append([]trust.Key{}, keys...)
		out[i] = k
		return out, "trusted, with its settings changed: " + desc, true, nil
	}
	if err := set.AddOperator([]trust.Key{k}); err != nil {
		return nil, "", false, err
	}
	return append(append([]trust.Key{}, keys...), k), "trusted " + desc, true, nil
}
