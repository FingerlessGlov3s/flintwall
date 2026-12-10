package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/recon"
	birdrecon "flintwall.org/flintwall/internal/recon/bird"
	"flintwall.org/flintwall/internal/recon/chrony"
	"flintwall.org/flintwall/internal/recon/dhcpd"
	dnsrecon "flintwall.org/flintwall/internal/recon/dns"
	"flintwall.org/flintwall/internal/recon/fw"
	haRecon "flintwall.org/flintwall/internal/recon/ha"
	"flintwall.org/flintwall/internal/recon/ra"
	"flintwall.org/flintwall/internal/recon/sshd"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/termsafe"
)

// preflightMain is `flintwalld preflight --root=<dir> --scratch=<dir>`, which fw-update runs from a
// new boot environment, in a chroot, after migrate, on the config cloned for it (A-2069, the update
// flow's daemon checks). For each daemon this image runs that has a check mode of its own, it builds
// the daemon's config from the running revision exactly as this version's commit would (the same
// subsystem's Desired, Plan and Check, with a nil actual: everything is new), and runs that check:
// unbound-checkconf, chronyd -p, sshd -t, nft -c, kea-dhcp4 and kea-dhcp6 -t, bird -p, keepalived
// --config-test and radvd --configtest. Each prints one line, `daemon <name> ok|fail <output>`,
// which the update shows as a preflight row.
//
// Nothing is written outside the scratch directory: every daemon's files go below it, and so does
// TMPDIR. Nothing reaches the network: name lookups (an alias's hostname, an NTP source's name) are
// not made, as the commit's prepare step that makes them is not run, and the checks are parsers.
// No secret is read: the master key is not opened, and a secret the config names is a stand-in of
// the same kind, as the checks read the syntax, not the value (A-2140). Each check has its own time
// limit, and its output is cut to one line of at most maxVerdict bytes.
//
// It exits 0 when every check passed, 1 when one failed or the config could not be read (then with
// no daemon line, which the update shows as checks not run), and 2 for a usage error.
func preflightMain(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	fs.SetOutput(out)
	root := fs.String("root", "/var/lib/flintwall", "the config's root, as --root is for the daemon")
	scratch := fs.String("scratch", "", "an empty directory for the daemons' files while they are checked: everything written goes here. Empty makes one below TMPDIR")
	limit := fs.Duration("check-timeout", 30*time.Second, "how long each daemon's check may take")
	only := fs.String("only", "", "check only these daemons, comma-separated")
	one := fs.String("one", "", "check this daemon alone, here: what each daemon's own process is run with")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(out, "preflight: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	dir := *scratch
	if dir == "" {
		d, err := os.MkdirTemp("", "flintwall-preflight-")
		if err != nil {
			fmt.Fprintln(out, "preflight:", err)
			return 1
		}
		defer os.RemoveAll(d)
		dir = d
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintln(out, "preflight:", err)
		return 1
	}
	// The daemons' own temporary files (chronyd's check makes its directory there) stay in it too.
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o1777); err != nil {
		fmt.Fprintln(out, "preflight:", err)
		return 1
	}
	os.Chmod(tmp, 0o1777)
	os.Setenv("TMPDIR", tmp)
	eff, err := preflightConfig(*root, dir)
	if err != nil {
		fmt.Fprintln(out, "preflight:", err)
		return 1
	}
	if *one != "" {
		for _, d := range preflightDaemons {
			if d.name == *one {
				ok, why := runPreflightCheck(d, eff, filepath.Join(dir, "files"), *limit)
				return printVerdict(out, d.name, ok, why)
			}
		}
		fmt.Fprintf(out, "preflight: no daemon %q\n", *one)
		return 2
	}
	var want map[string]bool
	if *only != "" {
		want = map[string]bool{}
		for _, n := range strings.Split(*only, ",") {
			want[strings.TrimSpace(n)] = true
		}
	}
	code := 0
	for _, d := range preflightDaemons {
		if want != nil && !want[d.name] {
			continue
		}
		// Each daemon's check runs in a process of its own, ended whole at its limit, so one that
		// hangs, or leaves a process behind, holds nothing up and leaves nothing running.
		ok, why := checkInChild(*root, filepath.Join(dir, d.name), d.name, *limit)
		if printVerdict(out, d.name, ok, why) != 0 {
			code = 1
		}
	}
	return code
}

// printVerdict prints a daemon's line and says what its exit is.
func printVerdict(out io.Writer, name string, ok bool, why string) int {
	verdict, code := "ok", 0
	if !ok {
		verdict, code = "fail", 1
	}
	fmt.Fprintf(out, "daemon %s %s %s\n", name, verdict, oneLine(why))
	return code
}

// preflightChild is the command that checks one daemon: this program again, with --one. A test
// gives its own.
var preflightChild = func(args []string) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return exec.Command(exe, append([]string{"preflight"}, args...)...), nil
}

// checkInChild runs one daemon's check in a process group of its own, killed whole when it ends or
// at its limit (with a margin for the check's own limit to speak first), and reads its verdict.
func checkInChild(root, dir, name string, limit time.Duration) (bool, string) {
	cmd, err := preflightChild([]string{"--root", root, "--scratch", dir, "--one", name, "--check-timeout", limit.String()})
	if err != nil {
		return false, "the check could not be started: " + err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit+10*time.Second)
	defer cancel()
	var buf cappedBuffer
	buf.max = 64 << 10
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err = runGroup(ctx, cmd)
	prefix := "daemon " + name + " "
	for _, l := range strings.Split(buf.b.String(), "\n") {
		if v, ok := strings.CutPrefix(l, prefix); ok {
			verdict, why, _ := strings.Cut(v, " ")
			if verdict == "ok" || verdict == "fail" {
				return verdict == "ok", why
			}
		}
	}
	why := "the check ended without a verdict"
	if ctx.Err() != nil {
		why = fmt.Sprintf("the check did not finish within %s and was stopped", limit+10*time.Second)
	} else if err != nil {
		why += ": " + err.Error()
	}
	if t := strings.TrimSpace(buf.b.String()); t != "" {
		why += ": " + t
	}
	return false, why
}

// cappedBuffer keeps what is written up to max bytes and drops the rest, without failing the writer.
type cappedBuffer struct {
	b   bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room > 0 {
		if len(p) > room {
			c.b.Write(p[:room])
		} else {
			c.b.Write(p)
		}
	}
	return len(p), nil
}

// maxVerdict is the most of a check's output a verdict line keeps.
const maxVerdict = 1024

// oneLine makes a check's output one printable line, cut to maxVerdict bytes.
func oneLine(s string) string {
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	s = termsafe.Clean(strings.Join(lines, "; "))
	if len(s) > maxVerdict {
		cut := maxVerdict
		for cut > 0 && (s[cut]&0xc0) == 0x80 {
			cut--
		}
		s = s[:cut] + "..."
	}
	return s
}

// preflightConfig reads the running revision as migrate does (a config this version can't read was
// refused by migrate already) and makes the effective config the checks compile from. The numbers
// are this box's own, from a copy of its allocator's file: nothing below root is written.
func preflightConfig(root, scratch string) (*schema.Effective, error) {
	reg, cfg, _, err := readRunning(root)
	var nothing *nothingCommitted
	if errors.As(err, &nothing) {
		// The first config is read at the first boot: the image's defaults are what is checked.
		cfg, err = schema.EmptyConfig(), nil
	}
	if err != nil {
		return nil, err
	}
	idDir := filepath.Join(scratch, "identity")
	if err := os.MkdirAll(idDir, 0o700); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(filepath.Join(root, "identity", "ids.json")); err == nil {
		if err := os.WriteFile(filepath.Join(idDir, "ids.json"), b, 0o600); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("the identity numbers: %w", err)
	}
	d, err := store.OpenDir(idDir)
	if err != nil {
		return nil, err
	}
	a, err := store.OpenAllocator(d)
	if err != nil {
		return nil, fmt.Errorf("the identity numbers: %w", err)
	}
	// Every owner the box has numbered, and every row that needs a number: a row new since (one a
	// migration adds) gets the next free one, as at the first boot.
	need := map[schema.PoolName][]string{}
	for pool, owners := range a.Owned() {
		for o := range owners {
			need[pool] = append(need[pool], o)
		}
	}
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		for _, pool := range o.Allocate {
			for _, r := range cfg.Rows(path) {
				need[pool] = append(need[pool], r.ID)
			}
		}
		for pool, field := range o.AllocateBy {
			for _, r := range cfg.Rows(path) {
				if v := r.Get(field).Str(); v != "" {
					need[pool] = append(need[pool], schema.NamedOwner(v))
				}
			}
		}
	}
	al, err := a.Resolve(need)
	if err != nil {
		return nil, fmt.Errorf("the identity numbers: %w", err)
	}
	return &schema.Effective{Registry: reg, Config: cfg, IDs: al.IDs}, nil
}

// preflightDaemon is one daemon's check: the subsystem that writes its config, made to write below
// dir and nowhere else. ran is called when the daemon's own check program is run, so a daemon this
// config does not use is said to be not in use rather than to accept a config it never read.
// ranBy says the same from the plan, for a subsystem that runs its program itself.
type preflightDaemon struct {
	name  string
	build func(dir string, ran func()) (recon.Subsystem, error)
	ranBy func(ops []recon.Op) bool
}

// pfProgram is each program a check runs, as the image's init script starts the core with them. A
// test points one at a program of its own.
var pfProgram = map[string]string{
	"unbound": "/usr/sbin/unbound", "unbound-control": "/usr/sbin/unbound-control", "unbound-checkconf": "/usr/sbin/unbound-checkconf",
	"chronyd": "/usr/sbin/chronyd", "chronyc": "/usr/bin/chronyc",
	"sshd": "/usr/sbin/sshd.pam", "ssh-keygen": "/usr/bin/ssh-keygen",
	"nft":       "nft",
	"kea-dhcp4": "/usr/sbin/kea-dhcp4", "kea-dhcp6": "/usr/sbin/kea-dhcp6", "kea-lfc": "/usr/sbin/kea-lfc",
	"bird":       "/usr/sbin/bird",
	"keepalived": "/usr/sbin/keepalived", "conntrackd": "/usr/sbin/conntrackd",
	"radvd": "/usr/sbin/radvd",
}

// The image's CA bundle and DNSSEC root key, read only.
const (
	pfCABundle = "/etc/ssl/certs/ca-certificates.crt"
	pfRootKey  = "/usr/share/dnssec-root/trusted-key.key"
)

// preflightDaemons are the daemons this image runs whose own program has a mode that reads a config
// and stops. Left out, each for want of one (A-2141): snmpd (no such mode), dhcpcd (its test mode
// sends a DHCP request), conntrackd (no such mode: its config is checked by starting it), pppd (no
// such mode) and WireGuard (the kernel's, set over netlink, with no file). The core's own services
// (LLDP, mDNS, the web service, logd) are read by migrate, as this version reads its config.
var preflightDaemons = []preflightDaemon{
	{name: "unbound", build: func(dir string, ran func()) (recon.Subsystem, error) {
		return dnsrecon.New(dnsrecon.Options{Paths: dnsrecon.Paths{Dir: dir, User: "unbound", CertBundle: pfCABundle},
			Unbound: pfProgram["unbound"], Control: pfProgram["unbound-control"], Checkconf: pfProgram["unbound-checkconf"],
			RootKey: pfRootKey, Secrets: standInSecrets{}, ViewDir: filepath.Join(dir, "views"),
			Neighbours: func() []dnsrecon.Neigh { return nil },
			Exec: func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
				if name == pfProgram["unbound-checkconf"] {
					ran()
				}
				cmd := exec.CommandContext(ctx, name, args...)
				if stdin != nil {
					cmd.Stdin = bytes.NewReader(stdin)
				}
				return cmd.CombinedOutput()
			}}), nil
	}},
	{name: "chronyd", build: func(dir string, ran func()) (recon.Subsystem, error) {
		return chrony.New(chrony.Options{Dir: dir, Chronyd: pfProgram["chronyd"], Chronyc: pfProgram["chronyc"], User: "chrony", NoClock: true,
			KeyDir: filepath.Join(dir, "keys"), Secrets: standInSecrets{}, SystemBundle: pfCABundle,
			Exec: func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name == pfProgram["chronyd"] {
					ran()
				}
				return exec.CommandContext(ctx, name, args...).CombinedOutput()
			},
			Resolve: func(context.Context, string) ([]netip.Addr, error) {
				return nil, errors.New("no name is looked up in a preflight")
			}}), nil
	}},
	{name: "sshd", build: func(dir string, ran func()) (recon.Subsystem, error) {
		return sshd.New(sshd.Options{ConfigFile: filepath.Join(dir, "sshd_config"), Dir: dir, SSHD: pfProgram["sshd"], Keygen: pfProgram["ssh-keygen"],
			PIDFile: filepath.Join(dir, "sshd.pid"), Helper: "/usr/libexec/flintwall/flint-auth", HelperUser: "flintauth",
			CacheDir: filepath.Join(dir, "login"), LogFile: filepath.Join(dir, "log"), NoStart: true, Version: imageVersion(),
			Exec: func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name == pfProgram["sshd"] {
					ran()
				}
				return exec.CommandContext(ctx, name, args...).CombinedOutput()
			}}), nil
	}},
	{name: "nft", build: func(dir string, _ func()) (recon.Subsystem, error) {
		return fw.New(fw.Options{Root: dir, Nft: pfProgram["nft"], DBDir: filepath.Join(dir, "ip-database")})
	}, ranBy: func(ops []recon.Op) bool { return len(ops) > 0 }},
	{name: "kea", build: func(dir string, _ func()) (recon.Subsystem, error) {
		run := filepath.Join(dir, "run")
		return dhcpd.New(dhcpd.Options{Paths: kea.Paths{HooksDir: "/usr/lib/kea/hooks", RunDir: run, DataDir: filepath.Join(dir, "data"),
			LegalDir: filepath.Join(dir, "legal"), HookScript4: filepath.Join(run, "lease-hook4"), HookScript6: filepath.Join(run, "lease-hook6")},
			Kea4: pfProgram["kea-dhcp4"], Kea6: pfProgram["kea-dhcp6"], LFC: pfProgram["kea-lfc"], User: "kea", Hook: "/usr/libexec/flintwall/flintwall-kea-hook",
			HookSocket: filepath.Join(dir, "kea-hook.sock"), StateDir: filepath.Join(dir, "state")})
	}, ranBy: dhcpd.Starts},
	{name: "bird", build: func(dir string, ran func()) (recon.Subsystem, error) {
		return birdrecon.New(birdrecon.Options{Dir: dir, RunDir: filepath.Join(dir, "run"), Bird: pfProgram["bird"], User: "bird", Secrets: standInSecrets{},
			Parse: func(ctx context.Context, path string) error {
				ran()
				out, err := exec.CommandContext(ctx, pfProgram["bird"], "-p", "-c", path).CombinedOutput()
				if err != nil {
					return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
				}
				return nil
			}}), nil
	}},
	{name: "keepalived", build: func(dir string, ran func()) (recon.Subsystem, error) {
		return haRecon.New(haRecon.Options{Dir: dir, RunDir: filepath.Join(dir, "run"), Keepalived: pfProgram["keepalived"], Conntrackd: pfProgram["conntrackd"],
			Exec: func(ctx context.Context, name string, args ...string) (string, error) {
				if name == pfProgram["keepalived"] {
					ran()
				}
				out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
				return string(out), err
			}}), nil
	}},
	{name: "radvd", build: func(dir string, ran func()) (recon.Subsystem, error) {
		return ra.New(nil, ra.Options{Root: dir, RunDir: filepath.Join(dir, "run"), Radvd: pfProgram["radvd"], User: "radvd", Proc: radvdCheck{ran: ran}})
	}},
}

// radvdCheck is radvd for its check alone: it never starts one.
type radvdCheck struct{ ran func() }

func (radvdCheck) Running() (int, bool) { return 0, false }
func (radvdCheck) Start(string) error   { return errors.New("not started in a preflight") }
func (radvdCheck) Reload() error        { return errors.New("not started in a preflight") }
func (radvdCheck) Stop() error          { return nil }

// Test is radvd's own check, as the subsystem's process runs it.
func (r radvdCheck) Test(ctx context.Context, conf string) error {
	r.ran()
	out, err := exec.CommandContext(ctx, pfProgram["radvd"], "-c", "-C", conf, "-m", "stderr").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runPreflightCheck builds one daemon's config and checks it, within limit. A panic in the build is
// a failure of the check, said as such, not a crash that would leave the other daemons unchecked.
func runPreflightCheck(d preflightDaemon, eff *schema.Effective, dir string, limit time.Duration) (ok bool, why string) {
	defer func() {
		if r := recover(); r != nil {
			ok, why = false, fmt.Sprintf("the check could not be run: %v (%s)", r, firstFrames(debug.Stack()))
		}
	}()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err.Error()
	}
	var ran atomic.Bool
	sub, err := d.build(dir, func() { ran.Store(true) })
	if err != nil {
		return false, "the check could not be set up: " + err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	done := make(chan error, 1)
	// Building the config is inside the limit too: it can ask the daemon's program for its version.
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("the check could not be run: %v (%s)", r, firstFrames(debug.Stack()))
			}
		}()
		desired, err := sub.Desired(eff)
		if err != nil {
			done <- errors.New("this version can't build its config: " + err.Error())
			return
		}
		ops := sub.Plan(desired, nil)
		if d.ranBy != nil && d.ranBy(ops) {
			ran.Store(true)
		}
		done <- sub.Check(ctx, ops)
	}()
	select {
	case err = <-done:
	case <-ctx.Done():
		// The program is killed with the context; give the check a moment to say so.
		select {
		case err = <-done:
		case <-time.After(2 * time.Second):
		}
	}
	if ctx.Err() != nil {
		return false, fmt.Sprintf("the check did not finish within %s", limit)
	}
	if err != nil {
		return false, err.Error()
	}
	if !ran.Load() {
		return true, "not in use"
	}
	return true, "accepts the migrated config"
}

// firstFrames is where a panic happened, briefly.
func firstFrames(stack []byte) string {
	var out []string
	for _, l := range strings.Split(string(stack), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "flintwall.org/") && !strings.Contains(l, "cmd/flintwalld.") {
			out = append(out, l)
			if len(out) == 2 {
				break
			}
		}
	}
	return strings.Join(out, " < ")
}

// standInSecrets gives each secret a stand-in value: the checks read the syntax around it, and the
// master key is not opened for a preflight (A-2140).
type standInSecrets struct{}

func (standInSecrets) Get(string) ([]byte, error) { return []byte("preflight-stand-in"), nil }

// imageVersion is this image's version, from its manifest.
func imageVersion() string {
	b, _ := os.ReadFile("/usr/share/flintwall/manifest")
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "version="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
