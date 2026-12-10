// Command flintwalld is the core daemon: schema, commit, reconciler, secrets, audit.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"flintwall.org/flintwall/internal/clockguard"
	ctrecon "flintwall.org/flintwall/internal/recon/container"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/backup/dataset"
	"flintwall.org/flintwall/internal/bootsteps"
	"flintwall.org/flintwall/internal/bounded"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/doh"
	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/metrics"
	"flintwall.org/flintwall/internal/notify"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/accounts"
	backuprecon "flintwall.org/flintwall/internal/recon/backup"
	birdrecon "flintwall.org/flintwall/internal/recon/bird"
	"flintwall.org/flintwall/internal/recon/certificate"
	"flintwall.org/flintwall/internal/recon/chrony"
	clockrecon "flintwall.org/flintwall/internal/recon/clock"
	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/recon/disk"
	dnsrecon "flintwall.org/flintwall/internal/recon/dns"
	"flintwall.org/flintwall/internal/recon/fw"
	haRecon "flintwall.org/flintwall/internal/recon/ha"
	healthrecon "flintwall.org/flintwall/internal/recon/health"
	"flintwall.org/flintwall/internal/recon/identity"
	lldprecon "flintwall.org/flintwall/internal/recon/lldp"
	"flintwall.org/flintwall/internal/recon/logging"
	mkrecon "flintwall.org/flintwall/internal/recon/masterkey"
	"flintwall.org/flintwall/internal/recon/mdns"
	"flintwall.org/flintwall/internal/recon/netdev"
	notifyrecon "flintwall.org/flintwall/internal/recon/notification"
	"flintwall.org/flintwall/internal/recon/platform"
	"flintwall.org/flintwall/internal/recon/qos"
	"flintwall.org/flintwall/internal/recon/relay"
	snaprecon "flintwall.org/flintwall/internal/recon/snapshot"
	"flintwall.org/flintwall/internal/recon/snmpd"
	"flintwall.org/flintwall/internal/recon/sshd"
	toolrecon "flintwall.org/flintwall/internal/recon/tool"
	updaterecon "flintwall.org/flintwall/internal/recon/update"
	webrecon "flintwall.org/flintwall/internal/recon/web"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/supportbundle"
	"flintwall.org/flintwall/internal/traffic"
	"flintwall.org/flintwall/internal/wan"
)

// loginOptions say where login's files go (A-125, A-144), and how sshd is run. Paths left
// empty are left alone, as on a development machine.
type loginOptions struct {
	cacheDir, accountsDir, baseDir, homeDir, shell string
	// loginHold is the hold on logins while a keep-auth file for this version waits (A-1940).
	loginHold string
	// clockDir holds the zone link and the clock stamp; empty is the root.
	clockDir string
	// metricsDir is --metrics-dir, the traffic history's (A-4320).
	metricsDir string
	// logdSocket is where sshd's log lines are read from, for a key login's fingerprint (A-413).
	logdSocket                     string
	usersGID, helperGID, socketGID int
	sshd                           sshd.Options
	// web is the web and API services' process (A-1531).
	web                    webOptions
	shellCommand           string
	svc                    serviceOptions
	platform               platform.Options
	update                 updaterecon.Options
	rebootCmd, shutdownCmd string
	dns                    dnsrecon.Options
	bootSteps              string
	// mgmtConf and mgmtPortFile are the installer's management record and the port's kernel name the boot
	// found, for management-from (A-5133). Either empty is no record.
	mgmtConf, mgmtPortFile string
}

// serviceOptions say where M7's daemons and tools are. Each keeps its state under ROOT.
type serviceOptions struct {
	snmpd, chronyd, chronyc, chronyUser string
	ntpKeyDir                           string
	snmpget, snmpSys                    string
	smartctl, zpool                     string
	zedPidfile                          string
	ping, arping, ndisc6, iperf3        string
	tcpdump, captureDir, captureUser    string
	bandwidthUser                       string
	noClock                             *bool
	unsyncedAfter                       *time.Duration
	// keepalived and conntrackd for HA, and where their FIFO, track file and sockets go.
	keepalived, conntrackd, haRunDir, haStateDir string
	snmpRunDir                                   string
	// The containers component's runtime directory and dataset root, per core so two cores on one machine
	// (a lab pair) do not share a manager socket, bundles or datasets.
	ctRunDir, ctDataset, ctUsernsFile, ctCgroup, ctNSDir, ctUploadDir string
}

func main() {
	// The DoH forwarder unbound sends to on loopback is this program, in a mode of its own (A-309).
	if len(os.Args) > 1 && os.Args[1] == "doh-forwarder" {
		os.Exit(doh.Main(os.Args[2:]))
	}
	// The traffic helper: reads a run's settings on stdin and writes a table each interval, as the capture
	// user with CAP_NET_RAW alone (A-1537).
	if len(os.Args) > 1 && os.Args[1] == "traffic" {
		os.Exit(traffic.Main(os.Stdin, os.Stdout, os.Stderr))
	}
	// An update's check of the config cloned for this version, run by fw-update in a chroot (A-601).
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		os.Exit(migrateMain(os.Args[2:], os.Stdout))
	}
	// The daemons' own checks of that config, run by fw-update in the same chroot after migrate (A-2069).
	if len(os.Args) > 1 && os.Args[1] == "preflight" {
		os.Exit(preflightMain(os.Args[2:], os.Stdout))
	}
	root := flag.String("root", "/var/lib/flintwall", "where config, candidates, secrets and audit live")
	socket := flag.String("socket", "/run/flintwall/api.sock", "the API's Unix socket")
	var ko keyOptions
	ko.flags()
	hostnameFile := flag.String("hostname-file", "/var/lib/flintwall/hostname", "where the box's name is kept for the next boot")
	iprouteDir := flag.String("iproute-dir", "/etc/iproute2", "where table and protocol names go, so ip route prints them")
	noFirewall := noFirewallFlag()
	pprofListen := pprofFlag()
	connLogHelper := flag.String("connection-log-helper", fw.DefaultConnLogHelper, "flintwall-connlog, the connection log, run whenever /firewall/settings connection-log is on. It's the only engine: one that's missing or can't start is the connection-log-helper alert, with no records made")
	connLogUser := flag.String("connection-log-user", "", "who the helper runs as, by name or as uid:gid, with no capabilities: the core hands it the sockets. Empty runs it as the core")
	connLogLogd := flag.String("connection-log-logd-socket", "", "the logd socket the helper submits to: logd's --connlog-socket, which takes only connection records from the helper's uid. Empty is --logd-socket, for a helper run as the core")
	firstConfig := flag.String("first-config", "", "a fresh install's config, committed before anything else if nothing has ever been. If that fails the daemon stops, and nothing reaches the kernel")
	nftBin := flag.String("nft", "nft", "the nft program")
	dbDir := flag.String("ip-database-dir", "/var/lib/flintwall/ip-database", "where IP database files go, on a dataset excluded from snapshots and backups")
	dbURL := flag.String("ip-database-url", "", "fetch the IP database from here, rather than MaxMind. {edition} is filled in")
	interval := flag.Duration("reconcile-interval", 30*time.Second, "how often the periodic pass repairs drift")
	grace := flag.Duration("safe-mode-grace", 30*time.Second, "how long a lost session has before safe mode reverts, 10s to 10m")
	dumpOpenAPI := flag.Bool("dump-openapi", false, "write the OpenAPI document to stdout and exit")
	logdSocket := flag.String("logd-socket", "", "flintwall-logd's control socket, /run/flintwall/logd.sock on a box. Empty runs with no logd, as on a development machine or in a test, and the firewall reads its own log group")
	logdKept := flag.String("logd-kept", "/var/lib/flintwall/logd/config.json", "the config flintwall-logd keeps, read when it isn't answering")

	var dho dhcpOptions
	dho.flags()
	var wo wanOptions
	wo.flags()
	var lo loginOptions
	flag.StringVar(&lo.metricsDir, "metrics-dir", "", "where the traffic history is kept, the metrics dataset on a box (default CLOCK-DIR/metrics). none keeps it in memory only")
	flag.StringVar(&lo.clockDir, "clock-dir", "", "where the time zone link and the clock stamp are kept, which the image's /etc/localtime and its boot script read (default ROOT)")
	flag.StringVar(&lo.cacheDir, "login-dir", "", "the login cache the SSH helpers and the console login read (default ROOT/login)")
	flag.StringVar(&lo.loginHold, "login-hold", login.HoldPath, "the hold on logins the helpers honour while a keep-auth carry for this version is decided, on a tmpfs")
	flag.StringVar(&lo.accountsDir, "accounts-dir", "", "write passwd, group and shadow here, for /etc to link to. Empty leaves accounts alone")
	flag.StringVar(&lo.baseDir, "accounts-base", "/usr/share/flintwall/accounts", "the system's own passwd, group and shadow, which come first")
	flag.StringVar(&lo.homeDir, "home-dir", "", "users' homes, for their CLI history. Empty makes none")
	flag.StringVar(&lo.shell, "cli", "/usr/bin/flint", "the CLI, each user's login shell")
	flag.IntVar(&lo.usersGID, "users-gid", 2000, "the group every user is in, which the API socket belongs to")
	flag.IntVar(&lo.helperGID, "helper-gid", -1, "the group that may read the login cache's keys, for sshd's AuthorizedKeysCommandUser. -1 is root's")
	flag.IntVar(&lo.socketGID, "socket-gid", 0, "the API socket's group. 0 leaves it as root's")
	flag.StringVar(&lo.web.sock, "web-sock", "", "the core's web socket, /run/flintwall/web.sock on a box. Empty runs no web or API service, as on a development machine or in a test")
	flag.StringVar(&lo.web.dir, "web-dir", "/run/flintwall/web", "where the web process reads its certificate, key and settings: a tmpfs only its account reads")
	flag.StringVar(&lo.web.binary, "web-binary", "/usr/libexec/flintwall/flintwall-web", "the web process, flintwall-web, run whenever the web or API service is enabled")
	flag.StringVar(&lo.web.user, "web-user", "988:988", "the web process's account, as uid:gid, run with no capabilities")
	flag.StringVar(&lo.sshd.ConfigFile, "sshd-config", "", "write sshd's config here and run sshd from it. Empty leaves sshd alone")
	flag.StringVar(&lo.sshd.Dir, "sshd-dir", "", "where sshd's host keys and the files its config names go (default ROOT/ssh)")
	flag.StringVar(&lo.sshd.SSHD, "sshd", "/usr/sbin/sshd", "the sshd program")
	flag.StringVar(&lo.sshd.Keygen, "ssh-keygen", "/usr/bin/ssh-keygen", "the ssh-keygen program")
	flag.StringVar(&lo.sshd.PIDFile, "sshd-pid-file", "/run/sshd.pid", "sshd's pid file, for a reload")
	sshdStart := flag.Bool("sshd-start", true, "start sshd when /system/service/ssh is enabled and it isn't running. false leaves starting it to whatever runs the core, as a test that runs its own sshd, or none, does")
	flag.StringVar(&lo.sshd.LogFile, "sshd-log", "/var/log/messages", "where sshd's log is, for what it says about penalised sources")
	flag.StringVar(&lo.sshd.Helper, "auth-helper", "/usr/libexec/flintwall/flint-auth", "the SSH key and principals helper")
	flag.StringVar(&lo.sshd.HelperUser, "auth-helper-user", "flintauth", "the account sshd runs the helper as")
	flag.StringVar(&lo.shellCommand, "shell", "/bin/bash", "the shell /system/shell starts, as root")
	flag.StringVar(&lo.svc.snmpd, "snmpd", "/usr/sbin/snmpd", "the snmpd program, run while /system/snmp is enabled")
	flag.StringVar(&lo.svc.keepalived, "keepalived", "/usr/sbin/keepalived", "keepalived, run while /system/ha is enabled")
	flag.StringVar(&lo.svc.conntrackd, "conntrackd", "/usr/sbin/conntrackd", "conntrackd, run while /system/ha is enabled with conntrack-sync")
	flag.StringVar(&lo.svc.ctRunDir, "container-run-dir", "/run/flintwall/ctr", "the container manager's runtime directory (socket, bundles, crun root), and with \"-component\" appended where the component is mounted. A second core on the same machine, as in a lab, needs its own")
	flag.StringVar(&lo.svc.ctDataset, "container-dataset", "zroot/data/container", "the container component's datasets: images and containers below it, installed versions below it in component. A second core on the same machine needs its own")
	flag.StringVar(&lo.svc.ctUsernsFile, "container-userns-file", "", "the file the container component reads and sets the user namespace limit through (default /proc/sys/user/max_user_namespaces). A second core on the same machine, as in a lab, is given a plain file of its own, as the kernel has one limit for all")
	flag.StringVar(&lo.svc.ctCgroup, "container-cgroup", "", "the containers' parent cgroup under /sys/fs/cgroup (default flintwall-containers). A second core on the same machine, as in a lab, needs its own, or the two managers would end each other's")
	flag.StringVar(&lo.svc.ctUploadDir, "container-upload-dir", "", "where a container's component bundle or image layout is uploaded to, for install, update and load. Empty is upload/container under the root; the image names a directory of the state dataset, as the root is the per-version config")
	flag.StringVar(&lo.svc.ctNSDir, "container-ns-dir", "", "keep the containers' network and user namespaces below this directory (netns, userns) rather than /run/netns and /run/flintwall/userns. A second core on the same machine, as in a lab, needs its own: both name a container's namespace by its row id")
	flag.StringVar(&lo.svc.snmpRunDir, "snmp-run-dir", "/run/flintwall/snmp", "the directory of the FIFO snmpd logs to, which the core reads and hands to the log daemon. A second core on the same machine, as in a lab, needs its own")
	flag.StringVar(&lo.svc.haRunDir, "ha-run-dir", "/run/flintwall/ha", "keepalived's FIFO and track file, and the daemons' pid files and sockets")
	flag.StringVar(&lo.svc.haStateDir, "ha-state-dir", "", "where update-pair keeps its state across this box's own reboot: on the state dataset, which every boot environment shares, so a new version finds it (/var/lib/flintwall/ha). Empty keeps it in the config, per version")
	flag.StringVar(&lo.svc.snmpSys, "snmp-sys-dir", "/sys", "where the SNMP agent's temperature object reads the thermal zones from (class/thermal below it). A lab points it at a tree of its own")
	flag.StringVar(&lo.svc.snmpget, "snmpget", "/usr/bin/snmpget", "the snmpget program, from net-snmp-tools, for snmpd's own counters")
	flag.StringVar(&lo.svc.chronyd, "chronyd", "/usr/sbin/chronyd", "the chronyd program, run while NTP has a source or serves")
	flag.StringVar(&lo.svc.chronyc, "chronyc", "/usr/bin/chronyc", "the chronyc program")
	flag.StringVar(&lo.svc.chronyUser, "chronyd-user", "chrony", "the account chronyd drops to")
	flag.StringVar(&lo.svc.ntpKeyDir, "ntp-key-dir", "/run/flintwall/ntp", "where the NTS server's certificate and key are written for chronyd, on a tmpfs, so the key is on disk only encrypted")
	flag.StringVar(&lo.svc.zedPidfile, "zed-pidfile", "", "the ZFS event daemon's pid file: with it set, the daemon not running is an alarm. Empty checks nothing")
	flag.StringVar(&lo.svc.smartctl, "smartctl", "/usr/sbin/smartctl", "the smartctl program, for disk health")
	flag.StringVar(&lo.svc.zpool, "zpool", "/usr/sbin/zpool", "the zpool program, for the pools' health and events")
	flag.StringVar(&lo.svc.ping, "ping", "ping", "the ping program (iputils), for /tool/ping")
	flag.StringVar(&lo.svc.arping, "arping", "arping", "the arping program (iputils-arping), for /tool/ping arp-ping")
	flag.StringVar(&lo.svc.ndisc6, "ndisc6", "ndisc6", "the ndisc6 program, for /tool/ping nd-ping")
	flag.StringVar(&lo.svc.iperf3, "iperf3", "iperf3", "the iperf3 program, for /tool/bandwidth-test")
	flag.StringVar(&lo.svc.tcpdump, "tcpdump", "tcpdump", "the tcpdump program, for /tool/capture")
	flag.StringVar(&lo.svc.captureDir, "capture-dir", "/var/lib/flintwall/capture", "where saved packet captures go: a dataset of their own, in no backup, export or sync")
	flag.StringVar(&lo.svc.captureUser, "capture-user", "flintcap", "the account tcpdump and the traffic helper run as, with CAP_NET_RAW and nothing else")
	flag.StringVar(&lo.svc.bandwidthUser, "bandwidth-user", "flintiperf", "the account the bandwidth server and test (iperf3) run as, with no capabilities; flintiperf, or the capture user on an image without it, unless the firewall drops that account's traffic")
	lo.svc.noClock = noClockFlag()
	lo.svc.unsyncedAfter = clockUnsyncedFlag()
	flag.StringVar(&lo.platform.ConsoleFile, "console-file", "", "write the console's settings here for the image's getty and init wrappers, and apply its keys and kernel messages. Empty leaves the console alone")
	cmdlineFileFlag(&lo.platform.Cmdline)
	flag.StringVar(&lo.platform.CoreState, "core-state", "/usr/libexec/flintwall/core-state", "core-state, for /system/resource")
	flag.StringVar(&lo.platform.Version, "version", "", "the image's version, for /system/resource")
	flag.StringVar(&lo.update.FWUpdate, "fw-update", "", "fw-update, which /system/update runs to check for releases and to read the update state. Empty makes /system/update inert: no check runs and no update alarm is raised")
	flag.StringVar(&lo.update.SourcesFile, "update-sources", "/usr/share/flintwall/update/sources", "the image's own list of release sources, which /system/update source replaces")
	flag.StringVar(&lo.update.SecretDir, "update-secret-dir", "/run/flintwall/update-secret", "a directory on a tmpfs where the update proxy's password is put for the length of a run, so it is never written to the pool. Empty keeps it with the other files of the run")
	flag.StringVar(&lo.update.Dir, "update-dir", "/var/lib/flintwall/update", "where the update flow keeps its state, beside fw-update's files, on the state dataset")
	flag.StringVar(&lo.platform.FWPlatform, "fw-platform", "", "fw-platform, which puts /system/settings smt on the kernel's command line for the next boot. Empty refuses smt=off, E-SETTINGS-1")
	flag.StringVar(&lo.platform.BootConf, "boot-conf", "", "the box's boot file (/config/bootstrap/boot.conf), whose MODULE_LOCK and PRELOAD_MODULES /system/settings module-lock and preload-modules write for the next boot. Empty refuses a change from the defaults, E-SETTINGS-1")
	flag.StringVar(&lo.platform.ModulesAllow, "modules-allow", "", "the image's list of kernel modules, which preload-modules=in-use is held to")
	flag.StringVar(&lo.mgmtConf, "management-conf", "", "the installer's record of the management port (/config/bootstrap/net.conf): with /ip/settings management-from=boot its static address and defaults are kept in the kernel, with config they are taken away. Empty is none")
	flag.StringVar(&lo.mgmtPortFile, "management-port-file", "/run/flintwall/management-port", "where the boot wrote the management port's kernel name")
	flag.StringVar(&lo.dns.Dir, "dns-dir", "", "run unbound for /ip/dns, with its config, pid file and control socket here. Empty leaves DNS alone")
	flag.StringVar(&lo.dns.Unbound, "unbound", "/usr/sbin/unbound", "the unbound program")
	flag.StringVar(&lo.dns.Control, "unbound-control", "/usr/sbin/unbound-control", "the unbound-control program")
	flag.StringVar(&lo.dns.Checkconf, "unbound-checkconf", "/usr/sbin/unbound-checkconf", "the unbound-checkconf program")
	flag.StringVar(&lo.dns.User, "unbound-user", "unbound", "the account unbound runs as")
	flag.StringVar(&lo.dns.RootKey, "dns-root-key", "/usr/share/dnssec-root/trusted-key.key", "the packaged root trust anchor, copied once to where unbound keeps it current")
	flag.StringVar(&lo.dns.CertBundle, "dns-cert-bundle", "/etc/ssl/certs/ca-certificates.crt", "the CA bundle tls-cert-bundle=system means")
	flag.StringVar(&lo.dns.ResolvConf, "resolv-conf", "", "write the box's own resolvers here. Empty leaves it alone")
	flag.StringVar(&lo.dns.Self, "doh-forwarder-program", "", "the program the DoH forwarder runs as, with doh-forwarder: this one unless set. It runs as --unbound-user, so it has to be reachable by that user")
	flag.StringVar(&lo.rebootCmd, "reboot-command", "/sbin/reboot", "what /system/reboot reboot runs")
	flag.StringVar(&lo.shutdownCmd, "shutdown-command", "/sbin/poweroff", "what /system/reboot shutdown runs")
	flag.StringVar(&lo.bootSteps, "boot-steps", "", "show the boot's steps on the consoles the kernel's command line names, and record them in this file. Not again once the file says the boot's are shown, so a restart doesn't write over a login. Empty shows nothing")
	flag.Parse()
	// Anything left over is a command this build doesn't have, such as an update asking an older image
	// for `preflight`: say so and stop (exit 2), rather than start a core nobody asked for.
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "flintwalld: unknown command %q\n", flag.Arg(0))
		os.Exit(2)
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	var lg *logging.Subsystem
	var shipper *logd.Shipper
	if *logdSocket != "" {
		// The core's own lines go to logd as well as stderr, without ever waiting for it (A-431).
		client := logd.NewClient(*logdSocket)
		shipper = logd.NewShipper(logd.NewClient(*logdSocket), 10000)
		log = slog.New(logd.NewHandler(log.Handler(), shipper))
		lg = logging.New(logging.Options{GroupFile: logd.GroupFilePath(*logdSocket), Client: client, Reads: readClient(*logdSocket), Kept: *logdKept, Dropped: shipper.Dropped, Version: lo.platform.Version, Log: log})
	}
	fwo := firewallOptions{nft: *nftBin, dbDir: *dbDir, dbURL: *dbURL, logging: lg, shipper: shipper, connLogHelper: *connLogHelper, connLogUser: *connLogUser, connLogLogd: *connLogLogd}
	if fwo.connLogLogd == "" {
		fwo.connLogLogd = *logdSocket
	}
	warnNoFirewall(log, *noFirewall)
	if err := startPprof(log, *pprofListen); err != nil {
		log.Error("profiler", "error", err)
		os.Exit(1)
	}
	lo.logdSocket = *logdSocket
	if lo.cacheDir == "" {
		lo.cacheDir = filepath.Join(*root, "login")
	}
	lo.sshd.Version = lo.platform.Version
	lo.sshd.NoStart = !*sshdStart
	if lo.sshd.Dir == "" {
		lo.sshd.Dir = filepath.Join(*root, "ssh")
	}
	lo.sshd.CacheDir = lo.cacheDir
	if ko.init {
		if err := ko.initKey(*root); err != nil {
			log.Error("master key", "error", err)
			os.Exit(1)
		}
		return
	}
	if err := run(log, *root, *socket, ko, *hostnameFile, *iprouteDir, *grace, *interval, *dumpOpenAPI, *noFirewall, *firstConfig, fwo, lo, wo, dho); err != nil {
		log.Error("flintwalld stopping", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, root, socket string, ko keyOptions, hostnameFile, iprouteDir string, grace, interval time.Duration, dumpOpenAPI, noFirewall bool, firstConfig string, fwo firewallOptions, lo loginOptions, wo wanOptions, dho dhcpOptions) error {
	var ad *addons
	var reg *schema.Registry
	var err error
	if dumpOpenAPI {
		reg, err = all.Registry()
	} else if ad, err = openAddons(root, log); err == nil {
		ad.platform = lo.platform.Version
		reg, err = registryOf(ad.host)
		if err == nil {
			ad.host.DeclareListeners(reg)
		}
	}
	if err != nil {
		return err
	}
	if dumpOpenAPI {
		data, err := schema.Encode(api.BuildOpenAPI(reg))
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(data)
		return err
	}
	if grace < 10*time.Second || grace > 10*time.Minute {
		return fmt.Errorf("safe-mode-grace must be between 10s and 10m")
	}
	if err := hardenProcess(); err != nil {
		return fmt.Errorf("hardening the process: %w", err)
	}
	ko.stores = commit.SecretStores(root)
	// Opened before anything else, so a locked key is in the log from the start (A-500).
	keeper, err := ko.open()
	if err != nil {
		return err
	}
	if st := keeper.Status(); st.Locked {
		log.Error("the master key is locked, so secrets can't be read until it's recovered", "reason", st.Reason)
	} else {
		log.Info("master key", "mode", st.Mode, "policy", st.Policy)
	}
	var kernel *netdev.Kernel
	var haSub *haRecon.Subsystem
	// haRole is this box's HA role, empty with HA off.
	haRole := func() string {
		if haSub == nil {
			return ""
		}
		return haSub.Role()
	}
	var firewall *fw.Firewall
	var acct *accounts.Subsystem
	var dhcpSrv *dhcpd.Subsystem
	var dhcpRelay *relay.Subsystem
	var wanRT *wan.Runtime
	// LLDP: a socket for each physical port, and a shutdown frame from each when the core ends.
	lldpSub := lldprecon.New(lldprecon.SubOptions{Engine: lldprecon.Options{Log: log}, Version: lo.platform.Version})
	defer lldpSub.Close()
	var dnsSub *dnsrecon.Subsystem
	var certSub *certificate.Subsystem
	var webSub *webrecon.Subsystem
	var ctSub *ctrecon.Subsystem
	var bakSub *backuprecon.Subsystem
	var updSub *updaterecon.Subsystem
	var platSub *platform.Subsystem
	var notifSub *notifyrecon.Subsystem
	var snmpSub *snmpd.Subsystem
	clockDir := lo.clockDir
	if clockDir == "" {
		clockDir = root
	}
	clocks := clockrecon.New(clockrecon.Options{Link: filepath.Join(clockDir, "localtime"), Dir: root, Stamp: filepath.Join(clockDir, "clock-stamp"),
		Chronyc: lo.svc.chronyc, ChronySock: chrony.SocketPath(filepath.Join(root, "ntp")), ChronyLog: filepath.Join(root, "ntp", "chronyd.log"), UnsyncedAfter: *lo.svc.unsyncedAfter, Log: log})
	disks := disk.New(disk.Options{Dir: filepath.Join(root, "disk"), Smartctl: lo.svc.smartctl, Zpool: lo.svc.zpool, Log: log, ZedPidfile: lo.svc.zedPidfile})
	pools := disk.NewPool(disks, disk.PoolOptions{FWPlatform: lo.platform.FWPlatform})
	// BIRD, for BGP, OSPF, BFD and RPKI (M11). Made with the other subsystems, as it needs the secret store.
	var birdSub *birdrecon.Subsystem
	var chronySub *chrony.Subsystem
	// The PPP clients, for a BGP peer written peer%<interface>: made with the WAN, after BIRD.
	var pppPeers interface{ PeerLinkLocals() map[string]string }
	var pppHeld func() map[netip.Addr]string
	var engine atomic.Pointer[commit.Engine]
	healthSub := healthrecon.New(healthrecon.Options{Drift: func(ctx context.Context) ([]healthrecon.DriftItem, error) {
		e := engine.Load()
		if e == nil {
			return nil, nil
		}
		// The periodic pass's own reading, when one is recent, and a fresh look otherwise (A-4602): the
		// alarm waits minutes for drift to persist, so a reading under two periods old is as true.
		d, err := e.RecentDrift(ctx, 2*interval)
		var out []healthrecon.DriftItem
		for _, x := range d {
			out = append(out, healthrecon.DriftItem{Object: x.Object, Owner: x.Owner, Since: x.Since})
		}
		return out, err
	}})
	hooks := &restoreHooks{r: ad.runner, ct: func() containerRestore {
		if ctSub == nil {
			return nil
		}
		return ctSub
	}}
	// Whether this boot's clock has been checked against a time source is the clock guard's to say.
	clockguard.Shared.SetTrust(func() bool { _, err := os.Stat("/run/flintwall/clock-trusted"); return err == nil })
	// When each place was first refused is kept on the state dataset, so the 7 days of its acceptance survive a
	// restart of the core (A-3654). It is under the clock directory (/var/lib/flintwall on the image), not the config
	// root, which a config snapshot restore rolls back (CGS-1, A-3790); a file an earlier version left in the root is
	// moved across once.
	// The last time the clock was known right is the clock subsystem's stamp: a clock far ahead of it at the start,
	// with the boot's clock not yet checked, is held like a step the core saw (A-4080). The log daemon
	// cuts by age in a process of its own, and reads a file the guard keeps while the cuts are held.
	clockguard.Shared.SetStamp(func() (time.Time, bool) {
		v, err := os.ReadFile(filepath.Join(clockDir, "clock-stamp"))
		if err != nil {
			return time.Time{}, false
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(v)), 10, 64)
		if err != nil || n <= 0 {
			return time.Time{}, false
		}
		return time.Unix(n, 0), true
	})
	clockguard.Shared.SetHeldFile("/run/flintwall/clock-held")
	clockguard.Shared.SetStore(filepath.Join(clockDir, "clockguard.json"), filepath.Join(root, "clockguard.json"))
	if n := clockguard.Shared.StoreNote(); n != "" {
		log.Warn(n, "topic", "clock")
	}
	snaps := snaprecon.New(snaprecon.Options{Stop: hooks.stop, Start: hooks.start,
		Containers: func() map[string]string {
			if ctSub == nil {
				return nil
			}
			return ctSub.Datasets()
		},
		VersionOf: func(kind, name string) string {
			if kind != "addon" {
				return ""
			}
			if rec, ok := ad.host.Get(name); ok {
				return rec.Version
			}
			return ""
		}, RunningBE: func() string {
			b, _ := os.ReadFile("/proc/mounts")
			return snaprecon.RunningBootEnvironment(string(b))
		}, Revision: func() int {
			if e := engine.Load(); e != nil {
				r, _ := e.Running()
				return r
			}
			return 0
		}})
	lo.platform.Sessions = func() []string {
		if e := engine.Load(); e != nil {
			return e.ConsoleSessions()
		}
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ad.restart = stop
	// The on-box traffic history (D-10, A-4320): fed by netdev's sampler, served at /rest/metrics, flushed every few
	// minutes and once more as the core stops.
	hist := metrics.Open(metricsDirOf(lo.metricsDir, clockDir), nil)
	if n := hist.Note(); n != "" {
		log.Warn(n, "topic", "system")
	}
	histDone := make(chan struct{})
	go func() { hist.Run(ctx); close(histDone) }()
	defer func() { stop(); <-histDone }()
	fwo.addons = ad.nets
	if fwo.shipper != nil {
		shipped := make(chan struct{})
		go func() { fwo.shipper.Run(ctx); close(shipped) }()
		defer func() { stop(); <-shipped }()
	}
	// When the core stops, the web process and its sockets go first, so nothing answers on the web port once the core
	// has stopped (A-4354). Deferred: it runs as Run returns, after the engine has closed.
	defer func() {
		if webSub != nil && !webSub.CloseAndWait(5*time.Second) {
			log.Warn("the web process had not ended 5 s after the core stopped", "topic", "web")
		}
	}()
	return daemon.Run(ctx, daemon.Config{
		Root: root, Socket: socket, Registry: reg, Log: log,
		KeySource: keeper, FirstConfig: firstConfig, SocketGID: lo.socketGID,
		Shell: lo.shellCommand,
		Web:   lo.web.socket(func() *certificate.Subsystem { return certSub }, func() *webrecon.Subsystem { return webSub }, log),
		// Before boot, so the login cache boot writes already has who has a second factor.
		OnEngine: func(e *commit.Engine) {
			engine.Store(e)
			ad.attach(ctx, e)
			// Traps are sent by one worker with a bounded queue, not a goroutine and a process for each
			// alarm: what a host on a served segment can make raise alarms must not make processes
			// Past the queue a trap is turned away and counted, and the alarm itself stands.
			traps := bounded.NewQueue[snmpd.AlarmEvent](256)
			if snmpSub != nil {
				go traps.Run(ctx.Done(), func(a snmpd.AlarmEvent) {
					if err := snmpSub.SendAlarm(ctx, a); err != nil {
						log.Warn("an SNMP trap was not sent", "topic", "snmp", "error", err)
					}
				})
			}
			e.OnAlarm(func(ev commit.AlarmEvent) {
				if snmpSub != nil && !traps.Offer(snmpd.AlarmEvent{Kind: ev.Kind, Severity: ev.Severity, Detail: ev.Detail, Raised: ev.Raised}) {
					log.Warn("an SNMP trap was not queued: the queue is full", "kind", ev.Kind, "turned-away", traps.Dropped())
				}
				if notifSub != nil {
					notifSub.N.Add(notify.Event{Kind: ev.Kind, Severity: ev.Severity, Source: ev.Source, Detail: ev.Detail, Raised: ev.Raised, Time: ev.Time})
				}
			})
			// A key login's fingerprint comes from sshd's own log line (A-413).
			if acct != nil && lo.logdSocket != "" {
				go acct.WatchSSH(ctx, logd.NewClient(lo.logdSocket))
			}
		},
		Options: commit.Options{UserHomeDir: lo.homeDir, TrafficHistory: hist, HeldAddresses: func() map[netip.Addr]string {
			if pppHeld == nil {
				return nil
			}
			return pppHeld()
		}, ForwardAudit: auditForwarder(lo.logdSocket), SafeModeGrace: grace, KeepAuthFile: keepAuthFile(lo.update), LoginHold: loginHold(lo), Version: lo.platform.Version, SupportSources: func(ctx context.Context) []supportbundle.Source {
			return supportSources(ctx, chrony.SocketPath(filepath.Join(root, "ntp")))
		}, LoginDir: lo.cacheDir, BootSteps: bootSteps(lo.bootSteps), OnLogin: func(s commit.Session) {
			if acct != nil {
				acct.RecordLogin(s.User, s.Via, s.Source, s.Key)
			}
		}, ActiveOnlyHeld: func() bool {
			// No HA runtime yet: nothing knows the role, so the active-only rows are held (A-2170).
			return haSub == nil || haSub.HoldsActiveOnly()
		}, Dynamic: func(c *schema.Config, ids map[schema.PoolName]map[string]uint32, running bool) schema.Layer {
			var layers []schema.Layer
			if wanRT != nil {
				layers = append(layers, wanRT.Layer(c, ids, running))
			}
			if certSub != nil {
				layers = append(layers, certSub.Layer(c))
			}
			return mergeLayers(layers...)
		}, SourceAliasHas: func(c *schema.Config, name string, a netip.Addr) bool {
			// A service's allowed-from by alias holds only what the alias holds: with no firewall to ask,
			// nothing, so a login is refused rather than let in.
			return firewall != nil && firewall.Aliases.Has(c, name, a)
		}, AliasHas: func(c *schema.Config, name string, a netip.Addr) bool {
			if firewall == nil {
				return true
			}
			return firewall.Aliases.Has(c, name, a)
		}, Power: func(ctx context.Context, what string) error {
			cmd := lo.rebootCmd
			if what == "shutdown" {
				cmd = lo.shutdownCmd
			}
			if out, err := exec.CommandContext(ctx, cmd).CombinedOutput(); err != nil {
				return fmt.Errorf("%s: %v: %s", cmd, err, strings.TrimSpace(string(out)))
			}
			return nil
		}},
		Subsystems: func(secrets *store.Secrets) ([]recon.Subsystem, error) {
			set, err := netdev.New(netdev.Options{Root: root, Secrets: secrets, IprouteDir: iprouteDir, CheckStateFile: wo.checkState,
				LinkOwners: func() map[string]string {
					if ctSub == nil {
						return nil
					}
					return ctSub.HostEnds()
				}})
			if err != nil {
				return nil, err
			}
			kernel = set.Kernel
			set.Kernel.History = hist.Add
			if lo.mgmtConf != "" && lo.mgmtPortFile != "" {
				set.Kernel.BootRecord = netdev.ReadBootRecord(lo.mgmtConf, lo.mgmtPortFile)
			}
			set.Kernel.RunningConfig = func() *schema.Config {
				e := engine.Load()
				if e == nil {
					return nil
				}
				_, cfg := e.Running()
				return cfg
			}
			set.Kernel.HARole = func() string {
				if haSub == nil {
					return ""
				}
				return haSub.Role()
			}
			haSub = newHA(root, lo.svc.haRunDir, lo.svc.haStateDir, lo.svc.keepalived, lo.svc.conntrackd, fwo.nft, func() *netdev.Kernel { return kernel }, engine.Load,
				func() *birdrecon.Subsystem { return birdSub },
				func(entries []string) bool { return ctSub != nil && ctSub.ActiveOnlyBusy(entries) })
			acct = accounts.New(accounts.Options{CacheDir: lo.cacheDir, AccountsDir: lo.accountsDir, BaseDir: lo.baseDir,
				HomeDir: lo.homeDir, Shell: lo.shell, UsersGID: lo.usersGID, HelperGID: lo.helperGID, Secrets: secrets,
				SecondFactor: func(user string) bool {
					if e := engine.Load(); e != nil {
						return e.TOTPEnrolled(user)
					}
					return false
				}})
			if certSub, err = certificate.New(certificate.Options{Dir: filepath.Join(root, "certs"), Secrets: secrets, KeySource: keeper,
				Log: log, SystemBundle: lo.dns.CertBundle, KernelPrefixes: sshd.KernelPrefixes}); err != nil {
				return nil, err
			}
			bakSub = backuprecon.New(backuprecon.Options{Dir: filepath.Join(root, "backup"), Secrets: secrets, Log: log,
				// Container volumes in a backup (BACKUP-CT-1): the container manager is looked at when
				// a backup is made, as it starts after this.
				// The backup directory's free space is checked before a backup with volumes (A-2712).
				FreeSpace: backuprecon.FreeSpace,
				Datasets: &dataset.Host{Zfs: dataset.ExecZfs("/usr/sbin/zfs"), ZfsOut: dataset.ExecZfsOut("/usr/sbin/zfs"),
					Volume: func(cfg *schema.Effective, id string) (dataset.Volume, error) {
						if ctSub == nil {
							return dataset.Volume{MountID: id}, errors.New("the container manager is not on this box")
						}
						return ctSub.Volume(cfg, id)
					},
					Stop: func(ctx context.Context, name string) (bool, error) {
						if ctSub == nil {
							return false, nil
						}
						return ctSub.StopForRestore(ctx, name)
					},
					Start: func(ctx context.Context, name string) error {
						if ctSub == nil {
							return nil
						}
						return ctSub.StartAfterRestore(ctx, name)
					}}})
			lo.update.Secrets, lo.update.Log = secrets, log
			lo.update.ClockState = clockState(lo.svc.chronyc, chrony.SocketPath(filepath.Join(root, "ntp")))
			lo.update.Pair = func() (bool, bool) {
				if haSub == nil {
					return false, false
				}
				return haSub.InPair()
			}
			// The network half of the update runs as its own user, and download-via is the rules for it.
			if lo.update.FWUpdate != "" && runtime.GOOS == "linux" {
				lo.update.ExecUpdater = updaterecon.ExecAsUpdater
				lo.update.Net, lo.update.NetStdin = updaterecon.ExecNet, updaterecon.ExecNetStdin
			}
			// The reboot countdown's message goes to every open session through the engine, which exists
			// only once the subsystems are built.
			lo.update.Notify = func(text string, until time.Time) func() {
				e := engine.Load()
				if e == nil {
					return func() {}
				}
				id := e.PostNotice(text, until)
				return func() { e.EndNotice(id) }
			}
			lo.update.Head = func() int {
				e := engine.Load()
				if e == nil {
					return 0
				}
				rev, _ := e.Running()
				return rev
			}
			updSub = updaterecon.New(lo.update)
			lo.platform.CoreStateKey = coreStateKey
			platSub = platform.New(lo.platform)
			notifSub = notifyrecon.New(mailNotifier(notifySender(log).Run, filepath.Join(root, "notify"), log), secrets)
			notifSub.Raised = func() []notify.Event {
				e := engine.Load()
				if e == nil {
					return nil
				}
				var out []notify.Event
				for _, a := range e.Alarms() {
					ent, _ := alarm.Lookup(a.Kind)
					out = append(out, notify.Event{Kind: a.Kind, Severity: alarm.SeverityOf(a.Kind, a.Severity), Source: ent.Source, Detail: a.Detail, Raised: true, Time: a.Time})
				}
				return out
			}
			chronySub = chrony.New(chrony.Options{Dir: filepath.Join(root, "ntp"), Chronyd: lo.svc.chronyd, Chronyc: lo.svc.chronyc, User: lo.svc.chronyUser,
				NoClock: *lo.svc.noClock, KeyDir: lo.svc.ntpKeyDir, Secrets: secrets, SystemBundle: lo.dns.CertBundle})
			snmpSub = snmpd.New(snmpd.Options{Dir: filepath.Join(root, "snmp"), SNMPD: lo.svc.snmpd, Snmpget: lo.svc.snmpget, Sys: lo.svc.snmpSys, Zpool: lo.svc.zpool, RunDir: lo.svc.snmpRunDir, Secrets: secrets})
			subs := append(set.Subsystems, identity.New(identity.OS{}, hostnameFile), acct, platSub, mdns.New(log), lldpSub,
				snmpSub,
				chronySub, disks, pools, clocks, snaps, healthSub, notifSub, certSub, mkrecon.New(keeper, secrets), bakSub, updSub)
			birdSub = birdrecon.New(birdrecon.Options{Dir: filepath.Join(root, "bird"), Bird: wo.bird, RunDir: wo.birdRunDir, Secrets: secrets, Flush: netdev.FlushBird, FlushTables: netdev.FlushBirdTables,
				LinkLocals: kernelLinkLocals,
				AutoSource: netdev.RouteSource,
				PeerLinkLocal: func() map[string]string {
					if pppPeers == nil {
						return nil
					}
					return pppPeers.PeerLinkLocals()
				},
				// The standby's OSPF is a stub router (A-397), by the same role ha-role routes follow.
				Standby: haStandby(haRole),
				// Every check the config has, each at its initial-state until it knows, as routes take it, so
				// a peer isn't enabled on the first pass after a restart, or in the commit that adds its
				// check, before anything has proved its path.
				ChecksDown: func(e *schema.Effective) map[string]bool {
					down := map[string]bool{}
					for id, st := range set.Kernel.CheckVerdicts(e) {
						if st != "up" {
							down[id] = true
						}
					}
					return down
				},
				AliasPrefixes: func(c *schema.Config, name string) []string {
					if firewall == nil {
						return nil
					}
					v4, v6 := firewall.Aliases.Entries(c, name)
					var out []string
					for _, r := range append(v4, v6...) {
						for _, p := range sshd.RangePrefixes(r.First, r.Last) {
							out = append(out, p.String())
						}
					}
					return out
				}})
			subs = append(subs, birdSub)
			subs = append(subs, haSub)
			subs = append(subs, toolrecon.New(toolrecon.Options{Ping: lo.svc.ping, Arping: lo.svc.arping, Ndisc6: lo.svc.ndisc6, Iperf3: lo.svc.iperf3, Nft: fwo.nft, Log: log,
				Tcpdump: lo.svc.tcpdump, CaptureDir: lo.svc.captureDir, CaptureUser: lo.svc.captureUser, BandwidthUser: lo.svc.bandwidthUser,
				Audit: func(event, path, detail string) error {
					e := engine.Load()
					if e == nil {
						return errors.New("the engine is not up")
					}
					return e.AuditSystem(event, path, detail)
				},
				Resolve: func(e *schema.Effective, v string) (string, bool) {
					if wanRT == nil {
						return "", false
					}
					return wan.ResolveAtPool(wan.Pieces(e.Config, e.IDs, wanRT.Pools(e.Config)), v)
				}}))
			if fwo.logging != nil {
				subs = append(subs, fwo.logging)
			}
			// The optional containers component: nothing at all without it (T-CT-1).
			ctSub = newContainers(root, lo.svc.ctUploadDir, lo.svc.ctRunDir, lo.svc.ctDataset, lo.svc.ctUsernsFile, lo.svc.ctCgroup, lo.svc.ctNSDir, lo.platform.Version, fwo.nft, secrets,
				func(e *schema.Effective, entry string) bool { return haSub != nil && haSub.HeldActiveOnly(e, entry) })
			subs = append(subs, ctSub)
			subs = append(subs, ad.subsystem(&engine))
			if lo.web.sock != "" {
				webSub, err = lo.web.subsystem(secrets, log, func() int {
					if e := engine.Load(); e != nil {
						return e.WebSessionCount()
					}
					return 0
				}, func(c *schema.Config, name string) []string {
					// allowed-from by alias, as the status shows it: what the firewall's alias holds now.
					if firewall == nil {
						return nil
					}
					v4, v6 := firewall.Aliases.Entries(c, name)
					var out []string
					for _, r := range append(v4, v6...) {
						for _, p := range sshd.RangePrefixes(r.First, r.Last) {
							out = append(out, p.String())
						}
					}
					return out
				})
				if err != nil {
					return nil, err
				}
				subs = append(subs, webSub)
			}
			trig, err := triggers(ctx, root, &engine, ad, haStandby(haRole), log)
			if err != nil {
				return nil, err
			}
			subs = append(subs, trig)
			dhcpSecrets = secrets
			rt, wanSubs, err := newWAN(root, reg, wo, secrets, set.Kernel, log)
			if err != nil {
				return nil, err
			}
			wanRT = rt
			for _, w := range wanSubs {
				if p, ok := w.(interface{ PeerLinkLocals() map[string]string }); ok {
					pppPeers = p
				}
				if p, ok := w.(interface{ HeldAddresses() map[netip.Addr]string }); ok {
					pppHeld = p.HeldAddresses
				}
			}
			subs = append(subs, wanSubs...)
			// Shaping, whose IFBs are its own, as a PPP client's interface is the client's.
			shaping := qos.New(qos.Options{Log: log, Checks: set.Kernel.CheckStates})
			subs = append(subs, shaping)
			pppOwns := set.Kernel.OwnedElsewhere
			set.Kernel.OwnedElsewhere = func(n string) bool { return shaping.Owns(n) || pppOwns != nil && pppOwns(n) }
			if lo.sshd.ConfigFile != "" {
				// allowed-from by alias: what the firewall's alias holds, for sshd's Match.
				lo.sshd.AliasPrefixes = func(c *schema.Config, name string) []string {
					if firewall == nil {
						return nil
					}
					v4, v6 := firewall.Aliases.Entries(c, name)
					var out []string
					for _, r := range append(v4, v6...) {
						for _, p := range sshd.RangePrefixes(r.First, r.Last) {
							out = append(out, p.String())
						}
					}
					return out
				}
				subs = append(subs, sshd.New(lo.sshd))
			}
			if !dho.off {
				if dhcpSrv, dhcpRelay, err = newDHCPServer(root, dho, log, wanRT); err != nil {
					return nil, err
				}
				subs = append(subs, dhcpSrv, dhcpRelay)
			}
			if lo.dns.Dir != "" {
				lo.dns.Secrets = secrets
				lo.dns.Log = log
				if dhcpSrv != nil {
					lo.dns.Leases = dhcpSrv.Leases
					lo.dns.LeasesGen = dhcpSrv.LeasesGen
				}
				dnsSub = dnsrecon.New(lo.dns)
				if dhcpSrv != nil {
					// Names follow leases at once, and the DHCP side shows them (A-421).
					dhcpSrv.SetNames(dnsSub, dnsSub.LeasesChanged)
				}
				subs = append(subs, dnsSub)
			} else {
				// /ip/dns then has no effect here, and its status says so rather than nothing (A-776).
				log.Warn("dns: no --dns-dir, so this core runs no resolver: /ip/dns has no effect")
				subs = append(subs, dnsrecon.NotRun{Why: "this core was started without --dns-dir"})
			}
			if noFirewall {
				// The containers start after the firewall, so a container never runs before its
				// zone's rules are live. With no firewall, as the tests' build can have it, they're
				// left out too, or the engine refuses a dependency on nothing and the core stops.
				kept := subs[:0]
				for _, s := range subs {
					if s != recon.Subsystem(ctSub) {
						kept = append(kept, s)
					}
				}
				ctSub = nil
				return kept, nil
			}
			f, fwSubs, err := newFirewall(root, fwo, secrets, kernel, log)
			if err != nil {
				return nil, err
			}
			firewall = f
			f.SetStale(wanRT.StalePrefixes)
			if haSub != nil {
				// The vrrp rows take adverts from the peer's own addresses once it's heard.
				f.SetHAPeer(haSub.PeerAddrs)
			}
			if dhcpSub != nil {
				dhcpSub.SetAliases(f.Aliases)
			}
			// Where it's listed doesn't matter: its Before says it goes ahead of what it filters.
			return append(subs, fwSubs...), nil
		},
		Watch: func(ctx context.Context, e *commit.Engine) {
			if wanRT != nil {
				go runWAN(ctx, e, wanRT)
			}
			engine.Store(e)
			if fwo.logging != nil {
				fwo.logging.SetEnv(e.ActionEnv(commit.Actor{User: "root", Via: "system"}))
			}
			if firewall != nil {
				go runFirewall(ctx, e, firewall)
			}
			if dnsSub != nil {
				// Blocklist feeds are fetched as they fall due (A-310).
				go dnsSub.Run(ctx, e.ActionEnv(commit.Actor{User: "root", Via: "system"}))
			}
			if dhcpSrv != nil {
				go runDHCPServer(ctx, e, dhcpSrv, dhcpRelay, firewall)
			}
			go disks.Run(ctx, func(cause string) { e.Reconcile(ctx, cause) })
			go clocks.Run(ctx)
			if chronySub != nil {
				go chronySub.Run(ctx, func(cause string) { e.Reconcile(ctx, cause) })
			}
			go pools.Run(ctx)
			go notifSub.Run(ctx)
			go snaps.Run(ctx)
			if snmpSub != nil {
				snmpSub.SetFeeds(snmpFeeds(ctx, e))
				go snmpSub.RunFeeds(ctx)
			}
			go healthSub.Run(ctx, func(cause string) { e.Reconcile(ctx, cause) })
			if haSub != nil {
				startReplica(ctx, root, reg, e, haSub, log, fwo.nft, dhcpSrv, keeper, updSub)
				go haSub.Run(ctx)
			}
			if birdSub != nil {
				go birdSub.Run(ctx, func(cause string) { e.Reconcile(ctx, cause) })
			}
			go certSub.Run(ctx, certPass(ctx, e.Reconcile))
			if ctSub != nil {
				// Containers' update-policy notify and auto, as their checks fall due.
				go ctSub.Run(ctx, e.ActionEnv(commit.Actor{User: "root", Via: "system"}), containerCommits{e})
			}
			go runBackups(ctx, e, bakSub)
			// Commits are held from the last config clone to the reboot, and an update on trial warns a
			// commit and refuses a reboot without force.
			e.SetUpdateHold(updSub.Hold)
			e.SetTrialGuards(updSub.TrialNote, updSub.RebootGuard)
			e.SetCommitWarnings(func(cfg *schema.Config) []schema.Problem {
				return append(platSub.CommitWarnings(cfg), disks.CommitWarnings(cfg)...)
			})
			go updSub.Run(ctx, e.ActionEnv(commit.Actor{User: "root", Via: "system", Perms: commit.AllPerms()}))
			if kernel != nil {
				go kernel.WatchIPhones(ctx)
			}
			if err := runWatcher(ctx, e, kernel, log, interval); err != nil && ctx.Err() == nil {
				log.Error("the state watcher stopped", "error", err)
			}
		},
	})
}

// runBackups makes the scheduled backups and the ones after commits (A-313), as the system.
// bootSteps is what shows the boot's steps on the consoles (A-845), or nil: with no file, or once the
// file says this boot's have been shown, as a core restarted later would write over whatever is on
// a console then.
func bootSteps(file string) commit.BootReporter {
	if file == "" {
		return nil
	}
	if _, end := bootsteps.Recorded(file); end {
		return nil
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return nil
	}
	return &bootsteps.Tracker{P: &bootsteps.Printer{Consoles: bootsteps.Consoles(string(cmdline)), StateFile: file},
		Forwarding: bootsteps.KernelForwarding("/proc")}
}

func runBackups(ctx context.Context, e *commit.Engine, s *backuprecon.Subsystem) {
	sub, stop := e.Subscribe()
	defer stop()
	commits := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-sub.C:
				if ev.Kind == "commit.applied" {
					select {
					case commits <- struct{}{}:
					default:
					}
				}
			}
		}
	}()
	s.Run(ctx, e.ActionEnv(commit.Actor{User: "root", Via: "system", Perms: commit.AllPerms()}), commits)
}

// mergeLayers puts dynamic layers together. Each subsystem owns its own rows and fields, so none
// overlaps another.
func mergeLayers(layers ...schema.Layer) schema.Layer {
	out := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
	for _, l := range layers {
		for k, fs := range l.Fields {
			if out.Fields[k] == nil {
				out.Fields[k] = map[string]schema.LayerValue{}
			}
			for n, v := range fs {
				out.Fields[k][n] = v
			}
		}
		for k, r := range l.Rows {
			out.Rows[k] = r
		}
		for k, o := range l.RowOwners {
			out.RowOwners[k] = o
		}
	}
	return out
}

// supportSources are the files a support bundle holds beyond the core's own: the kernel's account of the
// pool, the clock and the network on both families, the image's manifest, and the last seven days of
// logs without the connection log (which the bundle never holds).
func supportSources(ctx context.Context, chronySock string) []supportbundle.Source {
	run := supportbundle.ExecRunner(60 * time.Second)
	srcs := append(supportbundle.Commands(run, chronySock), supportbundle.Smart(run))
	srcs = append(srcs, supportbundle.Source{Name: "versions.txt", Fn: func(context.Context) ([]byte, error) {
		return os.ReadFile("/usr/share/flintwall/manifest")
	}})
	return append(srcs, supportbundle.LogFiles("/var/log", time.Now().Add(-7*24*time.Hour), 4<<20)...)
}

// auditForwarder sends audit entries to a logging action through logd: each entry is one message
// holding the whole entry as JSON, with its seq and hash as fields, so a collector can check the chain
// (A-1494). With no logd it is nil and nothing is forwarded.
func auditForwarder(socket string) func(context.Context, string, []store.AuditEntry) error {
	if socket == "" {
		return nil
	}
	c := logd.NewClient(socket)
	return func(ctx context.Context, action string, es []store.AuditEntry) error {
		out := make([]logd.Entry, 0, len(es))
		for _, e := range es {
			line, err := json.Marshal(e)
			if err != nil {
				return err
			}
			out = append(out, logd.Entry{Time: e.Time, Topic: "audit", Severity: logd.Info, Program: "flintwall-audit", Event: e.Event,
				Message: string(line), Fields: logd.Fields{{K: "seq", V: strconv.FormatInt(e.Seq, 10)}, {K: "hash", V: e.Hash}}})
		}
		return c.Forward(ctx, action, out, false)
	}
}

// loginHold is the hold on logins at the start of a version a keep-auth file waits for (A-1940): only
// a core that applies keep-auth files holds them.
func loginHold(lo loginOptions) string {
	if keepAuthFile(lo.update) == "" {
		return ""
	}
	return lo.loginHold
}

// keepAuthFile is where an activation's keep-auth=yes leaves the users and keys for an older version
// (A-1882): beside the update flow's state on the state dataset, which every version shares. A core
// with no fw-update, as a test daemon, keeps none.
func keepAuthFile(u updaterecon.Options) string {
	if u.FWUpdate == "" || u.Dir == "" {
		return ""
	}
	return filepath.Join(u.Dir, "keep-auth.json")
}
