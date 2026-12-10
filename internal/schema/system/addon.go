package system

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// Paths of the addon objects (M9).
const (
	AddonPath         = "/system/addon"
	AddonSettingsPath = "/system/addon/settings"
)

// sampled gives a string type the example the generated docs and tests use, where the pattern allows no "example".
func sampled(t schema.StringType, sample string) schema.StringType {
	t.Sample = sample
	return t
}

var (
	addonName   = schema.Matching(32, `^[a-z][a-z0-9-]{1,31}$`, "must be an addon's name: 2 to 32 lower-case letters, digits and dashes, starting with a letter")
	addonZone   = schema.Matching(16, `^[A-Za-z0-9_-]{1,16}$`, "must be a zone's name").Suggesting("/firewall/zone", "name")
	cpuMax      = schema.Matching(24, `^(max|[0-9]{1,9}) [0-9]{4,7}$`, `must be "<quota> <period>" in microseconds, such as 50000 100000, or "max 100000"`).WithSample("50000 100000")
	pkgFile     = schema.Matching(255, `^[A-Za-z0-9][A-Za-z0-9._-]{0,250}\.fwa$`, "must be a .fwa file's name in the upload directory").WithSample("flintwall-1.1.0.fwa")
	approveHash = sampled(schema.Matching(64, `^[0-9a-f]{64}$`, "must be the approval hash the first call showed"), strings.Repeat("a", 64))
	sha256Hex   = schema.Matching(64, `^[0-9a-f]{64}$`, "must be a SHA-256 as 64 lower-case hex digits").WithSample("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	addonCount  = schema.Int(0, 1<<40)
	restart     = schema.Restart
)

func ast(name, help string) schema.StatusField {
	// The addon's state field below is Watchable, so a trigger can act on a degraded addon.
	return schema.StatusField{Name: name, Type: schema.String(4096), Help: help}
}

// Addon is one installed addon's settings: whether it runs, its limits, its timers, and the zones
// it's granted. The row is the operator's; the package is installed by the install action, and a
// row for an addon that isn't installed is refused at commit (A-665).
var Addon = schema.Object{
	Path: AddonPath, Title: "Addons", Kind: schema.Collection, Key: "name",
	Help: "Addons: separate programs, each sandboxed under its own user, that manage parts of the box through the API within what the operator approved. Install with the install action, then add a row to run it.",
	Fields: []schema.Field{
		{Name: "name", Type: addonName, Required: true, Impact: live, Group: "General", Help: "The name of an installed addon. Adding a row with that name runs it."},
		{Name: "disabled", Type: schema.Bool, Default: true, Impact: live, Group: "General", Help: "Off until turned on: a disabled addon isn't running, its published rows are gone, and its claimed fields follow on-release."},
		{Name: "on-release", Type: schema.Enum("keep", "clear"), Default: "clear", Impact: live, Group: "General", Help: "What its claimed fields do while it's disabled: keep holds its last values, clear returns them to config. Published rows always go. Uninstalling clears both."},
		{Name: "outbound-zones", Type: schema.Set(addonZone, 64), Impact: live, Group: "Network", Help: "The zones it may reach, as its manifest's outbound ports. Its user is dropped everywhere else, the box's own services included, but for the resolver."},
		{Name: "outbound-interfaces", Type: schema.Set(schema.IfName, 64), Impact: live, Group: "Network", Help: "The interfaces what it sends may leave by, within its outbound-zones. Empty is any interface of those zones. Held by the firewall on every packet it sends off the box, whatever picked the interface: a route, a bound socket or a send's own choice. One need not exist yet: nothing leaves by it until it does."},
		{Name: "listen-zones", Type: schema.Set(addonZone, 64), Impact: live, Group: "Network", Help: "The zones that may reach the ports its manifest listens on. Never a zone tagged role=wan, for any addon."},

		{Name: "memory-max", Type: schema.Size(1<<20, 1<<40), Impact: restart, Group: "Limits", Help: "The most memory it may use. Above it the out-of-memory killer stops it. Empty is the manifest's, else 64M. Applies at its next restart."},
		{Name: "memory-high", Type: schema.Size(1<<20, 1<<40), Impact: restart, Group: "Limits", Help: "A soft memory limit: above it the addon is slowed and its memory reclaimed, before memory-max is reached. Empty is none."},
		{Name: "pids-max", Type: schema.Int(1, 4096), Impact: restart, Group: "Limits", Help: "The most processes and threads it may run together. Empty is the manifest's, else 64."},
		{Name: "cpu-weight", Type: schema.Int(1, 10000), Impact: restart, Group: "Limits", Help: "Its share of a busy CPU, against 100 for the rest. Empty is the manifest's, else 100."},
		{Name: "cpu-max", Type: cpuMax, Impact: restart, Group: "Limits", Help: "A hard CPU cap as quota and period in microseconds, such as 50000 100000 for half a CPU. Empty is none."},
		{Name: "io-weight", Type: schema.Int(1, 10000), Impact: restart, Group: "Limits", Help: "Its share of disk I/O against other work, 1 to 10000. Empty is the manifest's, else 100. A kernel without io.weight skips it, with a limit warning."},
		{Name: "nofile", Type: schema.Int(16, 65536), Impact: restart, Group: "Limits", Help: "The most files it may have open at once. Empty is the manifest's, else 1024. Core dumps are always off."},
		{Name: "tmp-size", Type: schema.Size(1<<20, 1<<32), Default: "16M", Impact: restart, Group: "Limits", Help: "The size of its private /tmp, held in memory."},
		{Name: "data-quota", Type: schema.Size(1<<20, 1<<44), Impact: live, Group: "Limits", Help: "The most space its data dataset may use. Empty is the manifest's, else 256M."},

		{Name: "start-timeout", Type: schema.Duration(time.Second, 10*time.Minute), Default: "30s", Impact: live, Group: "Supervisor", Help: "It must call ready within this of starting, or it's stopped and counted as an exit."},
		{Name: "settle-time", Type: schema.Duration(0, time.Hour), Default: "60s", Impact: live, Group: "Supervisor", Help: "After ready, it must run this long without exiting or reporting failure to be healthy. An upgrade that isn't healthy reverts."},
		{Name: "stop-timeout", Type: schema.Duration(time.Second, 5*time.Minute), Default: "10s", Impact: live, Group: "Supervisor", Help: "After SIGTERM, how long before every process in its cgroup is killed."},
		{Name: "backoff-max", Type: schema.Duration(time.Second, time.Hour), Default: "5m", Impact: live, Group: "Supervisor", Help: "Restarts wait from 1s, doubling to this. Ten minutes up resets it."},
		{Name: "crash-loop-exits", Type: schema.Int(2, 100), Default: 5, Impact: live, Group: "Supervisor", Help: "This many exits within crash-loop-window is crash-looping: an alarm, and restarts at backoff-max."},
		{Name: "crash-loop-window", Type: schema.Duration(time.Minute, 24*time.Hour), Default: "10m", Impact: live, Group: "Supervisor", Help: "The window crash-loop-exits is counted in."},

		{Name: "write-rate", Type: schema.Int(1, 10000).In("count/s"), Default: 20, Impact: live, Group: "API", Help: "Managed writes a second, as a token bucket. Over it is refused with 429, and counted in status."},
		{Name: "write-burst", Type: schema.Int(1, 100000).In("count"), Default: 100, Impact: live, Group: "API", Help: "The bucket's size."},
		{Name: "max-published", Type: schema.Int(0, 100000), Default: 1000, Impact: live, Group: "API", Help: "The most rows it may publish at once, across every path. Past it a publish is refused."},
		{Name: "validate-timeout", Type: schema.Duration(time.Second, time.Minute), Default: "5s", Impact: live, Group: "API", Help: "How long a commit touching its paths waits for its own checks. No answer refuses the commit, with the reason."},
	},
	Status: []schema.StatusField{
		ast("version", "The installed version."),
		ast("previous-version", "The version a revert returns to, if any."),
		ast("publisher", "The publisher named in the installed package."),
		ast("signer", "The key that signed it, or unsigned."),
		schema.StatusField{Name: "signer-state", Type: schema.StateWords("trusted=ok,key-removed=error,unsigned=off"), Help: "trusted, key-removed (keeps running, can't be upgraded) or unsigned."},
		schema.StatusField{Name: "state", Watchable: true, Type: schema.StateWords("stopped=off,starting=info,running=ok,degraded=warning,crash-looping=error,stopping=warning,failed=error,not-installed=off"), Help: "stopped, starting, running, degraded, crash-looping, stopping, failed or not-installed."},
		{Name: "uptime", Type: schema.Timespan("s"), Help: "How long it has run since its last start. Left out while it is not running."},
		{Name: "restarts", Type: schema.Counter("count"), Help: "Restarts after an exit."},
		ast("last-exit", "Why it last stopped, such as killed by the OOM killer at memory-max."),
		{Name: "uid", Type: schema.ID, Help: "The numeric user id it runs as, allocated from 3000 and kept for as long as the box lives."},
		{Name: "memory", Type: schema.Gauge("bytes"), Help: "Memory it uses now, in bytes."},
		{Name: "cpu-usage", Type: schema.Gauge("count"), Help: "Total CPU time it has used, in microseconds."},
		{Name: "pids", Type: schema.Gauge("count"), Help: "Processes and threads it runs now."},
		ast("capabilities", "The capabilities the operator approved at install, one per line."),
		ast("outbound", "What its firewall chain lets it send to, one line a zone: the interfaces it may leave by, and each listed one that isn't on the box now or is in none of its outbound-zones, by which nothing leaves."),
		ast("claims", "The fields it holds now, from its config rows."),
		{Name: "published", Type: schema.Gauge("count"), Help: "How many rows it has published now."},
		ast("last-write", "Its last managed write, from the audit log."),
		{Name: "writes-refused", Type: schema.Counter("count"), Help: "Managed writes refused by write-rate since it started."},
		schema.StatusField{Name: "reported-status", Type: schema.FromNetwork(schema.String(4096)), Help: "What it last said of itself."},
		ast("limit-warnings", "A limit its last start couldn't apply as set, such as io-weight on a kernel with no io.weight. The start goes on: memory, pids and cpu are never skipped."),
		{Name: "data-used", Type: schema.Gauge("bytes"), Help: "Bytes used by its data dataset."},
		{Name: "quota", Type: schema.Gauge("bytes"), Help: "The quota of its data dataset, in bytes."},
	},
	Actions: []schema.Action{
		{Name: "upload", Also: []schema.Need{{Perm: "addon"}}, Scope: schema.ScopeObject, Upload: true, Help: "Puts a package on the box in chunks, for install or upgrade to name. Offset 0 starts the file; each later chunk's offset is where the file now ends, and a wrong one is refused with the size held, so a client carries on from there. The package is refused on its first bytes if it isn't one, and once its index and signature are in if no key this box trusts signed it (unless allow-unsigned is on). done=yes closes it. Over SSH, upload file=<name> with no data reads standard input and sends the chunks itself.", Args: []schema.Field{
			{Name: "file", Type: pkgFile, Required: true, Help: "The package's name on the box, ending in .fwa."},
			{Name: "offset", Type: schema.Int(0, 1<<30), Default: 0, Help: "Where this chunk starts in the file."},
			{Name: "data", Type: schema.String(12 << 20), Help: "The chunk, as base64, at most 8 MiB before encoding."},
			{Name: "done", Type: schema.Bool, Default: false, Help: "This is the last chunk: close the file."},
			{Name: "sha256", Type: sha256Hex, Help: "With done, the whole file's SHA-256 in hex: a file that doesn't match is deleted."},
		}},
		{Name: "remove-upload", Also: []schema.Need{{Perm: "addon"}}, Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Deletes an uploaded package, and any partial upload of the same name.", Args: []schema.Field{
			{Name: "file", Type: pkgFile, Required: true, Help: "The package's name on the box."},
		}},
		{Name: "install", Run: schema.RunJob, Also: []schema.Need{{Perm: "addon"}}, Scope: schema.ScopeObject, Primary: true, Help: "Checks a package, and shows what it asks for. Called again with approve= set to the hash shown, installs it. Doesn't start it.", Args: []schema.Field{
			{Name: "file", Type: pkgFile, Required: true, Help: "The package, uploaded to the box."},
			{Name: "approve", Type: approveHash, Help: "The hash the first call showed, approving exactly that list."},
			{Name: "replace-data", Type: schema.Bool, Help: "Agree to destroy data kept from an addon of this name by a different publisher or signer. Without it such an install is refused; the first call's warning says when it applies."},
			{Name: "accept-key-change", Type: schema.Bool, Help: "Agree that the same publisher's package is signed by a different key than the one the kept data was installed under (a key rotation). The data is kept. Without it such an approved install is refused, naming both key fingerprints; the first call's warning and key-change show them, so check the new key with the publisher first."},
		}},
		{Name: "upgrade", Run: schema.RunJob, Also: []schema.Need{{Perm: "addon"}}, Scope: schema.ScopeObject, Help: "Installs a new version beside the old, keeping data. Asking for more needs approval of what's added. Reverts if it isn't healthy.", Args: []schema.Field{
			{Name: "file", Type: pkgFile, Required: true, Help: "The new package, uploaded to the box."},
			{Name: "approve", Type: approveHash, Help: "The hash the first call showed, if it asked for more."},
			{Name: "allow-downgrade", Type: schema.Bool, Help: "Allow installing an older version than the one installed."},
		}},
		{Name: "revert", Run: schema.RunJob, Also: []schema.Need{{Perm: "addon"}}, Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Returns to the previous version, with its data as it was before the upgrade, and its signer. Code that asks for more than the running version does, or is signed by another key, is shown first and needs approve= as an upgrade does; one that reaches the box's accounts needs root or a user in the full group.", Args: []schema.Field{
			{Name: "approve", Type: approveHash, Help: "The hash the first call showed, if the previous version asks for more or has another signer."},
		}},
		{Name: "uninstall", Run: schema.RunJob, Also: []schema.Need{{Perm: "addon"}}, Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Removes it, clearing every managed value and published row it has. Refused while its config exists, so it's run on /system/addon with name=, once the row is gone. It also removes an addon that is set aside because its record could not be read; its data is kept for the publisher and key its record named, if it still names them.", Args: []schema.Field{
			{Name: "name", Type: addonName, Required: true, Help: "The name of the addon to remove."},
			{Name: "purge", Type: schema.Bool, Help: "Destroy its data too."},
		}},
		{Name: "restart", Also: []schema.Need{{Perm: "addon"}}, Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Stop it and start it again at once."},
		{Name: "clear-managed", Also: []schema.Need{{Perm: "addon"}}, Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Clears every value it has set and row it has published, now."},
		{Name: "logs", Shows: schema.ShowsTable, ShowsKey: "lines", Columns: []string{"time", "severity", "topic", "object", "event", "message", "fields"}, Needs: "read", Also: []schema.Need{{Perm: "read", Path: "/log"}}, ReadOnly: true, Scope: schema.ScopeRow, Help: "Its log: stdout, stderr and what it sends through the API, in the addon topic as object addon:<name>, the newest lines, or those after an id, to follow it.", Args: []schema.Field{
			{Name: "lines", Type: schema.Int(1, 1000), Help: "How many, the newest: 100 unless set."},
			{Name: "after", Type: schema.String(32), Help: "Only lines after this id, the last one a call gave."},
		}},
	},
}

// AddonSettings is box-wide addon policy.
var AddonSettings = schema.Object{
	Path: AddonSettingsPath, Title: "Addon settings", Kind: schema.Singleton,
	Help: "Which keys may sign addons, and whether unsigned ones may be installed.",
	Fields: []schema.Field{
		{Name: "allow-unsigned", Type: schema.Bool, Default: false, Impact: live, Group: "Trust", Guard: schema.GuardAddon, Help: "Install packages with no signature, or one from a key that isn't trusted. Shows a permanent warning, and each install is in the audit log. Changing it needs the addon permission."},
		{Name: "trusted-keys", Type: schema.Set(schema.Matching(160, `^[a-z][a-z0-9-]{1,31}(,[a-z][a-z0-9-]{1,31}){0,7}:[A-Za-z0-9+/=]{56}$`, "must be <publisher>[,<publisher>]:<minisign public key>").WithSample("example-publisher:RWQBAQEBAQEBAQICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC"), 32),
			Impact: live, Group: "Trust", Guard: schema.GuardAddon, Help: "The operator's own keys, each with the publishers it may sign for. The image's project key is always trusted, and only it signs for flintwall. Removing a key leaves its addons running, with a warning, and stops their upgrades. Changing them needs the addon permission."},
	},
	Status: []schema.StatusField{
		{Name: "uploaded", Type: schema.List(schema.String(512), 0), Help: "The packages uploaded to the box, with their sizes and times, and each upload in progress."},
	},
}

// AddonLint is W-ADDON-1 (audit: "Spoofed sources"): a zone in a running addon's listen-zones
// whose rpf is off. An addon serving a zone, such as port-mapping, trusts a request's source
// address, as RFC 6887 18 says a PCP server does, so without the firewall's source check on the
// zone's interfaces one host can make or delete another's mappings with its address.
func AddonLint(c *schema.LintCheck) {
	// E-ADDON-13 (A-5121): a trusted-keys entry that can't be read trusts nothing, so it is refused,
	// not dropped. The position is its place in the list as shown.
	for _, r := range c.Config.Rows(AddonSettingsPath) {
		for i, k := range r.Get("trusted-keys").Items() {
			if _, err := pkg.ParseOperatorKey(k.Str()); err != nil {
				c.Error(schema.Problem{Code: "E-ADDON-13", Path: AddonSettingsPath, ID: r.ID, Field: "trusted-keys", Rule: "unreadable-key",
					Message: fmt.Sprintf("trusted-keys entry %d can't be used: %v. Correct it or remove it", i+1, err)})
			}
		}
	}
	rpf := map[string]string{}
	for _, z := range c.Config.Rows("/firewall/zone") {
		v := z.Get("rpf").Str()
		if v == "" {
			v = "no"
		}
		rpf[z.Get("name").Str()] = v
	}
	zoneIfs := map[string][]string{}
	for _, z := range c.Config.Rows("/firewall/zone") {
		for _, it := range z.Get("interfaces").Items() {
			zoneIfs[z.Get("name").Str()] = append(zoneIfs[z.Get("name").Str()], it.Str())
		}
	}
	for _, r := range c.Config.Rows(AddonPath) {
		if d := r.Get("disabled"); d.IsZero() || d.Bool() {
			continue
		}
		// W-ADDON-2 (A-781): a listed interface in none of its outbound zones lets nothing out, as
		// the chain only lets it out to those zones.
		for _, it := range r.Get("outbound-interfaces").Items() {
			in := false
			for _, z := range r.Get("outbound-zones").Items() {
				in = in || slices.Contains(zoneIfs[z.Str()], it.Str())
			}
			if !in {
				c.Warn(schema.Problem{Code: "W-ADDON-2", Path: AddonPath, ID: r.ID, Field: "outbound-interfaces", Rule: "outside-zones",
					Message: "addon " + r.Get("name").Str() + " lists interface " + it.Str() + ", which is in none of its outbound-zones, so nothing it sends leaves by it. Put it in a zone it's granted, or grant that zone"})
			}
		}
		for _, it := range r.Get("listen-zones").Items() {
			z := it.Str()
			if v, ok := rpf[z]; ok && v == "no" {
				c.Warn(schema.Problem{Code: "W-ADDON-1", Path: AddonPath, ID: r.ID, Field: "listen-zones", Rule: "source-check",
					Message: "addon " + r.Get("name").Str() + " serves zone " + z + ", whose rpf is no: unless a rule of yours checks sources there, a host can send with another's address, and an addon that trusts a request's source, as port-mapping does, acts for the wrong device. Set rpf=strict or loose on " + z})
			}
		}
	}
}

// WANInterfaces are the interfaces that look like a WAN's in config (A-720): a DHCP or
// DHCPv6 client's, a PPPoE or L2TP client's (its own name, and the interface it runs over), and the
// one each default route of the main table leaves by: its gateway's interface, named or found by
// the gateway's connected prefix. A zone holding one and not tagged is W-FW-62.
func WANInterfaces(c *schema.Config) map[string]string {
	out := map[string]string{}
	for _, p := range []struct{ path, what string }{{"/ip/dhcp-client", "a DHCP client"}, {"/ipv6/dhcp-client", "a DHCPv6 client"}} {
		for _, r := range c.Rows(p.path) {
			if !r.Get("disabled").Bool() && r.Get("interface").Str() != "" {
				out[r.Get("interface").Str()] = p.what
			}
		}
	}
	for _, p := range []struct {
		path, what string
		fields     []string
	}{{"/interface/pppoe-client", "a PPPoE client", []string{"name", "interface"}}, {"/interface/l2tp-client", "an L2TP client", []string{"name", "underlay-interface"}}} {
		for _, r := range c.Rows(p.path) {
			if r.Get("disabled").Bool() {
				continue
			}
			for _, f := range p.fields {
				if n := r.Get(f).Str(); n != "" {
					out[n] = p.what
				}
			}
		}
	}
	for _, r := range ipfam.Routes(c) {
		if r.Get("disabled").Bool() {
			continue
		}
		if t := r.Get("routing-table").Str(); t != "" && t != "main" {
			continue
		}
		if d := r.Get("dst-address").Str(); d != "0.0.0.0/0" && d != "::/0" {
			continue
		}
		// A gateway is an address, an interface or address%interface.
		for _, g := range r.Get("gateway").Items() {
			if dev := routing.InterfaceOf(c, g.Str()); dev != "" {
				out[dev] = "the default route"
			}
		}
	}
	return out
}

// AddonWANLint is E-ADDON-1 (audit: "Listen only inside", A-720): an addon's listen-zones naming a
// zone tagged role=wan, which would open what it serves, such as port mappings, to the internet. Any
// number of zones may be WANs. And W-FW-62: a zone that looks like a WAN, as WANInterfaces says, and
// has its role left at the default, internal, so this check and anything else keyed on the role
// can't see it (A-720). Any role set on the zone, internal included, says what it is and silences it.
func AddonWANLint(c *schema.LintCheck) {
	role := map[string]string{}
	for _, z := range c.Config.Rows("/firewall/zone") {
		role[z.Get("name").Str()] = z.Get("role").Str()
	}
	for _, r := range c.Config.Rows(AddonPath) {
		for _, it := range r.Get("listen-zones").Items() {
			if role[it.Str()] == "wan" {
				c.Error(schema.Problem{Code: "E-ADDON-1", Path: AddonPath, ID: r.ID, Field: "listen-zones", Rule: "wan",
					Message: "zone " + it.Str() + " is a WAN (role=wan): addon " + r.Get("name").Str() + " would serve the internet. Grant it the inside zones alone"})
			}
		}
	}
	wan := WANInterfaces(c.Config)
	for _, z := range c.Config.Rows("/firewall/zone") {
		if z.Get("role").Str() != "" {
			continue
		}
		for _, it := range z.Get("interfaces").Items() {
			if why, ok := wan[it.Str()]; ok {
				c.Warn(schema.Problem{Code: "W-FW-62", Path: "/firewall/zone", ID: z.ID, Field: "role", Rule: "untagged-wan",
					Message: "zone " + z.Get("name").Str() + " looks like a WAN but its role is left at the default, internal: " + it.Str() + " has " + why + ". Set role=wan, so no addon listens on it, it gets the per-source limits and LLDP stays off; or set role=internal, management or vpn to say what it is"})
				break
			}
		}
	}
}
