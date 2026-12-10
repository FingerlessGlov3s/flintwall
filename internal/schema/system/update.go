package system

import (
	"net/url"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// The update flow's paths (settings/platform.md, A-601, update-flow-design.md).
const (
	UpdatePath        = "/system/update"
	UpdateBEPath      = "/system/update/boot-environment"
	UpdateHistoryPath = "/system/update/history"
)

var (
	updStr  = schema.String(4096)
	updList = schema.List(schema.String(1024), 0)
	updInt  = schema.Int(0, 1<<40)
	// updVersion is a release's version, as its manifest writes it.
	updVersion = sample(schema.Matching(48, `^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?$`, "must be a version such as 1.2.3"), "1.2.3")
	// updVia is one item of download-via: table:<name> (a routing table), or an interface name.
	updVia = sample(schema.Matching(80, `^(table:[A-Za-z0-9][A-Za-z0-9._-]{0,63}|[A-Za-z0-9][A-Za-z0-9._@-]{0,14})$`, "must be an interface name such as wan1, or table:<name> for a routing table"), "wan1")
)

// updSource is a release source's base URL: the index is <source>/index.json. It carries no
// credentials: they would sit in the config and in the process list.
var updSource = sample(schema.Canonical(512, func(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return "", errString("must be an https:// or http:// URL, with the host")
	}
	if u.User != nil {
		return "", errString("must not carry a user name or password: the URL is shown and passed in clear")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errString("must not have a query or a fragment: the index is <source>/index.json")
	}
	return u.String(), nil
}), "https://updates.example.net/flintwall")

// updProxy is an HTTP proxy for CONNECT. Its password is proxy-password, never in the URL.
var updProxy = sample(schema.Canonical(512, func(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errString("must be an http:// URL, with the host")
	}
	if _, has := u.User.Password(); has {
		return "", errString("must not carry a password: write it in proxy-password")
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return "", errString("must be scheme://[user@]host[:port], with nothing after the host")
	}
	return u.String(), nil
}), "http://proxy.example.net:3128")

// UpdateSourceType is the type of one release source, for the image's own list to be read by.
var UpdateSourceType schema.Type = updSource

func ust(name, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: updStr, Help: help}
}

// UpdateUnbuilt are the settings whose effect is not built yet, each with what builds it. One is
// refused at any value (E-UPDATE-UNBUILT), so a setting is never accepted and ignored. None now:
// download-via, the last, is built with the download.
var UpdateUnbuilt = map[string]string{}

// Update is /system/update: the release check, the settings the install and the trial follow, and
// the state of an update (settings/platform.md).
var Update = schema.Object{
	Path: UpdatePath, Title: "Update", Kind: schema.Singleton,
	Help: "Updates notify only: nothing installs without an operator. The box's work is fw-update, which the core runs for the check, and whose trial service runs the health check after a reboot. The release index is checked every check-interval, from a per-box offset.",
	Fields: []schema.Field{
		{Name: "channel", Type: schema.Enum("stable", "testing", "none"), Default: "testing", Impact: live, Group: "Check",
			Help: "Which releases are offered. testing until public releases. Moving from testing to stable never offers a downgrade. off runs no check and shows a standing info alarm."},
		{Name: "source", Type: schema.Set(updSource, 8), Impact: live, Group: "Check",
			Help: "Where the release index is: <source>/index.json with index.json.minisig, tried in order, the newest valid index from any winning. Empty uses the image's own list (/usr/share/flintwall/update/sources), which is empty until public releases; with none, no check runs and update-no-source is raised at once. http:// is allowed with a warning: signatures give integrity, TLS only privacy."},
		{Name: "source-ca", Type: schema.Ref("/system/certificate"), Impact: live, Group: "Check",
			Help: "A CA a private mirror's certificate must chain to, beside the image's bundle. Unset is the bundle alone."},
		{Name: "proxy", Type: updProxy, Impact: live, Group: "Check", Help: "An HTTP proxy for the updater's traffic, used with CONNECT, as http://[user@]host[:port], with no password in it. Its password is proxy-password."},
		{Name: "proxy-password", Type: schema.Secret, Impact: live, Group: "Check", Help: "Write-only. Passed to fw-update in a file, never as an argument."},
		{Name: "check-interval", Type: schema.Duration(time.Hour, 30*24*time.Hour), Default: "1d", Impact: live, Group: "Check",
			Help: "Time between checks. Each box checks at the same point in its interval, picked at random once and kept, so boxes don't fetch on the hour together. The fetch carries one fixed User-Agent and the whole index."},
		{Name: "check-stale", Type: schema.Duration(24*time.Hour, 90*24*time.Hour), Default: "7d", Impact: live, Group: "Check",
			Help: "An alarm after this long without a successful check, unless channel is none. An expired index is not a success."},
		{Name: "security-overdue", Type: schema.Duration(24*time.Hour, 90*24*time.Hour), Default: "14d", Impact: live, Group: "Check",
			Help: "How long a security release may stay uninstalled. It raises a warning at once, an error after this long and a critical alarm after 30 days."},
		{Name: "skip", Type: schema.Or(updVersion, "none"), Impact: live, Group: "Check",
			Help: "A release version not to offer, until a newer one comes. A security release still raises its alarm."},
		{Name: "hold-below", Type: schema.Or(updVersion, "none"), Impact: live, Group: "Check",
			Help: "Do not offer this version or any newer. A security release still raises its alarm."},

		{Name: "download-rate", Type: schema.Or(schema.Rate(1000, 100_000_000_000), "unlimited"), Impact: live, Group: "Download",
			Help: "For a slow or metered WAN, bits per second such as 8M. Unset is unlimited. The download's traffic is marked CS1."},
		{Name: "download-via", Type: schema.Set(updVia, 16), Impact: live, Group: "Download",
			Help: "Interfaces (wan1) or routing tables (table:backup) the updater's traffic may use, the index check included. Empty is any route. A table limits the updater's route lookups to the listed tables and never falls through to main; an interface drops what would leave by another, so a route that moves mid-download ends the connection. A download waits, in waiting-route, while the kernel's answer for the updater is a route not allowed. The name lookup for a source is the box's resolver, not the updater's, and may leave by any WAN."},
		{Name: "backup-before", Type: schema.Set(schema.Ref(BackupTargetPath), 16), Impact: live, Group: "Install",
			Help: "The /system/backup targets a backup is pushed to before an update is armed. Unset is every enabled target. A failed push stops the update unless install is given ack=no-backup."},
		{Name: "reboot-delay", Type: schema.Duration(0, 10*time.Minute), Default: "30s", Impact: live, Group: "Install",
			Help: "How long the box waits, after warning every logged-in session, before it reboots to install, when install is started by hand. cancel stops it. 0 reboots at once."},

		{Name: "health-strictness", Type: schema.Enum("core", "full"), Default: "full", Impact: live, Group: "Trial",
			Help: "How strict the post-reboot health check is. full runs every check. core runs only the first five core checks. The operator's health-checks count under both."},
		{Name: "health-grace", Type: schema.Duration(30*time.Second, 30*time.Minute), Default: "180s", Impact: live, Group: "Trial",
			Help: "How long WAN sessions, leases, prefixes and tunnels that were up before the reboot have to come back."},
		{Name: "health-timeout", Type: schema.Duration(60*time.Second, time.Hour), Default: "300s", Impact: live, Group: "Trial",
			Help: "How long, from the start of the health check after the reboot, the core checks and your health-checks have to pass. One still not passing then fails the trial, and the box reboots to the old version; a check that waiting can't put right fails it at once. At least health-grace."},
		{Name: "health-checks", Type: schema.Set(schema.Ref("/routing/check"), 32), Impact: live, Group: "Trial",
			Help: "Your own /routing/check rows that must read up after the reboot, beside the automatic checks, whatever health-strictness says. One that isn't up, or doesn't exist, within health-timeout of the health check starting fails the trial, and the box reboots to the old version. The list is the one set when the update is armed."},
		{Name: "health-include-addons", Type: schema.Bool, Default: false, Impact: live, Group: "Trial",
			Help: "Count addons in the health check: one that was running before the reboot has to be running after it, or the update reverts. Off lists addons only."},
		{Name: "trial-watchdog", Type: schema.Duration(60*time.Second, 600*time.Second), Default: "120s", Impact: live, Group: "Trial",
			Help: "How long the hardware watchdog allows the trial to run without being fed before it resets the box and reverts to the old version. The value the driver really sets is read back and shown."},
		{Name: "confirm", Type: schema.Enum("auto", "manual"), Default: "auto", Impact: live, Group: "Trial",
			Help: "How a version on trial is kept. auto keeps it as soon as every check that counts passes, health-strictness saying which count. manual stays on trial until the keep action, still feeding the watchdog, so a hang still reverts. An encrypted root forces manual, as its reboot may stop at the unlock prompt: arming says so, and the update's record and history show it."},
		{Name: "manual-confirm-timeout", Type: schema.Duration(time.Minute, 24*time.Hour), Default: "15m", Impact: live, Group: "Trial",
			Help: "With confirm=manual: the trial reverts to the old version once every check that counts under health-strictness has passed for this long with no keep. A counted check that fails again starts it over, and a check that doesn't count is shown and never holds it."},
		{Name: "keep-versions", Type: schema.Int(1, 10), Default: 3, Impact: live, Group: "Trial",
			Help: "How many previous versions are kept after an update is committed. Older ones are removed, except the running one, the default, pinned ones, and ones prepared or on trial. The newest by install time are kept."},
	},
	Status: []schema.StatusField{
		ust("running-version", "The version of the running image, from its manifest."),
		ust("alpine-branch", "The Alpine branch the image is built on."),
		ust("kernel", "The running kernel, from the manifest."),
		ust("zfs", "The ZFS version the image carries."),
		schema.StatusField{Name: "state", Type: schema.StateWords("idle=ok,checking=info,downloading=info,waiting-route=warning,preflight=info,preparing=info,prepared=info,scheduled=info,armed=info,rebooting=info,on-trial=info,unconfirmed=warning,committed=ok,reverted=warning,failed=error,unknown=unknown,unavailable=off").Detailed(), Help: "unknown (fw-update could not be read, with why), unavailable (this build has no update tool), idle, checking, downloading, waiting-route (with the kernel's answer), preflight, preparing, prepared, scheduled, armed, rebooting, on-trial, unconfirmed (the default with no trial behind it: keep or revert it), committed, reverted or failed with the reason."},
		ust("progress", "While a release downloads: bytes done and total, the rate, the time left and the source. Empty otherwise."),
		ust("download-via", "What download-via allows, and the kernel's last answer for the updater's traffic on each family, as it gave it."),
		{Name: "available", Type: updList, Help: "Each release newer than this one: version, severity, advisories, Alpine branch, size, and available, skipped, held or step-first with the stepping-stone, then its release notes on the lines after (fetched within the size the signed index states and checked against its hash), or why they could not be shown. Empty when the newest index is expired."},
		ust("index", "The kept index: its version, when it was issued and when it expires, whether it is expired by this clock, and where it came from. An expired index offers nothing."),
		schema.StatusField{Name: "last-check", Type: schema.Time, Help: "When the last check ran, UTC."},
		ust("result", "ok, or the error code and message of the last check."),
		ust("next-check", "When the next scheduled check runs, UTC, from the box's kept offset. Empty when no check is scheduled."),
		ust("scheduled", "An install waiting for its time: when (UTC), the file, and who asked. Empty when none."),
		schema.StatusField{Name: "reboot-at", Type: schema.Time, Help: "When the box reboots to install, UTC, while the reboot-delay counts down. Empty otherwise."},
		{Name: "preflight", Type: updList, Help: "The last preflight: what check=yes or the last install found, a line a check with the value read and what it needs, and the refusal if there was one. Each daemon the new version runs has a line of its own, daemon and its name, from its own check of this box's config as the new version would write it: not in use for one the config does not run."},
		ust("security-floor", "The oldest version this box will install or activate. It rises with security releases and never goes back."),
		{Name: "below-floor", Type: updList, Help: "Each install, check or activation that was refused or flagged for being below the security floor."},
		{Name: "trusted-keys", Type: updList, Help: "Each key an update may be signed by: its id, where it came from (project or operator), what it may sign (releases or the index) and for which channels."},
		ust("board-self-test", "The result of the board self-test: whether the firmware honours BootNext (a one-off boot choice), and whether each watchdog timer really resets the box."),
		ust("watchdog", "The watchdog timer that passed the self-test, which the trial uses."),
		ust("trial", "The trial's stages reached and its checks, while one is armed or running."),
		{Name: "staged-files", Type: updList, Help: "Each file in staging: its size, where it came from (upload, a USB volume or the index), and the version its signed header says if it was checked on the way in. An upload in progress shows how far it has got."},
		ust("alpine-eol", "When the running image's Alpine branch stops being supported."),
		ust("downtime", "How long forwarding was down on the last update: from the reboot until the box forwarded again."),
	},
	Actions: []schema.Action{
		{Name: "check", Needs: "read", Scope: schema.ScopeObject, Help: "Fetch the release index now, ignoring check-interval, and update available.", Args: []schema.Field{
			{Name: "file", Type: schema.String(255), Help: "Read the staged index instead of fetching one (an offline box): index.json, with index.json.minisig beside it, both put on the box with upload or from a USB volume. It is verified like a fetched one: signed by an index key, never older than the last kept, and refused when expired."}}},
		{Name: "verify", Needs: "read", Also: []schema.Need{{Perm: "update", When: "deep"}}, Scope: schema.ScopeObject, Help: "Check a staged release file as an install would (signature, manifest, preflight), changing nothing.", Args: []schema.Field{
			{Name: "file", Type: schema.String(255), Help: "The name of a staged release file to check. Without one, nothing is checked unless deep is set."},
			{Name: "deep", Type: schema.Bool, Default: false, Help: "Compare the running version's files with the file list of the release it came from, and list each difference. A version installed without a kept list is compared with the image's snapshot instead. Hashing every file takes up to half an hour of the box's disk, so it needs the update permission; without deep, read is enough."}}},
		{Name: "install", Run: schema.RunJob, Needs: "update", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Install a staged release file: verify it, run preflight, prepare a boot environment, arm the trial, count down reboot-delay and reboot. Nothing installs without this action.", Args: []schema.Field{
			{Name: "file", Type: schema.String(255), Help: "A staged release file's name, or usb:<device>/<name> for a file on a USB volume (scan-usb lists them), which is copied to staging first. Without one, whatever is prepared (or scheduled) is armed now."},
			{Name: "version", Type: updVersion, Help: "A version the last check offers as available, downloaded first as the updater's own user, then installed as a staged file is. The file must be the one the index named: its size and SHA-256, and the version and channel its signed manifest states."},
			{Name: "check", Type: schema.Bool, Default: false, Help: "Everything up to the reboot, then discard it. The preflight report is kept in status."},
			{Name: "prepare", Type: schema.Bool, Default: false, Help: "Stop once the boot environment is prepared, for a later install with no file."},
			{Name: "at", Type: schema.String(64), Help: "Arm and reboot at a time: an RFC 3339 UTC time such as 2026-12-01T03:00:00Z, or a duration from now such as 6h, at most 30 days away. The file is prepared now."},
			{Name: "ack", Type: schema.Set(schema.Matching(64, `^[a-z][a-z0-9-]*$`, "must be an acknowledgement's name"), 16), Help: "Acknowledgements for warnings preflight raised, each named by the warning. no-backup goes ahead although backup-before could not push."}}},
		{Name: "upload", Needs: "update", Scope: schema.ScopeObject, Upload: true, Help: "Put a file on the box in chunks: a release (.fwi), or index.json and index.json.minisig for check file=, with a release notes file (.notes) for each release the index names beside them, so the check shows its notes. Offset 0 starts the file; each later chunk's offset is where the file now ends, and a wrong one is refused with the size held, so a client carries on from there. A release is refused on its first bytes if it is not one, and when its header is whole if no key this box trusts signed it. done=yes closes it and checks it whole. Over SSH, upload name=<file> with no data reads standard input and sends the chunks itself.", Args: []schema.Field{
			{Name: "name", Type: schema.String(255), Required: true, Help: "The file's name: a release ending in .fwi, a release notes file ending in .notes (up to 64 KiB, named as the index names it), index.json or index.json.minisig."},
			{Name: "offset", Type: schema.Int(0, 1<<30), Default: 0, Help: "Where this chunk starts in the file."},
			{Name: "data", Type: schema.String(12 << 20), Help: "The chunk, as base64, at most 8 MiB before encoding."},
			{Name: "done", Type: schema.Bool, Default: false, Help: "This is the last chunk: close the file and check it whole."}}},
		{Name: "scan-usb", Shows: schema.ShowsLines, ShowsKey: "volumes", Needs: "update", Scope: schema.ScopeObject, Help: "List the release files and indexes on USB volumes. Each volume with a FAT or ISO 9660 filesystem is mounted read only, with no execution, listed, and unmounted. A FAT stick is always read. A disc (ISO 9660) is read only when its driver was loaded at boot, which needs preload-modules=all in /system/settings, because the kernel is sealed once the box is up."},
		{Name: "remove-staged", Needs: "update", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Delete a staged release file, and any partial upload of the same name. A file an update in progress is using is refused.", Args: []schema.Field{
			{Name: "name", Type: schema.String(255), Required: true, Help: "The staged file's name."}}},
		{Name: "self-test", Run: schema.RunJob, Needs: "update", Scope: schema.ScopeObject, Help: "The board self-test: prove that this firmware honours BootNext, then that each watchdog timer the board might have really resets it. It reboots the box once for the first and again for each timer that resets it, and waits about 50 seconds on each timer that does not, so the box is out of service for minutes. The result is board-self-test in the status, and a timer that reset the box is recorded for the boot to use. Only on an idle box.", Args: []schema.Field{
			{Name: "confirm", Type: schema.Bool, Default: false, Help: "yes: the box reboots, more than once."},
			{Name: "accept", Type: schema.Matching(64, `^[a-z0-9_]+$`, "must be a watchdog driver's name such as it87_wdt"), Help: "Instead of starting a self-test: accept this timer as the board's watchdog. For a timer that resets the board but reports no reset flag, so no self-test can prove it. Allowed only after two self-tests in a row saw the box restart in time with this timer armed, on a boot it counts as unclean. It does not reboot the box, is written to the audit trail first, and is recorded for the board as a proved timer is, shown in board-self-test as accepted."}}},
		{Name: "cancel", Needs: "update", Scope: schema.ScopeObject, Help: "Stop an install before the reboot, including its reboot-delay countdown, and discard what was prepared. Does nothing once the box has rebooted."},
		{Name: "keep", Needs: "update", Scope: schema.ScopeObject, Help: "End the trial now and keep the new version. Only while it is on trial."},
		{Name: "revert", Needs: "update", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "End the trial now and go back to the version before it. Only while it is on trial, or the new version is the default with no trial behind it. In that second case the version before it holds the config it had then, so every commit made since is lost and its users, passwords and keys come back as they were: preview=yes lists what, and ack=auth goes ahead when that restores access.", Args: []schema.Field{
			{Name: "preview", Type: schema.Bool, Default: false, Help: "yes: list what going back would restore and lose, and do nothing."},
			{Name: "ack", Type: schema.Set(schema.Matching(64, `^[a-z][a-z0-9-]*$`, "must be an acknowledgement's name"), 16), Help: "auth goes ahead although users, passwords or keys would be restored as they were."}}},
		{Name: "retry", Needs: "update", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Arm a version that failed its trial again, after saying why it failed, with its config cloned again and preflight run again.", Args: []schema.Field{
			{Name: "be", Type: schema.Matching(64, `^fw-[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be a boot environment's name such as fw-1.1.0").WithSample("fw-1.1.0"), Help: "The version that failed. The newest that failed if unset."},
			{Name: "ack", Type: schema.Set(schema.Matching(64, `^[a-z][a-z0-9-]*$`, "must be an acknowledgement's name"), 16), Help: "As for install."}}},
		{Name: "trust-key", Needs: "update", Scope: schema.ScopeObject, Help: "Trust an operator key for private builds, kept on the state dataset so a revert can't drop it.", Args: []schema.Field{
			{Name: "key", Type: schema.String(512), Required: true, Help: "The public key, or the contents of its .pub file."},
			{Name: "channels", Type: schema.Set(schema.Enum("testing", "stable"), 2), Help: "Channels it may sign for. testing if unset."},
			{Name: "index", Type: schema.Bool, Default: false, Help: "It may sign the index too."},
			{Name: "name", Type: schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be letters, digits, dots, dashes and underscores"), Help: "A name for it."}}},
		{Name: "distrust-key", Needs: "update", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Remove an operator key. A project key goes only through the key chain.", Args: []schema.Field{
			{Name: "id", Type: schema.Matching(16, `^[0-9A-Fa-f]{16}$`, "must be a key id, 16 hex digits").WithSample("0123456789ABCDEF"), Required: true, Help: "The key id."}}},
	},
	Validate: func(c *schema.RowCheck) {
		grace, _ := schema.ParseDuration(c.Get("health-grace").Str())
		timeout, _ := schema.ParseDuration(c.Get("health-timeout").Str())
		if grace > timeout {
			c.Error("E-UPDATE-HEALTH", "health-timeout", "grace", "health-timeout must be at least health-grace: the core checks can't be given up on before the links that were up have had their grace")
		}
		for _, it := range c.Get("download-via").Items() {
			ref, isTable := strings.CutPrefix(it.Str(), "table:")
			if !isTable || ref == "main" || ref == "local" || ref == "default" {
				continue
			}
			found := false
			if _, ok := c.Config.Row("/routing/table", ref); ok {
				found = true
			}
			for _, t := range c.Config.Rows("/routing/table") {
				found = found || t.Get("name").Str() == ref
			}
			if !found {
				c.Error("E-UPDATE-VIA", "download-via", "no-such-table", "download-via names the table "+ref+", which is no /routing/table row, so the updater would have no route at all")
			}
		}
		for name, when := range UpdateUnbuilt {
			if !c.Row.Get(name).IsZero() {
				c.Error("E-UPDATE-UNBUILT", name, "unbuilt", name+" is built with "+when+", so it can't be set yet: a setting that is accepted and ignored is worse than none")
			}
		}
		for _, s := range c.Get("source").Items() {
			if strings.HasPrefix(s.Str(), "http://") {
				c.Warn("W-UPDATE-HTTP", "source", "plain-http", "source "+s.Str()+" is plain http: the signature gives integrity, but nothing is private")
			}
		}
		if c.Get("channel").Str() == "none" && !c.Row.Get("source").IsZero() {
			c.Notice("N-UPDATE-OFF", "channel", "none", "channel is none, so no check runs and source is not used")
		}
	},
}

// UpdateBE is each version on the box, from fw-update (settings/platform.md).
var UpdateBE = schema.Object{
	Path: UpdateBEPath, Title: "Boot environments", Kind: schema.Collection, View: true,
	Help: "Each version of Flintwall installed on the box, read from ZFS properties alone. Filter with ?name=.",
	Status: []schema.StatusField{
		ust("name", "The boot environment's name, fw-<version>."),
		ust("version", "The version it holds."),
		ust("alpine-branch", "Its Alpine branch."),
		ust("kernel", "Its kernel."),
		schema.StatusField{Name: "state", Type: schema.StateWords("preparing=info,prepared=info,pending=warning,committed=ok,failed=error"), Help: "preparing, prepared, pending, committed or failed."},
		ust("reason", "Why it failed."),
		{Name: "active", Type: schema.Bool, Help: "Whether this is the running version."},
		{Name: "default", Type: schema.Bool, Help: "Whether this is the version the boot menu boots by default."},
		{Name: "pinned", Type: schema.Bool, Help: "Whether the version is pinned: kept whatever keep-versions says."},
		ust("installed", "When it was installed, UTC."),
		ust("by", "Who started the install."),
		{Name: "counter", Type: schema.Gauge("count"), Help: "The build's sequence number, shown for information only. The security floor, not this, decides what may be installed."},
		{Name: "schema", Type: schema.Gauge("count"), Help: "The config schema version this version reads."},
		{Name: "size", Type: schema.Gauge("bytes"), Help: "Bytes the version's dataset uses."},
		{Name: "config-size", Type: schema.Gauge("bytes"), Help: "Bytes its cloned config dataset uses."},
		{Name: "frees", Type: schema.Gauge("bytes"), Help: "Bytes removing it would free: its dataset and its config clone with their snapshots, worked out from ZFS's properties, which is less than size and config-size where versions share blocks. 0 when ZFS cannot say."},
		{Name: "config-revision", Type: schema.Gauge("count"), Help: "The revision number of the config this version holds."},
		ust("note", "The operator's label for the version, set with note."),
		ust("zfs", "The OpenZFS version its image carries, which decides what a pool upgrade may enable. Empty for a version installed before this was recorded."),
		ust("boot-menu", "The boot menu version its image carries. Empty for a version installed before this was recorded."),
		{Name: "commits-since", Type: schema.Gauge("count"), Help: "Commits made on the running version after the revision of the config this version holds, which activating it would not have."},
	},
	Actions: []schema.Action{
		{Name: "activate", Needs: "update", Also: []schema.Need{{Perm: "rollback"}}, Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Boot this version next, through a trial unless trial=no. preview=yes only lists what activating it does: the commits made since its config was cloned, each with its diff, and every user removed, password changed or key removed since, which would come back as they were. Those need ack=auth. A version that failed its trial needs force=yes. One older than the security floor is refused, and goes only through fw-update at the local console.", Args: []schema.Field{
			{Name: "preview", Type: schema.Bool, Default: false, Help: "List what activating it would do, and do nothing."},
			{Name: "trial", Type: schema.Bool, Default: true, Help: "Boot it through a trial, which reverts if it does not come up well. no boots it with none."},
			{Name: "force", Type: schema.Bool, Default: false, Help: "Activate a version that failed its trial."},
			{Name: "keep-auth", Type: schema.Bool, Default: false, Help: "Carry this box's users, groups, keys and API tokens over to the version activated, as they are when it boots: it applies them at its start, before any login, in place of its own. Without it, that version's own come back, and the preview's ack=auth is needed for them. Refused for a version whose config format is older than this one's, and for one whose config format is not known."},
			{Name: "ack", Type: schema.Set(schema.Matching(64, `^[a-z][a-z0-9-]*$`, "must be an acknowledgement's name"), 16), Help: "auth goes ahead although users, passwords or keys would be restored as they were. no-backup goes ahead although the backup-before push failed. degraded-pool goes ahead on a pool with a disk out, which the trial then accepts as it is."}}},
		{Name: "remove", Needs: "update", Also: []schema.Need{{Perm: "rollback"}}, Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Delete a version, its config and the snapshots only it needed. The running one, the default and one armed are refused."},
		{Name: "pin", Needs: "update", Scope: schema.ScopeRow, Help: "Keep this version whatever keep-versions says."},
		{Name: "unpin", Needs: "update", Scope: schema.ScopeRow, Help: "Let keep-versions remove this version again."},
		{Name: "note", Needs: "update", Scope: schema.ScopeRow, Help: "Set the label shown for this version.", Args: []schema.Field{
			{Name: "text", Type: schema.Matching(200, `^[^\x00-\x1f\x7f]*$`, "must be one line of printable text"), Help: "The label. Empty clears it."}}},
	},
}

// UpdateHistory is every update attempt, from the trial records.
var UpdateHistory = schema.Object{
	Path: UpdateHistoryPath, Title: "Update history", Kind: schema.Collection, View: true,
	Help: "Every update attempt, the last 50, from the trial records kept on the state dataset. Filter with ?result=.",
	Status: []schema.StatusField{
		ust("id", "The trial's id, which the logs also carry."),
		ust("time", "When the update was armed, UTC."),
		ust("from", "The version the box was on before."),
		ust("to", "The version the update installed or tried to install."),
		ust("by", "Who started the update."),
		ust("how", "index, file, upload, sftp, usb, activate or retry."),
		ust("source", "Where the release came from: the staged file's name, or the mirror."),
		{Name: "preflight", Type: updList, Help: "What preflight said when it was prepared, a line a check, with a warning that was acknowledged marked."},
		ust("result", "committed, failed, reverted or cancelled, or empty while it runs."),
		ust("reason", "Why it failed or reverted."),
		ust("stage-reached", "The last stage reached: preparing or backup for an attempt that never armed, then armed, rebooting, os-reached, watchdog-open, modules-sealed, checking, core-checks-passed, all-checks-passed, awaiting-keep or committing."),
		{Name: "checks", Type: updList, Help: "The last result of each health check made during the trial."},
		ust("downtime", "How long forwarding was down: from the reboot until the box forwarded again."),
	},
}

// UpdateObjects returns the update flow's objects.
func UpdateObjects() []*schema.Object {
	return []*schema.Object{&Update, &UpdateBE, &UpdateHistory}
}
