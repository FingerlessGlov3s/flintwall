package platform

import "flintwall.org/flintwall/internal/schema"

// DiskPath is /system/disk.
const DiskPath = "/system/disk"

// memberArg is diskArg, or the number zpool shows for a pool member that has gone from the machine and
// has no path left: the only way to name such a disk to replace or detach it.
var memberArg = schema.Matching(80, `^(serial:[!-~][ -~]{0,63}|/dev/[a-z0-9/]+|[0-9]{5,20})$`, "must be serial: and the drive's serial, a whole disk such as /dev/sda, or the number zpool status shows for a disk that has gone").WithSample("serial:EX0001")

// partArg is a partition: serial:<serial>:<n>, or a kernel name.
var partArg = withSample(schema.Matching(160, `^(serial:[!-~]{1,128}:[1-9][0-9]{0,2}|/dev/((sd|vd|xvd)[a-z]+[0-9]+|nvme[0-9]+n[0-9]+p[0-9]+|mmcblk[0-9]+p[0-9]+))$`, "must be serial:<serial>:<partition number>, or a partition such as /dev/sda3"), "/dev/sda3")

// withSample gives a matching string type the example the generated docs show.
func withSample(t schema.StringType, s string) schema.StringType { t.Sample = s; return t }

var diskArg = schema.Matching(80, `^(serial:[!-~][ -~]{0,63}|/dev/[a-z0-9/]+)$`, "must be serial: and the drive's serial, or a whole disk such as /dev/sda").WithSample("serial:EX0001")

// The parts of /system/disk's structured status (A-4660): each a record with typed parts, so a client shows the
// pool's tree, its datasets and its cache as tables and cards with their units, and the CLI as name=value words.
var (
	stf        = func(n string, t schema.Type, h string) schema.StatusField { return schema.StatusField{Name: n, Type: t, Help: h} }
	vdevStates = schema.StateWords("online=ok,degraded=warning,faulted=error,offline=info,unavail=error,removed=warning,suspended=warning,available=info,inuse=info")
	vdevStatus = schema.Record(
		stf("name", anyStr, "The pool, a mirror or a disk's partition, as the pool names it."),
		stf("type", anyStr, "What it is in the pool: root (the pool itself), mirror, or disk."),
		stf("depth", schema.ID, "How deep in the pool's tree: 0 for the pool, 1 for what is under it, and so on."),
		stf("state", vdevStates, "Its state as the pool reports it."),
		stf("read-errors", schema.Counter("count"), "Read errors since the counts were last cleared."),
		stf("write-errors", schema.Counter("count"), "Write errors since the counts were last cleared."),
		stf("checksum-errors", schema.Counter("count"), "Checksum errors since the counts were last cleared."),
		stf("slow-ios", schema.Counter("count"), "I/Os that took far longer than they should, a sign of a failing disk."),
		stf("serial", anyStr, "The drive's serial, for a disk the box has read."),
		stf("trim", anyStr, "The disk's trim state, or not supported."),
		stf("trimmed", schema.Counter("bytes"), "Bytes the last trim of the disk has trimmed."),
	)
	datasetStatus = schema.Record(
		stf("name", anyStr, "The dataset's name, under the pool."),
		stf("used", schema.Gauge("bytes"), "Space the dataset and everything under it uses."),
		stf("available", schema.Gauge("bytes"), "Space it may still use, after the quota and the pool's free space."),
		stf("quota", schema.Gauge("bytes"), "The most it may use. Left out when it has none."),
		stf("compression-ratio", schema.Gauge("ratio").Places(2), "How much smaller compression makes what it holds."),
		stf("snapshot-space", schema.Gauge("bytes"), "Space held by its snapshots only."),
	)
	arcStatus = schema.Record(
		stf("size", schema.Gauge("bytes"), "The cache's size now."),
		stf("target", schema.Gauge("bytes"), "The size the cache is aiming for."),
		stf("maximum", schema.Gauge("bytes"), "The most it may use: arc-max in force."),
		stf("hit-ratio", schema.Gauge("percent"), "The share of reads the cache answered since boot. Left out before the first read."),
		stf("hits", schema.Counter("count"), "Reads the cache answered since boot."),
		stf("misses", schema.Counter("count"), "Reads the cache could not answer since boot."),
	)
	scanStatus = schema.Record(
		stf("function", schema.StateWords("scrub=info,resilver=warning"), "A scrub, or a resilver after a disk was attached or replaced."),
		stf("state", schema.StateWords("scanning=info,finished=ok,canceled=off"), "Running now, finished, or stopped before the end."),
		stf("started", schema.Time, "When it started."),
		stf("ended", schema.Time, "When it ended. Left out while it runs."),
		stf("examined", schema.Gauge("bytes"), "Bytes it has read so far."),
		stf("total", schema.Gauge("bytes"), "Bytes it has to read in all."),
		stf("percent", schema.Gauge("percent"), "How far it has got."),
		stf("repaired", schema.Counter("bytes"), "Bytes it repaired."),
		stf("errors", schema.Counter("count"), "Errors it found."),
	)
	espStatus = schema.Record(
		stf("disk", anyStr, "The disk the boot partition is on."),
		stf("present", schema.Bool, "False for a pool member the machine no longer lists, which has no boot partition to read."),
		stf("in-step", schema.Bool, "The partition holds what the running one holds."),
		stf("boot-entry", schema.Bool, "The firmware has a boot entry for it."),
		stf("detail", anyStr, "What differs, when it is not in step."),
	)
)

// Disk is /system/disk: the boot pool's own settings, status and actions. The disks' health is
// /system/disk/health, /system/disk/smart and /system/disk/device.
var Disk = schema.Object{
	Path: DiskPath, Title: "Disk", Kind: schema.Singleton,
	Help: "The ZFS pool the box runs from: its settings, how it and its disks are doing, and the actions that change its disks.",
	Fields: []schema.Field{
		{Name: "scrub-schedule", Type: Schedule, Default: "first-sat 03:00", Impact: live, Group: "Maintenance", Help: "When the pool is scrubbed, in the box's time zone: none, daily HH:MM, a weekday and time such as sat 03:00, or first- and a weekday such as first-sat 03:00. A scrub waits for a SMART long test while smart-avoid-scrub says so, for at most a day."},
		{Name: "trim-schedule", Type: Schedule, Default: "none", Impact: live, Group: "Maintenance", Help: "When the pool's disks are trimmed (told which blocks are free), in the box's time zone: none, daily HH:MM, a weekday and time such as sun 04:00, or first- and a weekday such as first-sun 04:00. A slot is skipped, and said, while a trim already runs; a trim the trim action suspended is resumed by the next slot. A trim that has not run for two periods of the schedule (a slot that came while the core was down is not caught up) raises disk-trim-failed. A pool with no disk that can trim raises an alarm at each slot, and autotrim is the way to trim as blocks are freed."},
		{Name: "space-warn", Type: schema.Int(1, 94).In("percent"), Default: 80, Impact: live, Group: "Maintenance", Help: "Percent of the pool in use at which a warning is raised. At 95 it is an error: ZFS slows badly when nearly full."},
		{Name: "log-quota", Type: schema.Or(schema.Size(1<<24, 1<<50), "auto"), Default: "auto", Impact: live, Group: "Quotas", Help: "The most the log dataset may use. auto is 5% of the pool."},
		{Name: "metrics-quota", Type: schema.Size(1<<24, 1<<50), Default: 512 << 20, Impact: live, Group: "Quotas", Help: "The most the metrics dataset may use."},
		{Name: "arc-max", Type: schema.Or(schema.Size(64<<20, 1<<44), "auto"), Default: "auto", Impact: live, Group: "Memory", Help: "The most memory the pool's read cache may use. auto is an eighth of the memory, between 256 MiB and 1 GiB. Applied now, and at the next boot."},
		{Name: "autotrim", Type: schema.Enum("yes", "no", "auto"), Default: "auto", Impact: live, Group: "Pool", Help: "Tell SSDs which blocks are free as they are freed. auto is on for a pool of SSDs alone."},
		{Name: "failmode", Type: schema.Enum("wait", "continue"), Default: "continue", Impact: live, Group: "Pool", Help: "What the pool does when it loses every disk. wait blocks every process that touches it, this core included, until a disk returns. continue returns errors to new writes, so the box can still raise alarms."},
		{Name: "autoexpand", Type: schema.Bool, Default: true, Impact: live, Group: "Pool", Help: "Grow the pool by itself when every disk of a mirror has been replaced by a larger one."},
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("online=ok,degraded=warning,faulted=error,suspended=warning,offline=info,unavail=info,removed=info"), "The pool's state: online, degraded, faulted or suspended."),
		st("status", anyStr, "What the pool says is wrong, in its own words."),
		st("action", anyStr, "What the pool suggests doing about it, in its own words."),
		st("data-errors", anyStr, "Permanent errors, and the files they hit. A pool can be online with them."),
		st("layout", schema.List(vdevStatus, 0), "The pool's tree: the pool, any mirror under it and each disk, with its state, its read, write and checksum errors, its serial, its trim state and its slow I/O count."),
		st("size", schema.Gauge("bytes"), "The pool's total size, in bytes."), st("allocated", schema.Gauge("bytes"), "Bytes of the pool in use."), st("free", schema.Gauge("bytes"), "Bytes of the pool still free."), st("fragmentation", schema.Gauge("percent"), "Percent of the pool's free space that is split into small pieces. High values slow writes."),
		st("guid", anyStr, "The pool's identity. The boot pool is found by it."), st("ashift", schema.ID, "The sector size the pool was made for, as a power of two."),
		st("compatibility", anyStr, "The feature set the pool is held to."),
		st("last-scrub", anyStr, "When the last scrub finished, how it ended, and the bytes it repaired and errors it found."),
		st("scrub-progress", anyStr, "How far the scrub running now has got, and when it should finish. Empty when none runs."), st("next-scrub", schema.Time, "When the schedule starts the next scrub."),
		st("last-trim", anyStr, "How the last trim went, from the newest disk's report: its state, when, the bytes trimmed and the errors. Says failed, and why, when the scheduled trim could not run since. Empty when none has."), st("next-trim", schema.Time, "When the schedule starts the next trim. Left out for none."),
		st("resilver-progress", anyStr, "How far the resilver running now has got, and when it should finish. Empty when none runs."),
		st("scan", scanStatus, "The last or running scrub or resilver, as the pool reports it: what and how it stands, when it started and ended, how far it has got, the bytes it repaired and the errors it found. Left out when the pool has never had one."),
		st("datasets", schema.List(datasetStatus, 0), "Each dataset: the space it uses and has left, its quota, its compression ratio and the space its snapshots hold."),
		st("arc", arcStatus, "The read cache: its size now, the size it is aiming for, the maximum in force (arc-max) and the share of reads it answered."),
		st("esp", schema.List(espStatus, 0), "Each disk's boot partition: in step with the running one, and its boot entry present. A disk that has gone from the machine says so. It is the last reading, at most ten minutes old: see esp-checked, and check-esp for a new one."),
		st("esp-error", anyStr, "Why the boot partitions could not be read, when they could not."),
		st("esp-checked", schema.Time, "When the boot partitions were last read. Left out if they have not been."),
		st("busy", anyStr, "The pool action running now, if any."),
	},
	Actions: []schema.Action{
		{Name: "attach", Impact: schema.ImpactDestroys, Run: schema.RunJob, Scope: schema.ScopeObject, Help: "Adds a disk to the pool as a mirror of an existing one. Partitions it like the others, copies the boot partition and adds a boot entry. The resilver is the progress.", Args: []schema.Field{
			{Name: "new", Type: diskArg, Required: true, Help: "The disk to add, as /dev name or serial: and the drive's serial."},
			{Name: "existing", Type: diskArg, Help: "The disk to mirror. Needed when the pool has more than one."},
			{Name: "force", Type: schema.Bool, Default: false, Help: "Overwrite what is on the new disk. Without it a disk holding a filesystem is refused, and what is on it is listed."},
		}},
		{Name: "replace", Run: schema.RunJob, Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Replaces a disk with another: the new disk is prepared as for attach, and the old one leaves the pool when the resilver is done.", Args: []schema.Field{
			{Name: "old", Type: memberArg, Required: true, Help: "The disk to replace. A disk that has died or been pulled can still be named by its serial when the core read it before it went (it is listed as missing in the alarms), and then it must be the pool member that drive was; otherwise name it as the pool shows it, by its /dev name or the number zpool status lists for it."},
			{Name: "new", Type: diskArg, Required: true, Help: "The disk to put in its place."},
			{Name: "force", Type: schema.Bool, Default: false, Help: "Overwrite what is on the new disk."},
		}},
		{Name: "wipe", Run: schema.RunJob, Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Clears a partition that is no longer needed, by zeroing its first and last megabyte and nothing else, so that an install beside another system can use it. It destroys what is on the partition and needs force. Refused for a partition of the pool, the boot partition or the pool's partition on any disk the pool uses, and anything mounted or in use as swap. In the audit log.", Args: []schema.Field{
			{Name: "partition", Type: partArg, Required: true, Help: "The partition, as serial: the drive's serial, a colon and the partition number, or a kernel name such as /dev/sda3 when only one fixed disk is there."},
			{Name: "force", Type: schema.Bool, Default: false, Help: "Go ahead and destroy what is on the partition. Without it nothing is written."},
		}},
		{Name: "detach", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Takes a disk out of a mirror. The last disk is refused.", Args: []schema.Field{
			{Name: "disk", Type: memberArg, Required: true, Help: "The disk to remove. A disk that has died or been pulled can still be named by its serial when the core read it before it went, and then it must be the pool member that drive was; otherwise name it as the pool shows it, by its /dev name or the number zpool status lists for it."},
		}},
		{Name: "scrub", Run: schema.RunJob, Scope: schema.ScopeObject, Help: "Starts, pauses or stops a scrub. A start resumes a paused one.", Args: []schema.Field{
			{Name: "action", Type: schema.Enum("start", "pause", "stop"), Default: "start", Help: "start (or resume a paused scrub), pause or stop."},
		}},
		{Name: "trim", Run: schema.RunJob, Scope: schema.ScopeObject, Help: "Starts or stops a trim of every disk that can.", Args: []schema.Field{
			{Name: "action", Type: schema.Enum("start", "stop"), Default: "start", Help: "What to do."},
		}},
		{Name: "sync-esp", Run: schema.RunJob, Scope: schema.ScopeObject, Help: "Copies the boot partition to every disk now."},
		{Name: "check-esp", Run: schema.RunJob, Scope: schema.ScopeObject, Help: "Reads every disk's boot partition now and compares it with the running one, without changing anything. Status shows the last reading, which is at most ten minutes old."},
		{Name: "clear", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Resets the pool's error counts, or one disk's, after a cable or power fault. The counts stay until this is done, and so does the alarm they raise.", Args: []schema.Field{
			{Name: "disk", Type: diskArg, Help: "One disk. Empty is the whole pool."},
		}},
		{Name: "offline", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Takes a mirror's disk out of use, before it is pulled.", Args: []schema.Field{
			{Name: "disk", Type: diskArg, Required: true, Help: "The disk to take offline."},
			{Name: "temporary", Type: schema.Bool, Default: false, Help: "Only until the next reboot."},
		}},
		{Name: "online", Scope: schema.ScopeObject, Help: "Brings a disk back, and resilvers what it missed.", Args: []schema.Field{
			{Name: "disk", Type: diskArg, Required: true, Help: "The disk to bring back."},
			{Name: "expand", Type: schema.Bool, Default: false, Help: "Grow the disk's partition to the whole disk's new size."},
		}},
		{Name: "history", Shows: schema.ShowsLines, ShowsKey: "history", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Every command that changed the pool or a dataset, as text, for support."},
	},
}
