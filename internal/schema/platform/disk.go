// Package platform declares the platform objects M7 builds: disk health. Their catalogue is in
// docs/spec/settings/platform.md.
package platform

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Paths of disk health's objects.
const (
	HealthPath = "/system/disk/health"
	SmartPath  = "/system/disk/smart"
	DevicePath = "/system/disk/device"
)

var anyStr = schema.String(1 << 16)
var anyList = schema.List(schema.String(1<<16), 0)

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help}
}

// Schedule is when a self-test runs: none, daily HH:MM, a weekday and HH:MM, or first- and a
// weekday and HH:MM, in the box's time zone.
var Schedule = schema.Matching(20, `^(none|daily ([01][0-9]|2[0-3]):[0-5][0-9]|(first-)?(mon|tue|wed|thu|fri|sat|sun) ([01][0-9]|2[0-3]):[0-5][0-9])$`,
	"must be none, daily HH:MM, a weekday and HH:MM such as sun 03:00, or first- and a weekday, such as first-sun 04:00").WithSample("sun 03:00")

var tempWarn = schema.Or(schema.Int(30, 100), "auto")

// ERC is error-recovery-time: leave, or read and write in tenths of a second.
var ERC = schema.Matching(11, `^(leave|[0-9]{1,5},[0-9]{1,5})$`, "must be leave, or read and write in tenths of a second, such as 70,70").WithSample("70,70")

var serial = schema.Matching(72, `^serial:[!-~][ -~]{0,63}$`, "must be serial: and the drive's serial").WithSample("serial:EX0001")

const live = schema.Live

// Health is the box-wide disk health settings.
var Health = schema.Object{
	Path: HealthPath, Title: "Disk health", Kind: schema.Singleton,
	Help: "SMART readings and self-tests of every disk, and the pools' health from zpool, with an alarm for each sign of trouble.",
	Fields: []schema.Field{
		{Name: "smart", Type: schema.Bool, Default: true, Impact: live, Group: "SMART", Help: "Raise alarms for what each disk's SMART shows, and run the scheduled self-tests. With this off the drives are still read, so each drive's serial, model and links are always shown and can be used in serial: names; only the SMART alarms and the self-tests stop."},
		{Name: "smart-interval", Type: schema.Duration(time.Minute, 24*time.Hour), Default: "1h", Impact: live, Group: "SMART", Help: "How often the disks are read. A disk that is asleep is left asleep and skipped."},
		{Name: "smart-short-test", Type: Schedule, Default: "sun 03:00", Impact: live, Group: "SMART", Help: "When the short self-test runs, in the box's time zone: none, daily HH:MM, a weekday and time such as sun 03:00, or first- and a weekday such as first-sun 04:00. It takes a few minutes and the disk stays in use."},
		{Name: "smart-long-test", Type: Schedule, Default: "first-sun 04:00", Impact: live, Group: "SMART", Help: "When the long self-test runs, in the same forms as smart-short-test. It scans the whole surface and takes hours on a large disk."},
		{Name: "smart-avoid-scrub", Type: schema.Bool, Default: true, Impact: live, Group: "SMART", Help: "Hold a long self-test back while a scrub runs, so the two do not slow each other."},
		{Name: "wear-warn", Type: schema.Int(1, 100).In("percent"), Default: 80, Impact: live, Group: "Thresholds", Help: "Percent of an SSD's rated life used at which a warning is raised."},
		{Name: "temperature-warn", Type: tempWarn, Default: "auto", Impact: live, Group: "Thresholds", Help: "Degrees C. auto is the drive's own threshold, else 60 for a disk that spins and 70 for one that doesn't."},
	},
	Status: []schema.StatusField{
		st("disks", anyStr, "How many, and how many have SMART."),
		st("last-reading", schema.Time, "When the disks were last read."),
		st("pools", anyList, "Each pool's state and its devices' errors."),
		st("zfs-events", anyStr, "How many events ZFS has reported since the core started, and the last one."),
		st("next-short-test", anyStr, "When the schedule starts the next short self-test."),
		st("next-long-test", anyStr, "When the schedule starts the next long self-test."),
	},
	Actions: []schema.Action{
		{Name: "read-now", Scope: schema.ScopeObject, Help: "Read every disk now."},
	},
}

// Smart is one disk's own settings.
var Smart = schema.Object{
	Path: SmartPath, Title: "Disk SMART settings", Kind: schema.Collection, Key: "disk",
	Help: "One disk's settings where it differs from /system/disk/health, by its serial.",
	Fields: []schema.Field{
		{Name: "disk", Type: serial, Required: true, Impact: live, Group: "General", Help: "The drive, written serial: and its serial number, as /system/disk/device lists it."},
		{Name: "temperature-warn", Type: tempWarn, Impact: live, Group: "Thresholds", Help: "Degrees C above which this disk raises an alarm, or auto for the drive's own threshold. Unset keeps /system/disk/health's."},
		{Name: "wear-warn", Type: schema.Int(1, 100).In("percent"), Impact: live, Group: "Thresholds", Help: "Percent of rated life used at which this disk raises a warning. Unset keeps /system/disk/health's."},
		{Name: "smart-short-test", Type: Schedule, Impact: live, Group: "SMART", Help: "When this disk's short self-test runs, in place of /system/disk/health's. Same forms: none, daily HH:MM, sun 03:00, first-sun 04:00."},
		{Name: "smart-long-test", Type: Schedule, Impact: live, Group: "SMART", Help: "When this disk's long self-test runs, in place of /system/disk/health's. Same forms as smart-short-test."},
		{Name: "error-recovery-time", Type: ERC, Default: "leave", Impact: live, Group: "SMART", Help: "ATA drives only: how long the drive retries a bad sector before giving up, as read,write in tenths of a second (smartctl -l scterc), such as 70,70, so a mirror member fails fast instead of stalling the pool. leave changes nothing. Some drives forget it at power-off."},
	},
	Status: []schema.StatusField{
		st("present", schema.Bool, "Whether a disk of this serial is there now."),
		st("error-recovery-time-actual", anyStr, "The error recovery time the drive reports now, read,write in tenths of a second, or off."),
	},
	Validate: func(c *schema.RowCheck) {
		if e := c.Get("error-recovery-time").Str(); e != "leave" && e != "" {
			for _, p := range strings.Split(e, ",") {
				if n, _ := strconv.Atoi(p); n > 32767 {
					c.Error("E-DISK-2", "error-recovery-time", "range", "each is 0 to 32767 tenths of a second")
				}
			}
		}
	},
}

var deviceStatus = []string{"disk", "device", "type", "model", "serial", "firmware", "size", "rotation", "smart-support", "health",
	"temperature", "temperature-warn", "lifetime-temperature", "wear", "power-on-hours", "power-cycles", "unsafe-shutdowns", "written",
	"critical-warning", "available-spare", "available-spare-threshold", "reallocated", "pending", "uncorrectable", "media-errors",
	"udma-crc-errors", "error-log-count", "self-test", "test-in-progress", "attributes", "reading-time"}

// deviceHelp is what each device column says, as smartctl last read it.
var deviceHelp = map[string]string{
	"disk":                      "The disk's name here: serial: and the drive's serial, which stays the same if it moves port. The device node for a drive with no serial.",
	"device":                    "The device node the disk has now, such as /dev/sda. It can change between boots.",
	"type":                      "The kind of interface smartctl found the disk on, such as sat, scsi or nvme.",
	"model":                     "The drive's model name.",
	"serial":                    "The drive's serial number.",
	"firmware":                  "The drive's firmware version.",
	"size":                      "The drive's capacity, in bytes.",
	"rotation":                  "The spindle speed in RPM, 0 for an SSD. Empty when the drive does not say, as for NVMe.",
	"smart-support":             "supported if the drive reports SMART health data, else not supported.",
	"health":                    "The drive's own overall SMART verdict: passed or failed.",
	"temperature":               "The drive's temperature now, in degrees C. Left out for a drive with no SMART data.",
	"temperature-warn":          "The temperature in degrees C above which this drive raises an alarm, from the per-disk or box-wide setting, else the drive's own threshold. Left out for a drive with no SMART data.",
	"lifetime-temperature":      "The lowest and highest temperature the drive has recorded over its life, such as 18 to 52 C, where it keeps them.",
	"wear":                      "Percent of the drive's rated write life used, where it reports it. Empty when it does not.",
	"power-on-hours":            "Hours the drive has been powered on. Left out for a drive with no SMART data.",
	"power-cycles":              "Times the drive has been powered on. Left out for a drive with no SMART data.",
	"unsafe-shutdowns":          "Times the drive lost power without being told to shut down, where it counts them. Left out for a drive with no SMART data.",
	"written":                   "Data written to the drive over its life, in bytes, where it counts it. Empty when it does not.",
	"critical-warning":          "An NVMe drive's critical warning flags: spare, temperature, reliability, read-only or volatile memory backup. Zero is none.",
	"available-spare":           "Percent of an NVMe drive's spare capacity left.",
	"available-spare-threshold": "The percent of spare capacity at which an NVMe drive raises a warning.",
	"reallocated":               "Sectors the drive has moved to spares because they went bad. A rising count means it is failing. Left out for a drive with no SMART data.",
	"pending":                   "Sectors waiting to be reallocated because they could not be read. Any is a sign of trouble. Left out for a drive with no SMART data.",
	"uncorrectable":             "Sectors the drive could not read or fix. Any is a sign of trouble. Left out for a drive with no SMART data.",
	"media-errors":              "Errors an NVMe drive found in its flash that it could not correct. Left out for a drive with no SMART data.",
	"udma-crc-errors":           "Transfers between the drive and the controller that failed their checksum, which points at the cable or port. Left out for a drive with no SMART data.",
	"error-log-count":           "Entries in the drive's own error log. Left out for a drive with no SMART data.",
	"self-test":                 "The result of the drive's last self-test.",
	"test-in-progress":          "The self-test running now and how far along it is, if any.",
	"attributes":                "Every SMART attribute the drive reports, with its value, worst value and threshold.",
	"reading-time":              "When smartctl last read this drive.",
}

// DeviceFields are the device view's columns.
func DeviceFields() []string { return append([]string(nil), deviceStatus...) }

// Device is each disk as smartctl reads it.
var Device = schema.Object{
	Path: DevicePath, Title: "Disks", Kind: schema.Collection, View: true,
	Help: "Each disk as smartctl last read it. Filter with ?disk=.",
	Status: func() []schema.StatusField {
		var out []schema.StatusField
		for _, n := range deviceStatus {
			switch n {
			case "attributes":
				// A list of records, as the graph's samples are.
				out = append(out, st(n, schema.JSON(1<<20), deviceHelp[n]))
			case "size":
				out = append(out, st(n, schema.Gauge("bytes"), deviceHelp[n]))
			case "error-log-count":
				out = append(out, st(n, schema.Gauge("count"), deviceHelp[n]))
			// The device's numbers typed by their units, so a window writes them as percent, degrees and sizes
			// rather than bare numbers (A-4663's audit).
			case "wear", "available-spare", "available-spare-threshold":
				out = append(out, st(n, schema.Gauge("percent"), deviceHelp[n]))
			case "written":
				out = append(out, st(n, schema.Counter("bytes"), deviceHelp[n]))
			case "temperature", "temperature-warn":
				out = append(out, st(n, schema.Gauge("celsius"), deviceHelp[n]))
			case "rotation":
				out = append(out, st(n, schema.Gauge("rpm"), deviceHelp[n]))
			case "power-cycles", "unsafe-shutdowns", "reallocated", "pending", "uncorrectable", "media-errors", "udma-crc-errors":
				out = append(out, st(n, schema.Counter("count"), deviceHelp[n]))
			case "reading-time":
				out = append(out, st(n, schema.Time, deviceHelp[n]))
			default:
				out = append(out, st(n, anyStr, deviceHelp[n]))
			}
		}
		return out
	}(),
	Actions: []schema.Action{
		{Name: "smart-test", Run: schema.RunJob, Scope: schema.ScopeObject, Help: "Start or stop a self-test now.", Args: []schema.Field{
			{Name: "disk", Type: serial, Required: true, Help: "The drive, written serial: and its serial number, as /system/disk/device lists it."},
			{Name: "type", Type: schema.Enum("short", "long", "abort"), Default: "short", Help: "Which test, or abort the one running."},
		}},
		{Name: "smart-report", Shows: schema.ShowsLines, ShowsKey: "report", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "The full smartctl -a report, as text.", Args: []schema.Field{
			{Name: "disk", Type: serial, Required: true, Help: "The drive, written serial: and its serial number, as /system/disk/device lists it."},
		}},
		{Name: "forget", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Drops what the box holds for a drive that is not there: its last reading, which lets its serial name it, and any alarms raised from it, which stand while it is missing. For a drive taken out on purpose. A drive that is there is refused, and so is one nothing is held for. It is in the audit log.", Args: []schema.Field{
			{Name: "disk", Type: serial, Required: true, Help: "serial: and the drive's serial."},
		}},
		{Name: "acknowledge-errors", Scope: schema.ScopeObject, Help: "Take the error log and UDMA CRC counts as they are now, so only a rise from here raises an alarm.", Args: []schema.Field{
			{Name: "disk", Type: serial, Required: true, Help: "The drive, written serial: and its serial number, as /system/disk/device lists it."},
		}},
	},
}

// Objects returns this package's objects.
func Objects() []*schema.Object { return []*schema.Object{&Health, &Smart, &Device, &Disk} }

var scheduleRE = regexp.MustCompile(`^(daily|(first-)?(mon|tue|wed|thu|fri|sat|sun)) (\d\d):(\d\d)$`)

// Next is a schedule's next time after t, in t's location, or zero for none.
func Next(sched string, t time.Time) time.Time {
	m := scheduleRE.FindStringSubmatch(sched)
	if m == nil {
		return time.Time{}
	}
	h, _ := strconv.Atoi(m[4])
	mi, _ := strconv.Atoi(m[5])
	days := map[string]time.Weekday{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}
	for d := 0; d < 400; d++ {
		day := time.Date(t.Year(), t.Month(), t.Day()+d, h, mi, 0, 0, t.Location())
		if !day.After(t) {
			continue
		}
		switch {
		case m[1] == "daily":
			return day
		case m[2] == "first-":
			if day.Weekday() == days[m[3]] && day.Day() <= 7 {
				return day
			}
		default:
			if day.Weekday() == days[m[3]] {
				return day
			}
		}
	}
	return time.Time{}
}
