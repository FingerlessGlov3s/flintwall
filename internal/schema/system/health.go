package system

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Paths of the health area.
const (
	HealthPath         = "/system/health"
	HealthHistoryPath  = "/system/health/history"
	HealthSettingsPath = "/system/health/settings"
	// HealthSensorPath holds a sensor's own limits; HealthSensorReadingPath lists every sensor as read.
	HealthSensorPath        = "/system/health/sensor"
	HealthSensorReadingPath = "/system/health/sensor-reading"
)

// Health is /system/health: every alarm the box has raised and not cleared, with its severity,
// what it points at, and whether an operator has acknowledged it. Read from the core, never stored.
var Health = schema.Object{
	Path: HealthPath, Title: "Health", Kind: schema.Collection, View: true,
	Help: "The alarms the box has now, worst first. An acknowledged alarm stays listed but is left out of the counts, the login summary and the top bar.",
	Status: []schema.StatusField{
		{Name: "id", Type: schema.String(256), Help: "The alarm's kind, with the name of the thing it is about after a colon where there is one."},
		{Name: "severity", Type: schema.Enum("info", "warning", "error", "critical"), Help: "How serious it is. An alarm that did not say reads as its kind's declared severity, else warning."},
		{Name: "cause", Type: schema.String(4096), Help: "What is wrong, as the part of the box that raised it put it. It moves as the reading moves."},
		{Name: "since", Type: schema.Time, Help: "When it was raised. It stays while the alarm does."},
		{Name: "changed", Type: schema.String(64), Help: "When its cause or severity last moved."},
		{Name: "object", Type: schema.String(256), Help: "The path of what it is about, where there is one."},
		{Name: "link", Type: schema.String(512), Help: "The object and row the alarm is about, so a screen can link to it."},
		{Name: "source", Type: schema.String(32), Help: "The part of the box that raises it, such as disk, clock or certificate."},
		{Name: "help", Type: schema.String(1024), Help: "What the alarm means and what to do."},
		{Name: "acknowledged", Type: schema.Bool, Help: "Whether an operator has acknowledged it."},
		{Name: "acknowledged-by", Type: schema.String(64), Help: "The user who acknowledged it."},
		{Name: "acknowledged-at", Type: schema.Time, Help: "When it was acknowledged, UTC."},
		{Name: "comment", Type: schema.String(512), Help: "The reason given when it was acknowledged."},
		{Name: "not-read-since", Type: schema.String(64), Help: "Set when the part of the box that raises this alarm could not be read: the alarm is kept as it was, and this is when it was last read."},
	},
	Actions: []schema.Action{
		{Name: "acknowledge", Needs: "write", Scope: schema.ScopeObject, Help: "Mutes one alarm until it clears or becomes more serious than it was. It stays listed, with who and why, and is left out of the counts. Audited.", Args: []schema.Field{
			{Name: "id", Type: schema.String(256), Required: true, Help: "The alarm's id, as listed."},
			{Name: "comment", Type: schema.String(512), Help: "Why it is being acknowledged."},
		}},
		{Name: "unacknowledge", Needs: "write", Scope: schema.ScopeObject, Help: "Undoes an acknowledgement: the alarm counts again. Audited.", Args: []schema.Field{
			{Name: "id", Type: schema.String(256), Required: true, Help: "The alarm's id, as listed."},
		}},
		{Name: "support-bundle", Result: schema.ResultFile, Run: schema.RunJob, Cancel: true, Needs: "write", Scope: schema.ScopeObject, Help: "Collects the config (secrets as references only), every object's status, the alarms and their history, the audit log, the logs except the connection log, and the kernel's account of disks, network and clock, into one compressed file for a bug report. Needs read on every path. Never holds a secret, a password hash, a second-factor seed, a key, the connection log or the IP database.", Args: []schema.Field{
			{Name: "deliver", Type: schema.Enum("file", "inline"), Default: "file", Help: "file leaves the bundle on the box and returns it as a file to fetch, with its path. inline is accepted and means the same; from the command line, with output that is not a terminal, the bundle itself is written to it."},
		}},
	},
}

// HealthHistory is /system/health/history: what happened to the alarms while nobody watched, read from
// the audit log.
var HealthHistory = schema.Object{
	Path: HealthHistoryPath, Title: "Alarm history", Kind: schema.Collection, View: true,
	Help: "Alarms raised, cleared, changed in severity and acknowledged, newest first. Read from the audit log. Filter with since (a time) and kind.",
	Status: []schema.StatusField{
		{Name: "time", Type: schema.String(64), Help: "When it happened, UTC."},
		{Name: "kind", Type: schema.String(256), Help: "The alarm's id: its kind, and what it is about after a colon where there is one."},
		{Name: "event", Type: schema.Enum("raised", "cleared", "severity", "acknowledged", "unacknowledged"), Help: "What happened."},
		{Name: "severity", Type: schema.String(32), Help: "Its severity then. For a change, the new one."},
		{Name: "detail", Type: schema.String(4096), Help: "The cause at the time, or the comment of an acknowledgement."},
		{Name: "user", Type: schema.String(64), Help: "Who, for an acknowledgement. The box itself otherwise."},
	},
}

// HealthSettings is /system/health/settings. Its settings arrive with the sensors; for now it holds
// the counts the top bar and the login summary read.
var HealthSettings = schema.Object{
	Path: HealthSettingsPath, Title: "Health settings", Kind: schema.Singleton,
	Help: "How the box watches its own hardware and memory, and the count of alarms by severity. Acknowledged alarms are not counted.",
	Fields: []schema.Field{
		{Name: "sensor-interval", Type: schema.Duration(10*time.Second, 10*time.Minute), Default: "30s", Impact: live, Group: "Sensors", Help: "How often sensors, memory and the error counters are read."},
		{Name: "memory-warn", Type: schema.Or(schema.Int(1, 50), "none"), Default: 10, Impact: live, Group: "Memory", Help: "Percent of memory available below which a warning is raised, after three readings in a row. none turns the alarm off."},
		{Name: "ecc", Type: schema.Bool, Default: true, Impact: live, Group: "Sensors", Help: "Watch the memory controller's error counts, where a driver is loaded."},
		{Name: "throttle", Type: schema.Bool, Default: true, Impact: live, Group: "Sensors", Help: "Raise an alarm when the processor slows itself down to stay cool."},
		{Name: "drift-alarm-after", Type: schema.Or(schema.Duration(time.Minute, 24*time.Hour), "none"), Default: "10m", Impact: live, Group: "Drift", Help: "How long a difference the box cannot put right may stand before it is an alarm."},
	},
	Status: []schema.StatusField{
		{Name: "count-critical", Type: schema.Gauge("count"), Help: "Unacknowledged critical alarms."},
		{Name: "count-error", Type: schema.Gauge("count"), Help: "Unacknowledged error alarms."},
		{Name: "count-warning", Type: schema.Gauge("count"), Help: "Unacknowledged warning alarms."},
		{Name: "count-info", Type: schema.Gauge("count"), Help: "Unacknowledged info alarms."},
		{Name: "acknowledged", Type: schema.Gauge("count"), Help: "Acknowledged alarms."},
		{Name: "highest", Type: schema.String(16), Help: "The highest severity among unacknowledged alarms, or none."},
		{Name: "last-change", Type: schema.Time, Help: "When an alarm last started, ended or changed severity."},
		{Name: "peer", Type: schema.String(128), Help: "On a pair: the other box's highest alarm severity and counts, from its last heartbeat. not a pair, or not reported, otherwise."},
	},
}

// sensorLimit is a sensor's limit: a finite number, optionally signed and with decimals. Text that is not
// one would be ignored with no word, and nan or inf would be a limit no reading passes.
var sensorLimit = withSample(schema.Matching(16, `^-?[0-9]{1,9}(\.[0-9]{1,6})?$`, "must be a number in the sensor's unit, such as 85 or 72.5, with no unit written"), "75")

func withSample(t schema.StringType, s string) schema.StringType { t.Sample = s; return t }

// HealthSensor is /system/health/sensor: one sensor's own limits, which replace the driver's.
var HealthSensor = schema.Object{
	Path: HealthSensorPath, Title: "Sensor limits", Kind: schema.Collection, Key: "sensor",
	Help: "A sensor's own limits. A sensor is named name/device/input, such as coretemp/coretemp.0/Package id 0, because the kernel's numbering changes between boots; a thermal zone is thermal/<type>.",
	Fields: []schema.Field{
		{Name: "sensor", Type: schema.String(128), Required: true, Impact: live, Group: general, Help: "The sensor, as /system/health/sensor-reading lists it."},
		{Name: "warn", Type: sensorLimit, Impact: live, Group: general, Help: "A number in the sensor's unit. Replaces the driver's own maximum or the first passive trip point."},
		{Name: "crit", Type: withSample(sensorLimit, "90"), Impact: live, Group: general, Help: "A number in the sensor's unit, above warn. Replaces the driver's critical limit."},
		{Name: "ignore", Type: schema.Bool, Default: false, Impact: live, Group: general, Help: "For a sensor that reads nonsense or is not fitted, such as the fan header of a fanless board or a chassis switch the case has no switch for: it is shown, as ignored, and never raises an alarm. An alarm it had clears at the next reading."},
	},
}

// HealthSensorReading is /system/health/sensor-reading: every sensor as it was last read.
var HealthSensorReading = schema.Object{
	Path: HealthSensorReadingPath, Title: "Sensors", Kind: schema.Collection, View: true,
	Help: "Every temperature, fan, voltage and thermal zone the box can read, with the limits it is judged against.",
	Status: []schema.StatusField{
		{Name: "sensor", Type: schema.String(128), Help: "name/device/input, or thermal/<type>."},
		{Name: "type", Type: schema.Enum("temp", "fan", "in", "power", "curr", "intrusion", "thermal-zone"), Help: "What it measures."},
		{Name: "label", Type: schema.String(64), Help: "The label the driver gives it, such as Package id 0 or fan1."},
		{Name: "value", Type: schema.String(32), Help: "The reading now, in the unit shown."},
		{Name: "unit", Type: schema.String(8), Help: "C, RPM, V, W, A or none."},
		{Name: "warn", Type: schema.String(32), Help: "The warning limit and where it came from: override, driver, trip point or none."},
		{Name: "crit", Type: schema.String(32), Help: "The critical limit and where it came from."},
		{Name: "alarm", Type: schema.Bool, Help: "Whether the driver itself flags this sensor as out of range, whatever the limits here say."},
		{Name: "judged", Type: schema.Bool, Help: "Whether it is judged against a limit. A sensor with none, an ignored one and one with no probe is shown and never alarms."},
		{Name: "ignored", Type: schema.Bool, Help: "Whether the sensor is set to be ignored: it raises no alarm, whatever it reads."},
		{Name: "ignore-comment", Type: schema.String(256), Help: "Why the sensor is ignored, as written when it was set."},
		{Name: "no-probe", Type: schema.Bool, Help: "Whether the reading is what an input with nothing wired to it gives, such as -70 C. The value is left empty, and the sensor never alarms."},
		{Name: "reading-time", Type: schema.String(64), Help: "When the sensor was last read, UTC."},
	},
}
