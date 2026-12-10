package system

import "flintwall.org/flintwall/internal/schema"

// ClockPath is /system/clock.
const ClockPath = "/system/clock"

// Clock is /system/clock: the box's time zone, the clock as the kernel and the RTC see it, and setting
// the time by hand. Synchronisation is /system/ntp/client.
var Clock = schema.Object{
	Path: ClockPath, Title: "Clock", Kind: schema.Singleton,
	Help: "The time zone, the clock as the kernel and the hardware clock see it, and setting the time by hand. The zone is for people and for schedules: the daemons the box runs keep UTC.",
	Fields: []schema.Field{
		{Name: "time-zone-name", Type: schema.Matching(64, `^[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+){0,2}$`, "must be a zone name such as Europe/London or UTC").AsTimezone(),
			Default: "UTC", Impact: live, Group: general, Help: "An IANA zone name, case sensitive. Schedules, time rules and displayed times move at once; running daemons are untouched."},
	},
	Status: []schema.StatusField{
		{Name: "time", Type: schema.String(16), Help: "The time in the box's zone."},
		{Name: "date", Type: schema.String(16), Help: "The date in the box's zone."},
		{Name: "gmt-offset", Type: schema.String(16), Help: "The zone's offset from UTC now."},
		{Name: "dst-active", Type: schema.Bool, Help: "Whether the zone is on summer time."},
		{Name: "next-transition", Type: schema.String(64), Help: "When the zone's offset next changes, and to what. Empty for a zone that does not change."},
		{Name: "synced", Type: schema.Bool, Help: "Whether the time client says it is synchronised. Left out when it could not be read."},
		{Name: "kernel-sync", Type: schema.Bool, Help: "Whether the kernel says the clock is synchronised: what every other process sees. Left out when it could not be read."},
		{Name: "max-error", Type: schema.String(32), Help: "The kernel's bound on how wrong the clock can be."},
		{Name: "est-error", Type: schema.String(32), Help: "The kernel's estimate of how wrong it is."},
		{Name: "tai-offset", Type: schema.Timespan("s"), Help: "Seconds the kernel adds to UTC to get atomic time. Left out when it could not be read."},
		{Name: "rtc-present", Type: schema.Bool, Help: "Whether the box has a hardware clock."},
		{Name: "rtc-time", Type: schema.String(64), Help: "The hardware clock's time, in UTC."},
		{Name: "rtc-offset", Type: schema.String(32), Help: "How far the hardware clock is from the system clock."},
		{Name: "rtc-battery", Type: schema.String(64), Help: "The hardware clock's battery, where the driver says. Not reported otherwise."},
		{Name: "clock-source", Type: schema.String(32), Help: "The kernel's time source. One that falls back from the processor's counter may drift."},
		{Name: "time-source-at-boot", Type: schema.Enum("rtc", "floor", "none", "unknown"), Help: "Where the clock came from before the time client: the hardware clock, the floor (the image's build time or the last time the core saw), or nothing."},
		{Name: "tzdata", Type: schema.String(64), Help: "The version of the zone database."},
		{Name: "leap-list-expires", Type: schema.String(64), Help: "When the leap second list the image carries runs out."},
	},
	Actions: []schema.Action{
		{Name: "set", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Sets the time once. While the time client is synchronised it is refused unless force is yes; otherwise the client takes the time as a reference; with it stopped, the clock is set directly. Audited with the old and new times.", Args: []schema.Field{
			{Name: "time", Type: schema.Matching(40, `^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(:[0-9]{2})?(Z|[+-][0-9]{2}:[0-9]{2})?$`, "must be a time such as 2026-01-02T15:04:05Z; with no offset it is read in the box's zone").WithSample("2027-01-31T12:00:00Z"), Required: true, Help: "The time to set."},
			{Name: "force", Type: schema.Bool, Default: false, Help: "Even while the time client is synchronised, which will then pull the clock back."},
		}},
		{Name: "release-retention", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Lets, once, each place whose age cut is refused because it would remove more than half of what the place holds make that cut at its next pass (the retention-held alarm names them): what the cut removes is gone. A cut held by a forward step of the clock is not lifted: put the clock right, or it goes ahead after a day. Without this a refusal that has stood 7 days on the same place is accepted by itself. Audited with the places lifted."},
		{Name: "sync-rtc", Scope: schema.ScopeObject, Help: "Writes the system time to the hardware clock now. Refused with no hardware clock."},
	},
}
