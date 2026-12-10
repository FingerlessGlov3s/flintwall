package system

import "flintwall.org/flintwall/internal/schema"

// Paths of the snapshot objects.
const (
	SnapshotPath         = "/system/snapshot"
	SnapshotSettingsPath = "/system/snapshot/settings"
)

var snapName = schema.String(128)

// Snapshot is /system/snapshot: the snapshots of the config and data datasets, one row each. It is a view,
// because snapshots are not configuration: a config rollback or a backup restore does not add or remove
// one.
var Snapshot = schema.Object{
	Path: SnapshotPath, Title: "Snapshots", Kind: schema.Collection, View: true,
	Help: "ZFS snapshots of the config and data datasets. A backstop for the commit log, not a replacement for it. The schedule is /system/snapshot/settings.",
	Status: []schema.StatusField{
		{Name: "name", Type: snapName, Help: "The dataset and the snapshot, as dataset@snapshot."},
		{Name: "dataset", Type: schema.String(128), Help: "config, state, log, metrics, addon:<name> or container:<name>."},
		{Name: "boot-environment", Type: schema.String(64), Help: "For config: the boot environment whose config it is."},
		{Name: "created", Type: schema.Time, Help: "When the snapshot was taken, UTC."},
		{Name: "used", Type: schema.Gauge("bytes"), Help: "Bytes held only by this snapshot, which deleting it would free."},
		{Name: "referenced", Type: schema.Gauge("bytes"), Help: "Bytes the dataset held then."},
		{Name: "written", Type: schema.Gauge("bytes"), Help: "Bytes that changed since the one before: the cost of keeping it."},
		{Name: "origin", Type: schema.Enum("manual", "schedule", "update", "addon", "container", "other"), Help: "What took it. other is one nothing here took, and is never removed by retention."},
		{Name: "revision", Type: schema.String(32), Help: "The commit revision at the time, for config."},
		{Name: "comment", Type: schema.String(512), Help: "An operator's note."},
		{Name: "holds", Type: schema.String(256), Help: "What keeps it from being removed."},
		{Name: "clones", Type: schema.String(256), Help: "Datasets made from it."},
		{Name: "by", Type: schema.String(64), Help: "The user who took it, or the box itself for one it took on its own."},
	},
	Actions: []schema.Action{
		{Name: "add", Scope: schema.ScopeObject, Help: "Takes a snapshot now. One command takes every dataset, so they are taken together.", Args: []schema.Field{
			{Name: "dataset", Type: schema.String(512), Default: "config", Help: "config, state, log, metrics, addon:<name> or container:<name>, a comma-separated list of them, or all."},
			{Name: "name", Type: snapName, Help: "A name. Empty makes one from the time. It cannot hold @ or /, or start with fw-, update- or pre-."},
			{Name: "comment", Type: schema.String(512), Help: "A note to keep with the snapshot."},
		}},
		{Name: "remove", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Deletes a snapshot. Refused for one that is held, or that a boot environment or a clone depends on.", Args: []schema.Field{
			{Name: "name", Type: snapName, Required: true, Help: "The snapshot, as listed."},
		}},
		{Name: "hold", Scope: schema.ScopeObject, Help: "Keeps a snapshot past retention.", Args: []schema.Field{
			{Name: "name", Type: snapName, Required: true, Help: "The snapshot, as listed."},
		}},
		{Name: "release", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Lets retention have the snapshot again.", Args: []schema.Field{
			{Name: "name", Type: snapName, Required: true, Help: "The snapshot, as listed."},
		}},
		{Name: "comment", Scope: schema.ScopeObject, Help: "Sets a snapshot's note.", Args: []schema.Field{
			{Name: "name", Type: snapName, Required: true, Help: "The snapshot, as listed."},
			{Name: "text", Type: schema.String(512), Required: true, Help: "The note."},
		}},
		{Name: "restore", Run: schema.RunJob, Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Config goes through the commit pipeline as a new commit, with the usual preview. An addon's dataset, or a container's root and volumes together, is rolled back with it stopped and started again. State, log and metrics are refused: state holds the security floor and other records that must never go back.", Args: []schema.Field{
			{Name: "name", Type: snapName, Required: true, Help: "The snapshot, as listed."},
			{Name: "candidate", Type: schema.String(64), Help: "For config: the candidate to stage the snapshot's config in. Empty makes a new one."},
			{Name: "ack", Type: schema.String(64), Help: "destroy-newer for a dataset with newer snapshots, which a rollback destroys; auth for a config restore that changes users, passwords, keys or tokens."},
		}},
	},
}

// SnapshotSettings is /system/snapshot/settings: the schedule.
var SnapshotSettings = schema.Object{
	Path: SnapshotSettingsPath, Title: "Snapshot schedule", Kind: schema.Singleton,
	Help: "Hourly snapshots are at the top of the hour in UTC; daily, weekly (Sunday) and monthly (the 1st) at midnight in the box's zone. One snapshot serves every period it falls in. Retention removes only the snapshots this schedule took.",
	Fields: []schema.Field{
		{Name: "hourly-keep", Type: schema.Int(0, 168), Default: 48, Impact: live, Group: general, Help: "How many hourly snapshots of config to keep."},
		{Name: "daily-keep", Type: schema.Int(0, 365), Default: 30, Impact: live, Group: general, Help: "How many daily config snapshots to keep, taken at midnight in the box's zone. 0 keeps none."},
		{Name: "weekly-keep", Type: schema.Int(0, 104), Default: 0, Impact: live, Group: general, Help: "How many weekly config snapshots to keep, taken on Sunday at midnight. 0 keeps none."},
		{Name: "monthly-keep", Type: schema.Int(0, 120), Default: 0, Impact: live, Group: general, Help: "How many monthly config snapshots to keep, taken on the 1st at midnight. 0 keeps none."},
		{Name: "include-state", Type: schema.Bool, Default: false, Impact: live, Group: general, Help: "Take the state dataset on the schedule too."},
	},
}
