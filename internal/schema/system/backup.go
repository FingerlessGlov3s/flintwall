package system

import (
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/backup/remote"
	"flintwall.org/flintwall/internal/schema"
)

// Backup's paths (A-313, A-503).
const (
	BackupPath       = "/system/backup"
	BackupTargetPath = "/system/backup/target"
)

var (
	bkStr   = schema.String(1 << 12)
	bkCount = schema.Int(0, 1<<40)
	bkList  = schema.List(schema.String(512), 0)
	bkName  = schema.Matching(32, `^[A-Za-z0-9][A-Za-z0-9_-]*$`, "must be letters, digits, - and _, starting with a letter or digit")
)

// backupPassphrase is the passphrase every backup is sealed under: at least backup.MinPassphrase bytes.
var backupPassphrase = schema.SecretType{Check: func(plain []byte) error {
	if len(plain) < backup.MinPassphrase {
		return errString("must be at least 12 bytes")
	}
	return nil
}}

// sftpKey is the SFTP login key, made on the box, with its public half as the fingerprint to put in
// the server's authorized_keys. The private half is never shown.
var sftpKey = schema.SecretType{
	Fingerprint: func(plain []byte) string {
		pub, err := remote.PublicKey(plain)
		if err != nil {
			return ""
		}
		return pub
	},
	Check: func(plain []byte) error {
		if _, err := remote.PublicKey(plain); err != nil {
			return errString("must be an OpenSSH or PEM private key")
		}
		return nil
	},
	Generate: remote.NewKey, AutoOnAdd: true, AllowNone: true,
}

// hostKey is a server's public key as authorized_keys writes it, without the comment, so the same
// key written two ways is one value.
var hostKey = sample(schema.Canonical(2048, func(s string) (string, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(s)))
	if err != nil {
		return "", errString("must be a public key as authorized_keys has it, such as ssh-ed25519 AAAA..., from ssh-keyscan or the server's host key file")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), nil
}), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl")

// s3Endpoint is https://host[:port] or http://host[:port].
var s3Endpoint = sample(schema.Canonical(512, func(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errString("must be https://host[:port] or http://host[:port], with nothing after the host")
	}
	return u.Scheme + "://" + u.Host, nil
}), "https://s3.example.net")

var s3Bucket = schema.Matching(255, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be letters, digits, dots, hyphens and underscores")

var hhmm = schema.Matching(5, `^([01][0-9]|2[0-3]):[0-5][0-9]$`, "must be a time of day, HH:MM").WithSample("04:00")

func bst(name, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: bkStr, Help: help}
}

// Backup is how backups are made and kept: the passphrase they're sealed under, a schedule, one on
// each commit, and how many are kept on the box. Where else they go is /system/backup/target.
var Backup = schema.Object{
	Path: BackupPath, Title: "Backup", Kind: schema.Singleton,
	Help: "Backups of the configuration, sealed under a passphrase, kept on the box and pushed off it to the targets. A backup never holds the master key: on a new box, restoring puts the secrets under that box's own key.",
	Fields: []schema.Field{
		{Name: "passphrase", Type: backupPassphrase, Impact: live, Group: "Backup", Guard: schema.GuardSecrets,
			Help: "Write-only, at least 12 bytes. Every backup is sealed under it, and nothing can be read back without it. Lose it and the backups are lost, so keep it away from the box. Scheduled and on-commit backups need it set. While the backups carry secrets or volumes, changing it needs backup-secrets."},
		{Name: "include-secrets", Type: schema.Bool, Default: false, Impact: live, Group: "Backup", Guard: schema.GuardSecrets,
			Help: "Put the secrets in scheduled and on-commit backups, sealed under the passphrase. Without them a restore needs every secret entered again. Turning it on needs backup-secrets, as taking a backup with secrets by hand does."},
		{Name: "schedule", Type: schema.Bool, Default: false, Impact: live, Group: "Schedule",
			Help: "Make a backup every schedule-interval."},
		{Name: "schedule-interval", Type: schema.Duration(time.Hour, 30*24*time.Hour), Default: "1d", Impact: live, Group: "Schedule",
			Help: "Time between scheduled backups. Runs fall on schedule-time and then every interval from it, in the box's time zone."},
		{Name: "schedule-time", Type: hhmm, Default: "03:00", Impact: live, Group: "Schedule",
			Help: "The time of day a scheduled run falls on, in the box's time zone."},
		{Name: "on-change", Type: schema.Bool, Default: false, Impact: live, Group: "Schedule",
			Help: "Make a backup after each commit, a few seconds after the last of a burst of them."},
		{Name: "backup-datasets", Type: schema.Set(schema.Ref("/container/mount"), 64), Impact: live, Group: "Backup", Guard: schema.GuardSecrets,
			Help: "Container mounts of type dataset whose data goes in the backups: each backup holds a copy of the newest snapshot of each, so it is as old as that snapshot, and the status lists them with their sizes before a backup is made. Empty puts none in. Scheduled backups and backups by hand include them; the ones after a commit do not, as a commit would copy the data again. A backup with volumes needs backup-secrets, as a container may keep secrets in its data. There is no limit on their size but the box's disk: the backup is written to the box as a stream and pushed from there, and one that would not fit, with a margin, is refused before it starts. Restoring them is the restore-datasets action."},
		{Name: "local-keep", Type: schema.Int(1, 100), Default: 10, Impact: live, Group: "Backup",
			Help: "Backups kept on the box. Older ones are removed when a new one is made, and only this box's own files are."},
	},
	Status: []schema.StatusField{
		{Name: "dataset-sizes", Type: bkList, Help: "The volumes in backup-datasets as the next backup would take them: container and mount, the snapshot it would send, when that was taken, and the size of the copy in bytes. A volume that can't go in says why, and a backup with one is refused."},
		schema.StatusField{Name: "last-run", Type: schema.Time, Help: "When the last run began, UTC."},
		bst("last-result", "ok, or failed with why, for the box's own copy and every target."),
		bst("next-run", "When the next scheduled run falls, UTC, or empty with the schedule off."),
		{Name: "local-count", Type: schema.Gauge("count"), Help: "Backups on the box."},
		{Name: "local-bytes", Type: schema.Gauge("bytes"), Help: "Disk space they use on the box, in bytes."},
		{Name: "backups", Type: bkList, Help: "The backups on the box, newest first: name, size, time, revision, and whether it has secrets."},
	},
	Actions: []schema.Action{
		{Name: "run-now", Run: schema.RunJob, Cancel: true, Scope: schema.ScopeObject, Help: "Make a backup now, keep it on the box and push it to every enabled target. Needs the passphrase set; with include-secrets it also needs backup-secrets."},
		{Name: "create", Run: schema.RunJob, Cancel: true, Scope: schema.ScopeObject, Help: "Make a backup on the box without pushing it. The passphrase is the configured one unless given.", Args: []schema.Field{
			{SecretText: true, Name: "passphrase", Type: schema.String(1024), Help: "The passphrase to seal this backup under. Empty uses the configured one."}, {Name: "include-secrets", Type: schema.Bool, Help: "Put the secrets in this backup, sealed under the passphrase. Needs backup-secrets. Empty follows the include-secrets setting."},
			{Name: "include-datasets", Type: schema.Bool, Help: "Put the volumes of backup-datasets in this backup. Needs backup-secrets. Empty includes them when backup-datasets names any."}}},
		{Name: "list", Shows: schema.ShowsLines, ShowsKey: "backups", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Lists the backups on the box."},
		{Name: "download", Also: []schema.Need{{Perm: "backup-secrets"}}, Scope: schema.ScopeObject, Result: schema.ResultFile, Help: "Gives a backup from the box as a file to fetch, of any size, to keep elsewhere. The answer names the file and where to fetch it from for ten minutes, by the session that asked; the CLI fetches it itself and saves it. Needs backup-secrets, as the file is only as safe as its passphrase.", Args: []schema.Field{
			{Name: "file", Type: bkStr, Required: true, Help: "The backup's file name, as the backups list shows it."}}},
		{Name: "upload", Scope: schema.ScopeObject, Upload: true, Help: "Puts a backup file on the box in chunks. Offset 0 starts the file; each later chunk's offset is where the file now ends, and a wrong one is refused with the size held, so a client carries on from there. The file is refused on its first bytes if it is not a backup of a version this image reads, and refused if one of that name is on the box. done=yes closes it. The passphrase isn't needed until it's restored. Over SSH, upload file=<name> with no data reads standard input and sends the chunks itself.", Args: []schema.Field{
			{Name: "file", Type: bkStr, Required: true, Help: "The file name to keep it under on the box. Refused if one of that name exists."},
			{Name: "offset", Type: schema.Int(0, 1<<40), Default: 0, Help: "Where this chunk starts in the file."},
			{Name: "data", Type: schema.String(12 << 20), Help: "The chunk, as base64, at most 8 MiB before encoding."},
			{Name: "done", Type: schema.Bool, Default: false, Help: "This is the last chunk: close the file."},
			{Name: "sha256", Type: sha256Hex, Help: "With done, the whole file's SHA-256 in hex: a file that doesn't match is deleted."}}},
		{Name: "delete", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Removes a backup from the box.", Args: []schema.Field{{Name: "file", Type: bkStr, Required: true, Help: "The backup's file name, as the backups list shows it."}}},
		{Name: "restore-preview", Scope: schema.ScopeObject, Result: schema.ResultCandidate, Help: "Loads a backup into a candidate and shows the diff, applying nothing. The secrets in it go under this box's own master key. A wrong passphrase loads nothing. Commit the candidate to restore; restore-personal then returns the users' preferences and TOTP enrolments.", Args: []schema.Field{
			{Name: "candidate", Type: schema.String(64), Help: "The candidate to load the backup into. The CLI fills in the one it has open; empty makes a new one, which the result names."}, {Name: "file", Type: bkStr, Required: true, Help: "The backup's file name, on the box or at the target."},
			{SecretText: true, Name: "passphrase", Type: schema.String(1024), Required: true, Help: "The passphrase the backup was sealed under."},
			{Name: "target", Type: bkStr, Help: "Read the file from this backup target instead of the box. Empty is the box."}, {Name: "keep-node-specific", Type: schema.Bool, Help: "Leave this box's own node-specific settings as they are, rather than taking the backup's. Use it when restoring one box's backup onto another."}}},
		{Name: "restore-datasets", Run: schema.RunJob, Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Puts the container volumes of a backup back, into the mounts that have the same ids, so run it after the restored config is committed. Each volume is received first while its container runs; once the whole file has been read and checked, each container with a volume in the backup is stopped, its volume replaced by the backup's copy, and the container started again if it was running. A volume whose dataset is not there yet, as on a box whose containers have not started, is made as the container manager makes it. A damaged or cut file, or a volume that can't be received, changes nothing. Needs write permission and backup-secrets.", Args: []schema.Field{
			{Name: "file", Type: bkStr, Required: true, Help: "The backup's file name, on the box or at the target."}, {SecretText: true, Name: "passphrase", Type: schema.String(1024), Required: true, Help: "The passphrase the backup was sealed under."},
			{Name: "target", Type: bkStr, Help: "Read the file from this backup target instead of the box. Empty is the box."}}},
		{Name: "restore-personal", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Puts back the users' preferences and, from a backup with secrets, their TOTP enrolments, for the users this box has now. Needs write permission, and backup-secrets when the backup holds TOTP enrolments.", Args: []schema.Field{
			{Name: "file", Type: bkStr, Required: true, Help: "The backup's file name, on the box or at the target."}, {SecretText: true, Name: "passphrase", Type: schema.String(1024), Required: true, Help: "The passphrase the backup was sealed under."},
			{Name: "target", Type: bkStr, Help: "Read the file from this backup target instead of the box. Empty is the box."}}},
	},
	Validate: func(c *schema.RowCheck) {
		pass := !c.Row.Get("passphrase").IsZero()
		if !pass && (c.Get("schedule").Bool() || c.Get("on-change").Bool()) {
			c.Error("E-BAK-1", "passphrase", "required", "scheduled and on-commit backups are sealed under the passphrase: set it")
		}
		if !pass && c.Get("include-secrets").Bool() {
			c.Error("E-BAK-2", "include-secrets", "passphrase", "include-secrets needs the passphrase to seal them under")
		}
		for _, id := range c.Row.Get("backup-datasets").Items() {
			if m, ok := c.Config.Row("/container/mount", id.Str()); ok && m.Get("type").Str() == "tmpfs" {
				c.Error("E-BAK-8", "backup-datasets", "tmpfs", "backup-datasets names the mount "+m.Get("name").Str()+", which is memory and has no dataset: name a mount of type dataset")
			}
		}
		remoteOn := false
		for _, t := range c.Config.Rows(BackupTargetPath) {
			if en := t.Get("push"); en.IsZero() || en.Bool() {
				remoteOn = true
			}
		}
		if (c.Get("schedule").Bool() || c.Get("on-change").Bool()) && !remoteOn {
			c.Warn("W-BAK-1", "schedule", "local-only", "backups are kept only on this box: a dead disk loses them with the configuration. Add a target")
		}
		if (c.Get("schedule").Bool() || c.Get("on-change").Bool()) && !c.Get("include-secrets").Bool() {
			c.Notice("N-BAK-1", "include-secrets", "no-secrets", "scheduled backups have no secrets, so a restore needs every secret entered again")
		}
	},
}

// BackupTarget is somewhere backups are pushed to.
var BackupTarget = schema.Object{
	Path: BackupTargetPath, Title: "Backup targets", Kind: schema.Collection, Key: "name", Guard: schema.GuardSecrets,
	Help:     "A place backups are pushed to after each run: an SFTP server or S3-compatible storage. Each keeps its own number of backups, and only this box's own files are ever removed. While the backups carry secrets or volumes, adding, changing or removing a target needs backup-secrets.",
	Validate: validateBackupTarget,
	Fields: []schema.Field{
		{Name: "name", Type: bkName, Required: true, Impact: live, Group: "Target", Help: "The target's name, which status and logs show."},
		{Name: "type", Type: schema.Enum("sftp", "s3"), Required: true, Impact: live, Group: "Target", Help: "sftp is a directory on an SSH server. s3 is a bucket on S3-compatible storage."},
		{Name: "push", Type: schema.Bool, Default: true, Impact: live, Group: "Target", Help: "Push backups to it. A target that is not pushed to keeps what it has and is not contacted, and stays listed so it can be restored from. To keep the row but not use it at all, set disabled."},
		{Name: "keep", Type: schema.Int(1, 100000), Default: 30, Impact: live, Group: "Target", Help: "Backups kept at the target. After a push, this box's older ones are removed, and nothing else."},
		{Name: "timeout", Type: schema.Duration(5*time.Second, time.Hour), Default: "1m", Impact: live, Group: "Target", Help: "How long a connection or request may take."},
		{Name: "src-address", Type: AddressOrInterface, Impact: live, Group: "Target", Help: "The source address: an address of this box, or an interface's name, whose address of the server's family it follows. Empty is the route's own."},

		{Name: "sftp-host", Type: schema.HostOrIP, Impact: live, Group: "SFTP", When: &schema.When{Field: "type", Is: []any{"sftp"}}, Help: "The server: an address or a name, looked up at each push, on both families."},
		{Name: "sftp-port", Type: schema.Int(1, 65535), Default: 22, Impact: live, Group: "SFTP", When: &schema.When{Field: "type", Is: []any{"sftp"}}, Help: "The server's port."},
		{Name: "sftp-user", Type: schema.String(128), Impact: live, Group: "SFTP", When: &schema.When{Field: "type", Is: []any{"sftp"}}, Help: "The user to log in as."},
		{Name: "sftp-key", Type: sftpKey, Impact: live, Group: "SFTP", When: &schema.When{Field: "type", Is: []any{"sftp"}},
			Help: "Write-only. Made on the box when the target is added, an ed25519 key: its public half is shown as the field's fingerprint, to put in the server's authorized_keys. Write a key of your own, or none to use only a password."},
		{Name: "sftp-password", Type: schema.Secret, Impact: live, Group: "SFTP", When: &schema.When{Field: "type", Is: []any{"sftp"}}, Help: "Write-only. Tried after the key, for a server that has no key for this box."},
		{Name: "sftp-host-key", Type: hostKey, Impact: live, Group: "SFTP", When: &schema.When{Field: "type", Is: []any{"sftp"}},
			Help: "Required. The server's public key, as ssh-keyscan or authorized_keys writes it. Any other key is refused: there's no trust on first use, so the box can't be talked into sending its backups elsewhere."},
		{Name: "sftp-path", Type: schema.String(1024), Impact: live, Group: "SFTP", When: &schema.When{Field: "type", Is: []any{"sftp"}}, Help: "The directory backups go in, which must exist. Empty is the login directory."},

		{Name: "s3-endpoint", Type: s3Endpoint, Impact: live, Group: "S3", When: &schema.When{Field: "type", Is: []any{"s3"}}, Help: "https://host[:port], or http:// for a server on a network you trust: the backup is sealed whatever the transport, but the requests aren't hidden."},
		{Name: "s3-region", Type: schema.String(64), Default: "us-east-1", Impact: live, Group: "S3", When: &schema.When{Field: "type", Is: []any{"s3"}}, Help: "The region requests are signed for."},
		{Name: "s3-bucket", Type: s3Bucket, Impact: live, Group: "S3", When: &schema.When{Field: "type", Is: []any{"s3"}}, Help: "The bucket, which must exist."},
		{Name: "s3-prefix", Type: schema.String(512), Impact: live, Group: "S3", When: &schema.When{Field: "type", Is: []any{"s3"}}, Help: "Put in front of every file's name, such as box1/. Must not start with a slash."},
		{Name: "s3-access-key", Type: schema.String(256), Impact: live, Group: "S3", When: &schema.When{Field: "type", Is: []any{"s3"}}, Help: "The access key id."},
		{Name: "s3-secret-key", Type: schema.Secret, Impact: live, Group: "S3", When: &schema.When{Field: "type", Is: []any{"s3"}}, Help: "The S3 secret access key, write-only. Stored encrypted."},
		{Name: "s3-path-style", Type: schema.Bool, Default: true, Impact: live, Group: "S3", When: &schema.When{Field: "type", Is: []any{"s3"}}, Help: "Put the bucket in the path, as every S3-compatible server takes. Off puts it in the host name, which needs a name and not an address."},
		{Name: "s3-ca-certificate", Type: schema.Text(1 << 16), Impact: live, Group: "S3", When: &schema.When{Field: "type", Is: []any{"s3"}}, Help: "PEM. The CA that signed the server's certificate, for a server with a private CA. Empty uses the system's."},
	},
	Status: []schema.StatusField{
		schema.StatusField{Name: "state", Type: schema.StateWords("never-run=off,ok=ok,failed=error,off=off"), Help: "never-run, ok, failed or off."},
		schema.StatusField{Name: "last-run", Type: schema.Time, Help: "When it was last pushed to, UTC."},
		schema.StatusField{Name: "last-success", Type: schema.Time, Help: "When a push last worked, UTC."},
		schema.StatusField{Name: "last-error", Type: schema.FromNetwork(bkStr), Help: "Why the last push failed."},
		bst("last-file", "The file last pushed."),
		{Name: "last-size", Type: schema.Gauge("bytes"), Help: "Its size in bytes."},
		{Name: "files", Type: schema.Gauge("count"), Help: "This box's backups at the target after the last push."},
		{Name: "pruned", Type: schema.Gauge("count"), Help: "Files removed by the last push."},
	},
	Actions: []schema.Action{
		{Name: "test", Scope: schema.ScopeRow, Help: "Connects, lists the directory, and writes, reads and removes a small file, to show the target works without waiting for a run."},
		{Name: "list", Shows: schema.ShowsLines, ShowsKey: "files", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow, Help: "Lists the files at the target."},
		{Name: "run-now", Run: schema.RunJob, Cancel: true, Scope: schema.ScopeRow, Help: "Make a backup now and push it to this target alone."},
	},
}

func validateBackupTarget(c *schema.RowCheck) {
	if bak, ok := c.Config.Row(BackupPath, schema.SingletonID); !ok || bak.Get("passphrase").IsZero() {
		if c.Get("push").Bool() {
			c.Error("E-BAK-3", "push", "passphrase", "backups are sealed under the passphrase in /system/backup: set it before a target is on")
		}
	}
	need := func(field string) {
		if c.Row.Get(field).IsZero() {
			c.Error("E-BAK-4", field, "required", field+" is needed for a "+c.Get("type").Str()+" target")
		}
	}
	switch c.Get("type").Str() {
	case "sftp":
		need("sftp-host")
		need("sftp-user")
		need("sftp-host-key")
		if c.Row.Get("sftp-key").IsZero() && c.Row.Get("sftp-password").IsZero() {
			c.Error("E-BAK-5", "sftp-key", "credential", "an SFTP target needs a key or a password")
		}
		if !c.Row.Get("sftp-password").IsZero() && c.Row.Get("sftp-key").IsZero() {
			c.Notice("N-BAK-2", "sftp-password", "password", "a key is safer than a password: write sftp-key auto")
		}
	case "s3":
		need("s3-endpoint")
		need("s3-bucket")
		need("s3-access-key")
		need("s3-secret-key")
		if strings.HasPrefix(c.Get("s3-endpoint").Str(), "http://") {
			c.Notice("N-BAK-3", "s3-endpoint", "plain", "plain HTTP: the backup is sealed, but the requests and the bucket's listing are open to anyone on the path")
		}
		if strings.HasPrefix(c.Get("s3-prefix").Str(), "/") {
			c.Error("E-BAK-6", "s3-prefix", "slash", "the prefix must not start with a slash")
		}
		if !c.Get("s3-path-style").Bool() {
			if h := strings.TrimPrefix(strings.TrimPrefix(c.Get("s3-endpoint").Str(), "https://"), "http://"); strings.HasPrefix(h, "[") || strings.Trim(h, "0123456789.:") == "" {
				c.Error("E-BAK-7", "s3-path-style", "address", "a bucket in the host name needs the endpoint to be a name, not an address")
			}
		}
	}
}
