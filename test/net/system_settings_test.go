package nettest

import (
	"encoding/base64"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
)

// T-APPLY-4 for /system: each setting set, then read back from what the box really holds, by
// TestEverySystemSetting. sshd's config through sshd -T, the account files, the login cache the
// helpers read, a password's hash there without the value, and the shell's environment. This
// file builds anywhere, so TestSystemSettingsAreAccountedFor runs off the lab.

// sysCase is one setting and where it's read back. read names the reader:
//
//	sshd:<keyword>          sshd -T's value, for a session from 192.0.2.10
//	sshd-out:<keyword>      the same, from 198.51.100.10, outside the case's prefixes
//	penalty:<keyword>       one keyword of sshd -T's persourcepenalties
//	user:<json field>       the login cache's entry for user lab
//	key:<json field>        that entry's first key
//	root:<json field>       the first key of the login cache's root section, empty without one
//	lockout:<json field>    the login cache's lockout
//	cache:<json field>      the login cache itself
//	passwd                  lab's line in the account files' passwd, its name and shell
//	hash                    whether the login cache's secrets hold an argon2id hash for lab,
//	                        and never the value
//	banner                  sshd's banner file
//	tmout                   TMOUT, as /system/shell command= sees it
type sysCase struct {
	path, field string
	value       any
	also        map[string]any // set with it, such as a CA so passwords can be off
	read, want  string
}

const (
	sshPath  = "/system/service/ssh"
	userPath = "/system/user"
)

var systemCases = []sysCase{
	{sshPath, "port", []any{2200}, nil, "sshd:port", "2200"},
	{sshPath, "address-family", "inet", nil, "sshd:addressfamily", "inet"},
	{sshPath, "listen-address", []any{"192.0.2.1"}, nil, "sshd:listenaddress", "192.0.2.1:2200"},
	// The box's IPv6 address (a dummy link the test adds), then addresses it hasn't got: left out,
	// with an alarm, and loopback when none is left (A-954). The controls for each other: the
	// address present reads back with no alarm.
	{sshPath, "listen-address", []any{"2001:db8::1"}, map[string]any{"address-family": "any"}, "listen:sshd-listen-address-absent", "[2001:db8::1]:2200; sshd-listen-address-absent none"},
	{sshPath, "listen-address", []any{"192.0.2.1", "198.51.100.77"}, map[string]any{"address-family": "inet"}, "listen:sshd-listen-address-absent", "192.0.2.1:2200; sshd-listen-address-absent raised"},
	{sshPath, "listen-address", []any{"2001:db8::1", "2001:db8:77::1"}, map[string]any{"address-family": "inet6"}, "listen:sshd-listen-address-absent", "[2001:db8::1]:2200; sshd-listen-address-absent raised"},
	{sshPath, "listen-address", []any{"198.51.100.77"}, map[string]any{"address-family": "inet"}, "listen:sshd-listen-nothing", "127.0.0.1:2200; sshd-listen-nothing raised"},
	{sshPath, "listen-address", []any{"192.0.2.1"}, nil, "listen:sshd-listen-nothing", "192.0.2.1:2200; sshd-listen-nothing none"},
	{sshPath, "allowed-from", []any{"192.0.2.0/24"}, nil, "sshd-out:denyusers", "*"},
	{sshPath, "password-auth-from", []any{"192.0.2.0/24"}, nil, "sshd-out:passwordauthentication", "no"},
	{sshPath, "trusted-user-ca", []any{sampleCA}, nil, "sshd:trustedusercakeys", "{dir}/ssh/trusted-user-ca.pub"},
	{sshPath, "password-auth", false, nil, "sshd:passwordauthentication", "no"},
	{sshPath, "pubkey-auth", false, map[string]any{"password-auth": true}, "sshd:pubkeyauthentication", "no"},
	{sshPath, "revoked-keys", []any{sampleCA}, map[string]any{"pubkey-auth": true}, "sshd:revokedkeys", "{dir}/ssh/revoked-keys"},
	{sshPath, "kex-algorithms", []any{"mlkem768x25519-sha256"}, nil, "sshd:kexalgorithms", "mlkem768x25519-sha256"},
	{sshPath, "ciphers", []any{"aes256-gcm@openssh.com"}, nil, "sshd:ciphers", "aes256-gcm@openssh.com"},
	{sshPath, "macs", []any{"hmac-sha2-512-etm@openssh.com"}, nil, "sshd:macs", "hmac-sha2-512-etm@openssh.com"},
	{sshPath, "host-key-types", []any{"ed25519"}, nil, "sshd:hostkey", "{dir}/ssh/ssh_host_ed25519_key"},
	{sshPath, "required-rsa-size", 3072, nil, "sshd:requiredrsasize", "3072"},
	{sshPath, "idle-timeout", "5m", nil, "sshd:channeltimeout", "session=300s"},
	{sshPath, "client-alive-interval", 7, nil, "sshd:clientaliveinterval", "7"},
	{sshPath, "client-alive-count-max", 4, nil, "sshd:clientalivecountmax", "4"},
	{sshPath, "max-auth-tries", 5, nil, "sshd:maxauthtries", "5"},
	{sshPath, "per-source-netblock-size", "24:56", nil, "sshd:persourcenetblocksize", "24:56"},
	{sshPath, "login-grace-time", 45, nil, "sshd:logingracetime", "45"},
	{sshPath, "log-level", "VERBOSE", nil, "sshd:loglevel", "VERBOSE"},
	{sshPath, "max-startups", "5:50:20", nil, "sshd:maxstartups", "5:50:20"},
	{sshPath, "per-source-max-startups", 3, nil, "sshd:persourcemaxstartups", "3"},
	{sshPath, "per-source-penalties", false, nil, "sshd:persourcepenalties", "no"},
	{sshPath, "penalty-crash", "30s", map[string]any{"per-source-penalties": true}, "penalty:crash", "30.000000"},
	{sshPath, "penalty-authfail", "6s", nil, "penalty:authfail", "6.000000"},
	{sshPath, "penalty-invaliduser", "7s", nil, "penalty:invaliduser", "7.000000"},
	{sshPath, "penalty-noauth", "2s", nil, "penalty:noauth", "2.000000"},
	{sshPath, "penalty-grace-exceeded", "11s", nil, "penalty:grace-exceeded", "11.000000"},
	{sshPath, "penalty-refuseconnection", "12s", nil, "penalty:refuseconnection", "12.000000"},
	{sshPath, "penalty-max", "20m", nil, "penalty:max", "1200.000000"},
	{sshPath, "penalty-min", "16s", nil, "penalty:min", "16.000000"},
	{sshPath, "penalty-max-sources4", 1000, nil, "penalty:max-sources4", "1000"},
	{sshPath, "penalty-max-sources6", 2000, nil, "penalty:max-sources6", "2000"},
	{sshPath, "penalty-overflow", "deny-all", nil, "penalty:overflow6", "deny-all"},
	{sshPath, "penalty-overflow6", "permissive", nil, "penalty:overflow6", "permissive"},
	{sshPath, "per-source-penalty-exempt", []any{"192.0.2.10"}, nil, "sshd:persourcepenaltyexemptlist", "192.0.2.10/32"},
	// root-login, with root's key already added and the cache's root section read as absent
	// before the cases, as the control. The root-key cases after it read that section.
	{sshPath, "root-login", "key", nil, "sshd:permitrootlogin", "prohibit-password"},
	{"/system/note", "login-banner", "Authorised use only.", nil, "banner", "Authorised use only."},
	{userPath, "group", "read", nil, "user:group", "read"},
	{userPath, "allowed-address", []any{"192.0.2.0/24", "2001:db8::/32"}, nil, "user:allowed-address", "192.0.2.0/24,2001:db8::/32"},
	{userPath, "principals", []any{"lab-ops"}, nil, "user:principals", "lab-ops"},
	{userPath, "disabled", true, nil, "user:disabled", "true"},
	{userPath, "password", "Pw-not-this-one-9", map[string]any{"disabled": false}, "hash", "argon2id"},
	{userPath, "name", "lab2", nil, "passwd", "lab2 {cli}"}, // last of the user's, as the rest select it by name
	// The key, added by the test as a security key, as these two apply only to one.
	{"/system/user/ssh-key", "verify-required", true, nil, "key:verify-required", "true"},
	{"/system/user/ssh-key", "touch-required", false, nil, "key:no-touch-required", "true"},
	{"/system/user/ssh-key", "allowed-from", []any{"192.0.2.10"}, nil, "key:allowed-from", "192.0.2.10/32"},
	{"/system/user/ssh-key", "expires", "2030-01-01T12:00:00Z", nil, "key:expires", "2030-01-01T12:00:00Z"},
	{"/system/user/ssh-key", "disabled", true, nil, "key:disabled", "true"},
	// Root's key, a security key too, read from the login cache's root section (A-300).
	{"/system/user/root-key", "verify-required", true, nil, "root:verify-required", "true"},
	{"/system/user/root-key", "touch-required", false, nil, "root:no-touch-required", "true"},
	{"/system/user/root-key", "allowed-from", []any{"203.0.113.10"}, nil, "root:allowed-from", "203.0.113.10/32"},
	{"/system/user/root-key", "expires", "2030-01-01T12:00:00Z", nil, "root:expires", "2030-01-01T12:00:00Z"},
	{"/system/user/root-key", "disabled", true, nil, "root:disabled", "true"},
	{"/system/user/settings", "lockout-threshold", 9, nil, "lockout:threshold", "9"},
	{"/system/user/settings", "lockout-window", "7m", nil, "lockout:window", "420000000000"},
	{"/system/user/settings", "lockout-duration", "11m", nil, "lockout:duration", "660000000000"},
	{"/system/user/settings", "lockout-ipv6-prefix", 48, nil, "lockout:ipv6-prefix", "48"},
	{"/system/shell", "idle-timeout", "20m", nil, "tmout", "1200"},
}

// loggingCases are logging's, read back from the config flintwall-logd is running, as it reports it
// itself, by TestEveryLoggingSetting. read names the reader:
//
//	logd:<json key>          the config's own key
//	logd-action:<name>:<key> an action's key
//	logd-rule:<key>          the rule's key, found by its row's id
//	logd-has-action:<name>   whether logd has that action at all
//
// The action rows are lab (remote), mem (memory) and dsk (disk), so each case's field is one its
// target takes.
var loggingCases = []sysCase{
	{logSettings, "default-rules", false, nil, "logd-has-action:disk", "no"},
	{logSettings, "retention", "2d", nil, "logd:retention", "48h0m0s"},
	{logSettings, "hostname", "fw-lab", nil, "logd:hostname", "fw-lab"},
	{logSettings, "timestamp-precision", "microseconds", nil, "logd:timestamp-precision", "microseconds"},
	{logSettings, "kernel-messages", false, nil, "logd:kernel-messages", "false"},
	{logSettings, "src-address", "192.0.2.1", nil, "logd:src-address", "192.0.2.1"},
	{logAction, "memory-lines", 777, nil, "logd-action:mem:memory-lines", "777"},
	{logAction, "disk-file-name", "lab-log", nil, "logd-action:dsk:disk-file-name", "lab-log"},
	{logAction, "disk-max-size", "2M", nil, "logd-action:dsk:disk-max-size", "2097152"},
	{logAction, "disk-file-count", 3, nil, "logd-action:dsk:disk-file-count", "3"},
	{logAction, "remote", "2001:db8::5", nil, "logd-action:lab:remote", "2001:db8::5"},
	{logAction, "remote-port", 10514, nil, "logd-action:lab:remote-port", "10514"},
	{logAction, "remote-protocol", "tls", nil, "logd-action:lab:remote-protocol", "tls"},
	{logAction, "remote-log-format", "gelf", nil, "logd-action:lab:remote-log-format", "gelf"},
	{logAction, "src-address", "2001:db8::1", nil, "logd-action:lab:src-address", "2001:db8::1"},
	{logAction, "check-certificate", false, nil, "logd-action:lab:check-certificate", "false"},
	{logAction, "tls-server-name", "logs.example.net", nil, "logd-action:lab:tls-server-name", "logs.example.net"},
	{logAction, "syslog-facility", "local4", nil, "logd-action:lab:syslog-facility", "20"},
	{logAction, "udp-max-size", 1180, nil, "logd-action:lab:udp-max-size", "1180"},
	{logAction, "rate-limit", 50, nil, "logd-action:lab:rate-limit", "50"},
	{logAction, "rate-limit-burst", 70, nil, "logd-action:lab:rate-limit-burst", "70"},
	{logAction, "queue-size", 1234, nil, "logd-action:lab:queue-size", "1234"},
	{logAction, "queue-to-disk", true, nil, "logd-action:lab:queue-to-disk", "true"},
	{logAction, "queue-disk-max", "64M", nil, "logd-action:lab:queue-disk-max", "67108864"},
	{logAction, "disabled", true, nil, "logd-action:lab:disabled", "true"},
	{logAction, "target", "remote", map[string]any{"remote": "192.0.2.9"}, "logd-action:tgt:target", "remote"},
	{logRule, "topics", []any{"auth", "!ppp"}, nil, "logd-rule:topics", "auth,!ppp"},
	{logRule, "severity", "warning", nil, "logd-rule:severity", "warning"},
	{logRule, "action", "dsk", nil, "logd-rule:action", "dsk"},
	{logRule, "syslog-facility", "authpriv", nil, "logd-rule:syslog-facility", "10"},
	{logRule, "disabled", true, nil, "logd-rule:disabled", "true"},
}

const (
	logSettings = "/system/logging/settings"
	logAction   = "/system/logging/action"
	logRule     = "/system/logging/rule"
)

// sampleCA is a public key for the cases that take one, from a throwaway pair.
const sampleCA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEA3bwEl9oOQz+bI/W3p7I+ERfwXwCWSvIy7Ed60/YI"

// skKey is a security key's public key, as ssh-keygen -t ed25519-sk writes one: its type, 32
// bytes of key, and its application, ssh:. Made here, as no test has a token to make one with.
// rootSKKey is another, for root, as a key can't be both a user's and root's.
var skKey, rootSKKey = makeSKKey("\x07"), makeSKKey("\x09")

func makeSKKey(fill string) string {
	str := func(s string) []byte {
		n := len(s)
		return append([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, s...)
	}
	blob := append(str("sk-ssh-ed25519@openssh.com"), str(strings.Repeat(fill, 32))...)
	blob = append(blob, str("ssh:")...)
	return "sk-ssh-ed25519@openssh.com " + base64.StdEncoding.EncodeToString(blob)
}

// systemNotRead are /system's settings with nothing on the box to read them from, or read
// elsewhere, each with why.
var systemNotRead = map[string]string{
	"/system/logging/audit retention":                   "the core's own audit store, which nothing outside it holds: TestAuditPruneEarlyRaisesAnAlarm and TestAuditForwardingSendsEachEntryOnceAndTheChainVerifies in internal/commit",
	"/system/logging/audit max-size":                    "the core's own audit store, which nothing outside it holds: TestAuditPruneEarlyRaisesAnAlarm and TestAuditForwardingSendsEachEntryOnceAndTheChainVerifies in internal/commit",
	"/system/logging/audit forward-action":              "the core's own audit store, which nothing outside it holds: TestAuditPruneEarlyRaisesAnAlarm and TestAuditForwardingSendsEachEntryOnceAndTheChainVerifies in internal/commit",
	"/system/logging/action ca-certificate":             "composed into logd's ca-pem from the certificate row, which TestACollectorsCAGoesToLogdAsPEM in internal/recon/logging reads; a lab run against a collector with a private CA is owed",
	"/system/secret name":                               "the core's secret store, read back through the engine: TestNamedSecretResolvesAtApplyAndRollsBack in internal/commit",
	"/system/secret value":                              "the core's secret store, read back through the engine: TestNamedSecretResolvesAtApplyAndRollsBack in internal/commit",
	"/system/secret usable-by":                          "the core's secret store, read back through the engine: TestNamedSecretResolvesAtApplyAndRollsBack in internal/commit",
	"/system/secret comment":                            "the core's secret store, read back through the engine: TestNamedSecretResolvesAtApplyAndRollsBack in internal/commit",
	"/system/secret disabled":                           "the core's secret store, read back through the engine: TestNamedSecretResolvesAtApplyAndRollsBack in internal/commit",
	"/system/user/api-token name":                       "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/api-token user":                       "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/api-token scope":                      "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/api-token permissions":                "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/api-token expires":                    "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/api-token rate-limit":                 "the core's per-token request rate, read through the token bucket: TestTokenOwnRateLimitOverridesTheService in internal/commit",
	"/system/user/api-token allowed-from":               "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/api-token token-id":                   "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/api-token created":                    "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/api-token secret":                     "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/api-token comment":                    "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/api-token disabled":                   "the core's token checks, read through the bearer handler: TestTokenRefusalsEachHaveTheirReason in internal/commit and TestBearerOnRealSockets in internal/api",
	"/system/user/group name":                           "the core's authorisation and the login cache: TestCustomGroupDecidesAccessAndLoginCache in internal/commit",
	"/system/user/group path-rules":                     "the core's authorisation and the login cache: TestCustomGroupDecidesAccessAndLoginCache in internal/commit",
	"/system/user/group permissions":                    "the core's authorisation and the login cache: TestCustomGroupDecidesAccessAndLoginCache in internal/commit",
	"/system/user/group login-channels":                 "the core's authorisation and the login cache: TestCustomGroupDecidesAccessAndLoginCache in internal/commit",
	"/system/user/group totp-required":                  "the core's authorisation and the login cache: TestCustomGroupDecidesAccessAndLoginCache in internal/commit",
	"/system/user/group comment":                        "the core's authorisation and the login cache: TestCustomGroupDecidesAccessAndLoginCache in internal/commit",
	"/system/user/group disabled":                       "the core's authorisation and the login cache: TestCustomGroupDecidesAccessAndLoginCache in internal/commit",
	sshPath + " disabled":                               "starts and stops the system's sshd through its pid file, and this box runs no sshd: the M6 lab's does",
	sshPath + " max-sessions":                           "a limit the core keeps on its own session table, not sshd: TestSessions in internal/commit",
	sshPath + " host-certificate":                       "has to certify the box's own host key, made on first use, so TestM6Service signs that one and reads it back by connecting through a host CA",
	userPath + " inactivity-timeout":                    "the CLI's own idle timer, read from the effective row at login (A-137): nothing outside the CLI holds it",
	userPath + " inactivity-policy":                     "the CLI's own idle timer, with inactivity-timeout",
	userPath + " must-change-password":                  "a flag on the session at login: TestMustChangePassword in internal/commit, and the T-USER-1 OS test over SSH",
	userPath + " comment":                               "a note in config, which nothing outside it holds",
	"/system/user/ssh-key comment":                      "a note in config: the key's own comment isn't kept either",
	"/system/user/ssh-key key":                          "can only be set when the row is added, so TestEverySystemSetting adds a security key and reads it back from the login cache before the cases",
	"/system/user/ssh-key user":                         "whose entry in the login cache holds the key, which every key case reads it from",
	"/system/user/root-key key":                         "can only be set when the row is added, so TestEverySystemSetting adds root's security key and reads it back from the login cache's root section once root-login=key",
	"/system/user/root-key comment":                     "a note in config, which nothing outside it holds",
	"/system/user/settings minimum-password-length":     "checked by the core when a password is set: TestPasswordPolicy in internal/commit",
	"/system/user/settings minimum-categories":          "checked by the core when a password is set: TestPasswordPolicy in internal/commit",
	"/system/user/settings reject-username-in-password": "checked by the core when a password is set: TestPasswordPolicy in internal/commit",
	"/system/note note":                                 "printed by the CLI's login summary: TestM6Console and TestM6Service read it from a terminal",
	"/system/note show-at-login":                        "decides whether the CLI prints the note: TestM6Console",
	"/system/console serial":                            "the kernel's command line and the boot menu's, written by fw-platform console-set and read back by console-show: TestConsoleSettingsReachFWPlatform on the host, and OS test 21 after a reboot, as these VMs have no fw-platform (A-2430)",
	"/system/console serial-port":                       "the serial port named in the kernel command line: TestConsoleSettingsReachFWPlatform on the host, and OS test 21 refuses tty1 as a port and accepts ttyS0, then the install keeps ttyS0",
	"/system/console serial-speed":                      "the kernel command line and the login on the port, reset to 38400 and read back from stty after a reboot: TestConsoleSettingsReachFWPlatform and OS test 21",
	"/system/console serial-data-bits":                  "the kernel command line and the port's stty (7 data bits, cs7) after a reboot: TestConsoleSettingsReachFWPlatform and OS test 21",
	"/system/console serial-parity":                     "the kernel command line and the port's stty (even parity, parenb) after a reboot: TestConsoleSettingsReachFWPlatform and OS test 21",
	"/system/console serial-stop-bits":                  "as serial, and read by the login's stty at the next boot",
	"/system/console serial-flow-control":               "the r on the kernel command line and in both boot menu files, read back but not rebooted into: TestConsoleSettingsReachFWPlatform and OS test 21",
	"/system/console display":                           "the display's console on the kernel command line and the boot menu files, written by fw-platform: TestConsoleSettingsReachFWPlatform on the host only, as OS test 21 never switches the display off",
	"/system/console primary":                           "which console is last on the kernel command line and in both boot menu files, read back but not rebooted into: TestConsoleSettingsReachFWPlatform and OS test 21",
	"/system/console boot-menu":                         "as serial, and the menu's own file on each boot partition",
	"/system/console boot-menu-timeout":                 "the boot menu's wait in both files, and the countdown counted from 7 on the serial line after a reboot: TestConsoleSettingsReachFWPlatform and OS test 21",
	"/system/console idle-timeout":                      "the CLI's idle timer on a console: TestM6Console waits it out on a terminal",
	"/system/console sysrq":                             "kernel.sysrq is global to the kernel, not the namespace, so it's read back from a /proc of its own in TestConsoleKeysAndMessages",
	"/system/console kernel-messages":                   "kernel.printk is global to the kernel, not the namespace, so TestConsoleKeysAndMessages",
	"/system/console ctrl-alt-del":                      "written for the image's init entry, and read back in TestConsoleKeysAndMessages and TestCtrlAltDel",
	"/system/console serial-terminal":                   "written for the image's getty wrapper, TestConsoleKeysAndMessages",
	"/system/console serial-color":                      "written for the core's boot steps and the login program, TestConsoleKeysAndMessages; read on the consoles by test 05 (A-845)",
	"/system/settings smt":                              "the next boot's kernel command line, through fw-platform, which this box has none of: TestSMTPlanAndApply drives a fake one, TestSMTOffNeedsFWPlatform the refusal, and the real property is the image's to prove",
	"/system/settings module-lock":                      "the next boot's MODULE_LOCK in the boot file, which fw-seal reads: TestModuleLockAndPreloadWriteTheBootFile drives it against a file, and the kernel's sealing is the image's to prove",
	"/system/settings preload-modules":                  "PRELOAD_MODULES in the boot file and the modules.in-use list, which fw-modules reads: TestModuleLockAndPreloadWriteTheBootFile and TestInUseModulesFollowTheConfig, and the loading is the image's to prove",
	"/system/settings safe-mode-grace":                  "the engine reads it from the running config when safe mode starts: TestSafeModeGraceComesFromTheConfig in internal/commit",
	"/system/settings candidate-retention":              "the engine reads it when it expires candidates: TestCandidateRetentionComesFromTheConfig in internal/commit",
	"/system/settings history-retention":                "the engine reads it when it prunes history: TestHistoryRetentionComesFromTheConfig in internal/commit",
	logSettings + " session-history":                    "the PPPoE and L2TP clients' session history keeps it, which M7's PPP work builds: logd doesn't hold it",
	logAction + " name":                                 "names the action, and every action case finds its row by it",
	logAction + " comment":                              "a note in config, which nothing outside it holds",
	logRule + " comment":                                "a note in config, which nothing outside it holds",
}

func init() {
	// LLDP's rows are read from the wire, by a peer's tcpdump, not from a kernel setting.
	const lldpWhy = "what goes on the wire is read by the peer's tcpdump in TestLLDPTransmit and TestLLDPReceive (test/net/tools_linux_test.go), and its unit tests in internal/recon/lldp and internal/schema/services"
	for _, f := range strings.Fields("interface mode tx-interval tx-hold advertise-mgmt-address system-description port-description port-id-subtype comment disabled") {
		systemNotRead["/system/lldp "+f] = lldpWhy
	}
	for _, f := range strings.Fields("default-mode system-name tx-interval tx-hold") {
		systemNotRead["/system/lldp/settings "+f] = lldpWhy
	}
}

func init() {
	const why = "a backup's file and the server's own disk are what the tests read, not a kernel setting: "
	for _, f := range strings.Fields("passphrase include-secrets schedule schedule-interval schedule-time on-change local-keep") {
		systemNotRead["/system/backup "+f] = why + "TestBackupSFTP, TestBackupS3 and the schedule's unit tests in internal/recon/backup"
	}
	for _, f := range strings.Fields("name type push keep timeout src-address sftp-host sftp-port sftp-user sftp-key sftp-password sftp-host-key sftp-path") {
		systemNotRead["/system/backup/target "+f] = why + "TestBackupSFTP reads what OpenSSH's sftp-server holds"
	}
	for _, f := range strings.Fields("s3-endpoint s3-region s3-bucket s3-prefix s3-access-key s3-secret-key s3-path-style s3-ca-certificate") {
		systemNotRead["/system/backup/target "+f] = why + "TestBackupS3 reads MinIO's object directories"
	}
	// The update settings are the core's: the check's schedule and the arguments it gives fw-update, which
	// is the image's program and which a net VM does not have. The unit tests drive the real
	// scheduler and engine on IPv4 and IPv6 loopback mirrors, and fw-update's own tests the flags.
	const updWhy = "read by the core's update check and given to fw-update, an image program this VM has none of: TestScheduledCheckRaisesAlarms and TestCheckArgsCarrySecretsInFilesOnly in internal/recon/update, TestHealthCheckFlags in cmd/fw-update"
	for _, f := range strings.Fields("channel source source-ca proxy proxy-password check-interval check-stale security-overdue skip hold-below download-rate download-via backup-before reboot-delay health-strictness health-grace health-timeout health-checks health-include-addons trial-watchdog confirm manual-confirm-timeout keep-versions") {
		systemNotRead["/system/update "+f] = updWhy
	}
	// The web and API services are read back from the sockets, the firewall and the web process's own
	// answers in web_linux_test.go (T-WEB-1 to T-WEB-10), and the unit tests in internal/web and
	// internal/recon/web drive each setting's effect on both families.
	const webWhy = "applied through the listening sockets, the firewall rows and the web process: web_linux_test.go reads them back on IPv4 and IPv6, and the unit tests in internal/web and internal/recon/web drive each setting"
	for _, f := range strings.Fields("disabled port listen-address address-family allowed-from certificate tls-version tls-ciphers tls-curves max-connections per-source-max-connections login-rate request-log force") {
		systemNotRead["/system/service/web "+f] = webWhy
		systemNotRead["/system/service/api "+f] = webWhy
	}
	for _, f := range strings.Fields("max-sessions http-redirect http-port hsts hsts-max-age session-lifetime allowed-hosts") {
		systemNotRead["/system/service/web "+f] = webWhy
	}
	systemNotRead["/system/service/web web-shell"] = "the core's shell gate, which a web session meets on the web socket: TestWebShellIsOffByDefault in web_p2_linux_test.go reads it over HTTPS on IPv4 and IPv6, and TestWebSessionShellGate in internal/api drives it"
	systemNotRead["/system/service/api mcp"] = "the /mcp mount in the web process and the core: TestMCPOnTheRealStack in mcp_linux_test.go reads it on IPv4 and IPv6 (404 with it off, with /rest/ as the control; answered with it on), and the unit tests in internal/web, internal/api and internal/recon/web drive it"
	for _, f := range []string{"token-request-rate", "token-request-burst"} {
		systemNotRead["/system/service/api "+f] = "the per-token request limit in the core: TestMCPLimitsOnTheRealStack in mcp_limits_linux_test.go sets it and reads the 429, Retry-After, the other token's control and the counters on IPv4 and IPv6"
	}
	systemNotRead["/system/backup/target comment"] = "a note in config, which nothing outside it holds"
	systemNotRead["/system/backup/target disabled"] = "a disabled target is skipped by a run, which the unit tests in internal/recon/backup check"
}

func init() {
	// The system-state objects (A-1505) read pools, snapshots, sensors, the clock and a mail server, none of
	// which a net VM has to read back. Their tests are listed with each.
	reason := map[string]string{
		"/system/clock":             "the zone is a link the clock subsystem keeps: its unit tests in internal/recon/clock, and the clock OS tests on an OS-test VM",
		"/system/disk":              "the pool's own properties and datasets, which a net VM has no pool for: the unit tests in internal/recon/disk, and the disk OS tests on the OS-test VMs",
		"/system/snapshot/settings": "the snapshot schedule: the unit tests in internal/recon/snapshot, and the snapshot OS tests on the OS-test VMs",
		"/system/health/settings":   "read from sysfs and procfs: the unit tests in internal/recon/health against a fake tree, and the real board",
		"/system/health/sensor":     "a sensor's own limits, judged against sysfs: the unit tests in internal/recon/health against a fake tree, and the real board",
		"/system/notification":      "a mail server's conversation: TestSMTPOnBothFamiliesAndSecurityModes in internal/notify, on IPv4 and IPv6 loopback",
		"/system/cpu":               "the kernel's cpufreq files, which a net VM does not have: the unit tests in internal/recon/platform against a fake kernel modelled on the measured one, and on the real board with -tags hwcpu and through the real core in phase.sh cpu-trial",
	}
	if reg, err := all.Registry(); err == nil {
		for path, why := range reason {
			if o := reg.Object(path); o != nil {
				for _, f := range o.Fields {
					systemNotRead[path+" "+f.Name] = why
				}
			}
		}
	}
}

// Every setting of every /system object is read back by a case or has a reason, and nothing is
// both: the list can't fall behind the schema.
func TestSystemSettingsAreAccountedFor(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cased := map[string]bool{}
	for _, c := range append(append([]sysCase(nil), systemCases...), loggingCases...) {
		key := c.path + " " + c.field
		if reg.Object(c.path) == nil || reg.Object(c.path).Field(c.field) == nil {
			t.Errorf("%s: no such setting", key)
		}
		cased[key] = true
	}
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		if !strings.HasPrefix(path, "/system/") || o.Personal || path == "/system/identity" {
			continue
		}
		for _, f := range o.Fields {
			key := path + " " + f.Name
			_, why := systemNotRead[key]
			if _, m7 := m7Elsewhere()[key]; m7 {
				why = true
			}
			switch {
			case cased[key] && why:
				t.Errorf("%s is read back and has a reason not to be", key)
			case !cased[key] && !why:
				t.Errorf("%s isn't read back by a case and has no reason", key)
			}
		}
	}
}
