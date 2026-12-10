# System settings

Settings for identity, clock, users, management services, logging, certificates, backup and tools. The format, columns and tiers are defined in [README.md](README.md).

The reference deployment: From this file it needs remote syslog to a central collector, and a read-only API user for monitoring. Those are `MVP`, along with everything needed for a safe first release.

## Evidence

Checked on 2026-11-04. Package placement comes from pkgs.alpinelinux.org, branches v3.23 and v3.24, on x86_64. Versions come from the Alpine `3.24-stable` APKBUILDs where shown.

| Purpose | Alpine package | Repo | Version | Primary source read |
|---|---|---|---|---|
| SSH login | `openssh-server`, `openssh-server-pam` | main | 10.3_p1 | sshd_config(5), man.openbsd.org |
| PAM | `linux-pam` | main | not checked | `pam_exec.so` present and used, measured at M6 |
| Ping | `iputils` | main | not checked | ping(8), iputils |
| ARP ping | `iputils-arping` | main | not checked | none beyond package existence |
| ND ping | `ndisc6` | main | not checked | none beyond package existence |
| Traceroute | `traceroute` | **community** | not checked | traceroute(8) |
| Packet capture | `tcpdump` | main | not checked | tcpdump(1) |
| Bandwidth test | `iperf3` | main | not checked | iperf3(1) |
| Time zones | `tzdata` | main | not checked | none beyond package existence |
| Syslog daemons, not used | `rsyslog`, `syslog-ng`, and BusyBox's `syslogd`, which leaves the boot runlevel | main | not checked | none; `flintwall-logd` owns `/dev/log`, see `/system/logging/settings` |

Go libraries named below were confirmed to exist as repositories, but not built against. Their fit is (unverified): `github.com/mdlayher/packet`, `github.com/miekg/dns`, `github.com/pquerna/otp`, `github.com/go-webauthn/webauthn`.


## Shared rules

- **Secrets are write-only.** Passwords, keys, passphrases and tokens are accepted on write. Reads through the CLI, API and web UI return only `is-set`. Exports contain them only under a passphrase, see `/system/backup`.
- **Password hashes are argon2id.** See `/system/user`.
- **Nothing reaches management by default.** See `/system/service`.
- **Tools are runs, not configuration.** Settings under `/tool` are per-run arguments and are not committed. They are `yes` in the Live column. Runs need the permission named in each object, and arguments go to child processes as argv, never through a shell.

## /system/identity

The router's name.

**Backend:** `sethostname(2)`, and a file on the state dataset, `/var/lib/flintwall/hostname`, as the root filesystem is read-only (A-33). `/etc/hostname` is a symlink to it, so early boot has the name before the core starts. Consumers read it from the control plane.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | DNS label, 1-63 characters | flintwall | name | `sethostname(2)`, `/var/lib/flintwall/hostname` | MVP | yes | Appears in the CLI prompt, syslog HOSTNAME, SNMP sysName, DHCP client hostname and LLDP |

### Status (read-only)
Nothing to show: the name and the rest are the settings themselves.

### Actions
| Action | What it does | Tier |
|---|---|---|

None.

### Validation
- Error: `name` is not a valid DNS label.
- Warning: `name` matches a registered DHCP lease name, because that lease's name is rejected as reserved. This arrives with `/ip/dhcp-server` in M7, as there are no leases to compare before then.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| None | | |

## /system/clock

Time zone and manual time setting. Synchronisation lives in `/system/ntp/client`.

**Backend:** `/etc/localtime`, a link in the image to `/var/lib/flintwall/localtime`, which the core points at the zone in `tzdata`; the daemons the core starts run with `TZ=UTC`, so the zone is for display and schedules (A-1421). `clock_settime(2)` for manual setting. The kernel clock stays in UTC. The clock is never earlier than the image's build time at boot (A-1422). The full audit and design are in [system-state-design.md](../../design/system-state-design.md).

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| time-zone-name | IANA zone name, chosen by city, country, abbreviation or name (format `timezone`, A-4680) | UTC | time-zone-name | `/etc/localtime` link into `/usr/share/zoneinfo` | MVP | yes | Case sensitive. Running daemons may keep the old offset until restarted (unverified). Logs carry explicit offsets, so they stay correct. |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| time | `clock_gettime(2)` | time | MVP | |
| date | `clock_gettime(2)` | date | MVP | |
| gmt-offset | zone data | gmt-offset | MVP | |
| dst-active | zone data | dst-active | MVP | |
| synced | chrony's leap status | - | MVP | chrony's view. Left out when chronyc did not answer, never false |
| kernel-sync | `adjtimex(2)` | - | MVP | Without `STA_UNSYNC`: what every other process sees. Left out when `adjtimex` failed |
| max-error, est-error, tai-offset | `adjtimex(2)` | - | MVP | |
| next-transition | zone data | - | MVP | The zone's next offset change |
| rtc-present | `/dev/rtc0` | - | MVP | |
| rtc-time, rtc-offset | `/sys/class/rtc/rtc0` | - | MVP | The RTC's own time and how far from the system clock |
| rtc-battery | `/proc/driver/rtc` `batt_status` | - | MVP | Empty, shown as not reported, where the driver does not say. Needs real hardware |
| clock-source | `current_clocksource` | - | MVP | A TSC marked unstable falls back and drifts |
| time-source-at-boot | `fw-clock`'s record | - | MVP | rtc, floor or none: why the clock was what it was before NTP |
| tzdata, leap-list-expires | The image | - | MVP | The zone database's version and the expiry of `leap-seconds.list` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| set | Sets date and time once, from `time` and `force`. While chrony is synchronised it is refused unless `force=yes` (E-CLOCK-2); otherwise `chronyc settime`, so chrony takes it as a reference; with chronyd stopped, `clock_settime(2)`. Not committed configuration, but it is audited with the old and new times (A-1501) | MVP |
| sync-rtc | Writes the system time to the RTC now. Refused with no RTC | MVP |
| release-retention | Lets, once, each place whose age cut is refused because it would remove more than half of what the place holds make that cut at its next pass. A cut held by a forward step of the clock is not lifted. Audited with the places lifted; the result lists them (A-3606) | MVP |

### Validation
- **E-CLOCK-1:** `time-zone-name` is not in the installed `tzdata`.
- **E-CLOCK-2:** `set` while chrony is synchronised, without `force=yes`.
- **W-CLOCK-1:** `set` with NTP enabled: it will be overwritten. A large jump also affects DNSSEC, NTS and certificate checks.
- **W-CLOCK-2:** `set` moves the clock backwards: WireGuard peers refuse a handshake older than the last they saw from this box until the clock passes it, and leases and logs see the jump.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| RTC in local time | the kernel | The kernel reads and writes the RTC as UTC; a box whose RTC was in local time shows it in `rtc-offset` and the first sync corrects it |
| time-zone-autodetect | common platform property | It would look up the time zone from the public IP through an outside service. An appliance should not call out for this. |
| Manual GMT offset and DST rules | common platform sub-menu | IANA zones cover real needs. `Etc/GMT+N` zones cover fixed offsets. |

## /system/notification

Alerts by mail (A-325, A-1504). One row per destination, each choosing the alarms it wants by severity and by source. A raised alarm or a cleared one is a message; a source that flaps sends one digest, not one mail a flap, and mail waits in a queue through an outage. The alarm SNMP trap is in `/system/snmp` `traps`.

**Backend:** an SMTP client, with TLS or STARTTLS, run by `fw-notify` as the `flintwall-notify` user (A-1996), so the core's root process never holds the dialogue or the handshake with a remote server and a firewall rule can match the traffic by owner; with no such user mail waits in the queue. The queue and what each destination was told are kept across a restart, and alarms still raised after a start are mailed once (unless that destination was already told). Reads the alarm events the core already logs under topic `alarm`, with the alarm registry's severity and source.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | Key | MVP | yes | |
| disabled | yes, no | no | - | Internal | MVP | yes | Keep the destination and send it nothing |
| server | host name or IP address | required | - | SMTP host | MVP | yes | Resolved when sending, by the box's resolver |
| port | int, 1-65535 | 587 | - | SMTP port | MVP | yes | |
| security | tls, starttls, none | starttls | - | SMTP | MVP | yes | W-NOTIFY-1 for `none` |
| check-certificate | yes, no | yes | - | TLS | MVP | yes | |
| user | string | none | - | SMTP AUTH | MVP | yes | |
| password | secret | none | - | SMTP AUTH | MVP | yes | A reference in config |
| from | email address | required | - | Envelope and header | MVP | yes | |
| to | list of email addresses | required | - | Recipients | MVP | yes | |
| min-severity | info, warning, error, critical | warning | - | Internal | MVP | yes | |
| sources | list of alarm sources | empty | - | Internal | MVP | yes | The registry's sources, such as disk, clock, health |
| digest | duration, 0s-1h | 5m | - | Internal | MVP | yes | Messages in this window are joined into one. 0s sends each at once |
| src-address | IP address | none | - | Source address | MVP | yes | One of the box's addresses |
| allow-local | yes, no | no | - | Dialer | MVP | yes | Lets mail go to a server on the box itself: loopback, the unspecified address or an address of one of its interfaces, in either family. Off, the helper refuses it, whether `server` is an address or a name that resolves to one. The check is made on the address connected to (A-3641) |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| queued | Internal | - | MVP | Messages waiting |
| last-sent | Internal | - | MVP | |
| last-error | Internal | - | MVP | Until one works |
| dropped | Internal | - | MVP | Messages thrown away because the queue was full |

### Actions

| Action | What it does | Tier |
|---|---|---|
| test | Sends one test message now and answers with the server's reply | MVP |

### Validation

- **E-NOTIFY-1:** `to` or `from` is not an email address.
- **E-NOTIFY-2:** `src-address` is of another family than the server's address.
- **E-NOTIFY-3:** a source in `sources` that no alarm comes from.
- **W-NOTIFY-1:** `security=none`: the mail and the password cross the network unencrypted.
- **N-NOTIFY-1:** `user` is set and `password` is not, so the server will be asked to log in with an empty password.

### Omitted

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Webhook sender | A-325 | Later, beside the mail sender |
| Per-kind severity remap | common platform property | Acknowledgement and the source filter cover most of it |

## /system/user

Local accounts. Built in M6 with the built-in groups, keys, sessions, the SSH service and lockout (A-124). API tokens, TOTP and the rest of the password policy are M7.

**Backend:** the control plane store holds users, and the login cache holds what login needs (A-125).

**Passwords.** Hashes are argon2id through `golang.org/x/crypto/argon2`, stored as a PHC string. The parameters are t=3, p=4, m=64 MiB, the second recommended option in RFC 9106. A hash with old parameters is upgraded at the next successful login. Plaintext is never stored or logged. The hash is kept in the secret store, so config, history and exports hold only a reference, as for any secret.

**Accounts.** sshd and the console need a real account, so the core writes one per user to the account files the image links `/etc/passwd`, `/etc/group` and `/etc/shadow` to, with the system's own accounts first (A-144):

- The shell is the Flintwall CLI (A-132). The uid comes from a pool starting at 2000 and stays with the row for life.
- The shadow entry's password is `*`, which no password can match. It isn't `!`, which would lock the account and, with `UsePAM` off, refuse keys too. So the shadow entry can never authenticate on its own, and a key or the PAM helper is the only way in.

**The login cache** (A-125). After each commit that changes users, keys, groups, `/system/user/settings`, or root's login (`root-login` and `/system/user/root-key`), the core writes two files on the state dataset, each atomically: one root-only, with the argon2id hashes, and one readable by the helpers' group, with names, groups, each group's `shell` and `login-channels`, allowed addresses, keys and principals, and root's keys only while `root-login=key` (A-411). Login reads these and never asks the core, so a stopped core doesn't lock anyone out. Lockout counters are kept beside them, by the helpers, and the core reads and clears them. Their file is readable by the helpers' group too, as the keys helper checks lockouts and refuses every key if it can't read them (A-417). Root's SSH logins are recorded beside them as well, root-only, until the core has them in the audit log (A-413). A user whose name or uid is one of the image's own accounts gets no account of its own, and the alarm `user-without-account` names them (A-1236).

**SSH login.**

- Password login uses `openssh-server-pam`, with `UsePAM yes` and a PAM auth stack calling `pam_exec.so expose_authtok` on the password helper, which checks the cache: the user exists and is enabled, the source is in `allowed-address`, the group allows `ssh`, the user isn't locked out, and the password matches. The account stage calls the same helper, which checks the account may log in at all, so a key login is held to it too. `pam_exec` is in Alpine's `linux-pam`, measured at M6.
- Public keys use `AuthorizedKeysCommand` on the keys helper, with `AuthorizedKeysFile none`. It prints each enabled key of an enabled user whose group allows `ssh`, with `restrict`, `from=` and, where set, `expiry-time=`, `verify-required` and `no-touch-required`.
- Certificates use `TrustedUserCAKeys` and `AuthorizedPrincipalsCommand` on the same helper, which prints the user's `principals` with `restrict` and `from=` (A-130).
- An IPv4-mapped source, `::ffff:192.0.2.10`, is treated as `192.0.2.10` by every check.

**TOTP** (D-13, A-311, A-502). RFC 6238 with HMAC-SHA-1, six digits and 30-second steps, fixed, as every authenticator app takes them. A code is taken within one step either side of now, and only after the step of the last code taken, so a used code is refused, and so is an older one. The secret is 160 random bits in the secret store, under the master key. Enrolment is the user's own, like their preferences: not config, so it's in no commit, history or text export, and goes in a backup with secrets. It's shown once with its `otpauth://` URI, and is on only once `confirm-totp` gives a code from it, which also shows 10 recovery codes, each single-use and argon2id hashed.

- **Which logins.** A password login over SSH, at the console, or on the web UI, by a user who is enrolled or has `totp-required`. An SSH key alone is enough (A-311). The method is the login helper's own record of the login, which the core finds from the session's process, never what the client says about itself: a client that says it came by key, by the API or from a shell, with no record of a key login, is asked for the code (A-806). A login whose method isn't known, or with no record, is taken as a password one. The web UI (M8) has to be given a way the core can check in the same way.
- **How it's asked.** The session the CLI opens is held with its second factor `wanted`, or `enrol` for a user with `totp-required` and no enrolment, and the API refuses it everything but the code (`POST /rest/session/second-factor`), its own `enrol-totp` and `confirm-totp`, and ending it. The CLI asks for the code with no echo. A command or script with no terminal can't be asked, so it's refused, saying a key is the way for scripts. The web UI (M8) uses the same endpoint. sshd's PAM conversation can't ask for a code through `pam_exec`, which is why it's asked in the session.
- **Lockout.** A wrong code counts toward the user's lockout from that source, an IPv6 source by its `lockout-ipv6-prefix`, as a wrong password does, in a counter of its own so that a right password does not clear it, and a locked-out source isn't checked at all. Each wrong code takes a second, on every channel, and a session ends after 3. The console's aren't counted, as its lockouts never apply.
- **A wait per user (A-808).** Apart from the lockout, and whatever the channel or the lockout settings, each user's wrong codes in a row are counted, and the next code isn't checked until a wait has passed: a second after the first, doubling with each, to five minutes. A code given during the wait is refused unchecked and doesn't count. A right code ends the count. So guessing is slow at the console too, and with `lockout-threshold` 0. The wait is the user's own: another user's codes, and the last step each has used, are their own.
- **With the core down.** The login cache never holds a TOTP secret, only a `second-factor` flag per user. The console's rescue set still works, as A-125 says. Over SSH, a password login of a flagged user gets no rescue shell, as its code can't be checked: a key, or the console, is the way in then. The rescue shell and log decide that from the session record alone (A-806); a flagged user with no record is refused, whatever sshd's variables say, as every login has a record and a missing one means something failed (A-806, A-853). Its home is `/run/flintwall/shell/rescue-<user>`, root's and mode 0700, and `/system/shell`'s is `/run/flintwall/shell/session-<id>`, removed when the shell ends; a home that is a link, someone else's or open to others is refused, never used (A-807).

**Console login.** `getty -n -l` runs Flintwall's login program, which asks for name and password, checks them against the cache as the password helper does, and starts the CLI as that user. Lockouts never apply here, so a lockout can't strand the box. The group must allow `console`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string; lowercase letters, digits, `_`, `.`, `-`; starts with a letter; up to 32 | required | name | control plane; account files | MVP | yes | Reserved system account names are refused. Renaming a user is a change of how they log in, so another user's needs a group that holds everything theirs gives (E-GROUP-5), and the user's TOTP enrolment and open shells go with the row, not the name; a new user of an old name starts with no enrolment |
| group | full, read | required | group | control plane; login cache | MVP | yes | The built-in groups at M6, and any group from M7. Applies at next authorisation check, including for open sessions |
| password | string, write-only | none | password | argon2id in the secret store; login cache | MVP | yes | No blank passwords. A user with no password can only use keys or tokens. A password typed with no value is asked for with no echo |
| allowed-address | list of IP prefixes | required | address | login cache; password helper; `from=` on keys and principals | MVP | yes | Logins allowed only from these. Must be non-empty. A bare address is a /32 or /128 |
| principals | list of strings | the user's name | - | `AuthorizedPrincipalsCommand` output | MVP | yes | Which certificate principals log in as this user (A-130). A principal holds no space, comma, quote, `#`, control character or Unicode separator (A-2811) |
| inactivity-timeout | duration, 1m-1d | 10m | inactivity-timeout | CLI idle timer | MVP | yes | The CLI counts input, not output (A-137) |
| inactivity-policy | none, logout | logout | inactivity-policy | control plane | MVP | yes | |
| must-change-password | yes, no | no | expired | control plane | MVP | yes | Forces a new password at the next password login: the session is held to `set-password` on its own row until it is done, as enrolment is held to `enrol-totp`. A key login has no password to change and is not held. Cleared when the password is set |
| totp-required | yes, no | no | - | control plane; the login cache's `second-factor` flag | MVP | yes | A password login must give a TOTP code, and enrol first if it hasn't (A-502). On a group as well, once groups are built |
| webauthn-credentials | list | empty | - | `github.com/go-webauthn/webauthn` | Later | yes | Web UI only |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | login cache; sessions | MVP | yes | Kills open sessions |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| password | control plane | - | MVP | `is-set` only. The hash is never returned. |
| totp | the core's TOTP enrolments | - | MVP | none, pending (enrolled and not yet confirmed), enrolled |
| totp-enrolled | the core's TOTP enrolments | - | MVP | When it was confirmed |
| recovery-codes-left | the core's TOTP enrolments | - | MVP | Of the 10 |
| uid | account files | - | MVP | |
| password-changed | control plane | - | MVP | When the password was last set; kept outside the configuration |
| last-logged-in | login cache, sessions | last-logged-in | MVP | |
| last-login-from | login cache, sessions | - | MVP | |
| previous-login | login cache, sessions | - | MVP | The one before, for the login summary: the last is the login being made |
| failed-logins | lockout counters | - | MVP | Since the last good login |
| locked-until | lockout counters | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| set-password | Sets a password, enforcing `/system/user/settings`. Your own needs no permission, whatever your group, but your current password in `current-password` or, with no password and a second factor, a current code in `current-code` (A-2370); another user's needs write on `/system/user`, `user-admin` and a group that holds everything theirs gives (E-GROUP-5). An API token may run it on another user when it holds `user-admin`, and never on its own user (E-USER-7, A-2836). The password is an argument and is never logged or shown; the CLI asking with no echo, as it does for the field, is Later. Clears `must-change-password` From a web session, on another user who reaches a shell, it takes your own `current-password` too (A-3934, A-3991). Declared `token-not-own` (A-3997). | MVP |
| expire-password | Sets `must-change-password`, so the user is held to `set-password` at their next password login. Needs `user-admin` and a group that holds everything the user's gives. A token holding `user-admin` may run it on another user, never on its own (A-2836) Declared `token-not-own` (A-3997). | MVP |
| unlock | Clears a lockout | MVP |
| enrol-totp | Your own row only, whatever your group: makes a TOTP secret and shows it once, as base32 and an `otpauth://` URI. Nothing changes until `confirm-totp`. Needs your current password in `current-password`, or, with no password and a second factor, a current code in `current-code` (A-2370) Declared `own-row-only` and `no-token` (A-3997). | MVP |
| confirm-totp | `code=`: your own row only. Turns TOTP on with a code from the app, and shows 10 single-use recovery codes once. A wrong code counts as a wrong code at login from the session's source, and an enrolment waiting more than ten minutes is dropped (A-2927) Declared `own-row-only` and `no-token` (A-3997). | MVP |
| disable-totp | Your own row only: turns TOTP off, unless `totp-required` is set. Needs your current password in `current-password` (A-2260), or, with no password and a second factor, a current code in `current-code` (A-2370) Declared `own-row-only` and `no-token` (A-3997). | MVP |
| new-recovery-codes | Your own row only: 10 new recovery codes, retiring the old. Needs your current password in `current-password`, or, with no password and a second factor, a current code in `current-code` (A-2370) Declared `own-row-only` and `no-token` (A-3997). | MVP |
| reset-totp | Removes a user's enrolment, as when a phone is lost. Needs `user-admin` and a group that holds everything the user's gives Never by a token (`no-token`); from a web session, on a user who reaches a shell, it takes `current-password` (A-3991, A-3997). | MVP |

### Validation
- Error: no enabled user in the `full` group would remain, once any user exists. A box with no users is the first install's state, and root on the local socket stays the administrator.
- Error: `allowed-address` is empty.
- **E-USER-5:** `group` is neither a built-in group nor a group of `/system/user/group`.
- **E-USER-6:** a session held to a password change asks for anything but `set-password` on its own row. `this password has expired: set a new one first`
- **E-USER-7:** an API token runs an action that changes how a user logs in: any TOTP action or token `rotate`, never a token's whatever its scope or permissions; or `set-password` or `expire-password` on its own user, or on another user without the `user-admin` permission (a token with it may set and expire another user's password, A-2836); or a token without the `user-admin` permission edits a login field of a user row, an SSH key or a root key (A-2753); or any token, with the permission too, edits a login field, SSH key or token of its own user, or a root key that is its own (A-2920). A token is not the person. `an API token without the user-admin permission can't change how a user logs in`
- **E-USER-8:** a person changing their own password or second factor gave no `current-password`, or a wrong one, or the source is locked out. A config commit that changes a person's own `password` is E-USER-8 too (A-2921): use `set-password`. The person's row is followed through a rename and through a remove and add of the same name, so neither is a way round the rule (A-3218). A commit from a web session that changes its own user's SSH keys is E-USER-8 unless it gives `current-password`, which is checked as `set-password` checks it, under the same lockout and the same limit on checks at once (A-2921, A-3065); an SSH or console session gives none. The same is asked of a web session for any commit that adds a way to log in to a shell: a root key, `root-login` turned to `key`, a user in a group holding `shell` (new, or moved there), an SSH key, `principals` or a password of such a user (A-3481, A-3312); also `set-password` or `reset-totp` on another user who reaches a shell, a group with members that comes to hold `shell` or a new login channel while it does, a disabled shell user enabled, an API token made, changed or rotated (A-3934, A-3991), and any setting the schema guards as `login` (the SSH service's `trusted-user-ca` and `revoked-keys`, HA pairing; A-3990); removing one asks for nothing, but a guarded setting asks for any change. `give your current password with this commit to change your own SSH keys from a web session: current-password` A wrong one counts as a failed login from the session's source toward the same lockout and is audited. A user with no password has none to give. `the current password was not accepted`
- **E-RATE** on `set-password`, `enrol-totp`, `disable-totp` and `new-recovery-codes`: the box is already checking other people's current passwords (two at a time, one a user, A-2923). Try again in a moment. `the box is checking other passwords: try again in a moment`
- **E-USER-9:** a person with no password and an enrolled second factor changed their own login (`set-password`, `enrol-totp`, `disable-totp`, `new-recovery-codes`) with no `current-code`, a wrong one or a recovery code, or the source is locked out. A wrong code counts as a failed login from the session's source toward the same lockout, is paced as a wrong code at login is, and is audited. With no second factor enrolled nothing is asked. The CLI asks for the code with no echo when it is wanted. `the current code was not accepted`
- **W-USER-2:** a rollback changes who can log in (users, keys or password hashes that come back or go, a group's `login-channels`, `totp-required` or `permissions`, the SSH service's `trusted-user-ca`, `revoked-keys` or `root-login`; A-3993): the preview lists them and it needs acknowledging. Automatic reverts, to the safe-mode checkpoint or before an unconfirmed commit, are exempt. A rollback never changes the credentials of a user that still exists, found by row id or by name (so one made again under the same name counts): their password, SSH keys, API tokens, `principals` and `totp-required` stay as they are now (so a rollback never changes how an existing user logs in; A-3159), and so do root's keys and `root-login`; a user it brings back that the running config lacks gets the old row and one it removes is removed (A-3159, A-3219), and a notice (N-USER-1) says whose credentials, principals or totp-required were kept; `must-change-password` stays with the password (A-3314). The CLI prints the notice and the warnings of a rollback as it does a commit's (A-3316). A token's secret never comes back either way.
- Error: `name` is a reserved system account, such as `root`, `sshd` or `nobody`.
- Error: a password shorter than `minimum-password-length`.
- Warning: the commit removes the current session's source from your own `allowed-address`. It also needs a confirm (A-128).
- Warning: `allowed-address` includes `0.0.0.0/0` or `::/0`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Blank password | common platform behaviour | Never acceptable |
| Lock screen inactivity policy | common platform property | `logout` covers it |
| RADIUS client login | common platform feature | `Later` as a separate design item. No property is defined yet. |
| RADIUS server, user manager | common platform feature | An appliance firewall should not host the identity store |

## /system/user/settings

Password policy and failed login lockout.

**Backend:** the login helpers keep the counters and apply the lockout from the login cache. The core reads and clears them.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| minimum-password-length | int, 8-128 | 12 | minimum-password-length | control plane | MVP | yes | Checked only when a password is set |
| minimum-categories | int, 0-4 | 0 | minimum-categories | control plane | MVP | yes | Digits, lowercase, uppercase, symbols. M7 |
| reject-username-in-password | yes, no | yes | - | control plane | MVP | yes | M7 |
| password-max-age | duration or none | none | - | control plane | Later | yes | |
| password-history | int, 0-24 | 0 | - | control plane | Later | yes | Keeps old argon2id hashes |
| lockout-threshold | int, 0-100, 0 is off | 5 | - | login helpers | MVP | yes | Failures per user and source in `lockout-window` |
| lockout-window | duration, 1m-1d | 15m | - | login helpers | MVP | yes | Judged like the duration: by the boot clock within a boot (A-3610) |
| lockout-duration | duration, 1m-1d | 15m | - | login helpers | MVP | yes | Within one boot the boot clock decides when a lockout ends, so a step of the system clock (the first sync of a clock that was wrong) neither ends it nor lengthens it; after a reboot the wall time stored decides. The state file keeps the boot id and the boot clock beside each failure and lockout (`failures-boot`, `locked-boot`, A-3610): fields an older release ignores and a file without them is read by the wall clock, so no stored-format number moves |
| lockout-ipv6-prefix | int, 48-128 | 64 | - | login helpers | MVP | yes | An IPv6 source counts as its /64, so a host with a /64 can't try from a fresh address each time (A-142). IPv4 counts each address |
| lockout-source | yes, no | yes | - | control plane; nftables set on management ports | Later | yes | Also blocks the source address |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| locked-users | lockout counters | - | MVP | User, source, until |
| locked-sources | control plane | - | Later | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| clear-lockouts | Clears all lockouts: users' logins and the API sources locked out by refused tokens; the answer counts each | MVP |

### Validation
- **W-USER-3:** `lockout-threshold=0`. `with no lockout, passwords can be guessed for as long as anyone likes` (its own code: it was W-USER-2, which a rollback raises for something else, so one acknowledgement answered both; A-3993).
- Note: lockouts never apply on the local console, so a lockout cannot strand the box.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| None | | |

## /system/user/session

Live sessions across all channels. Read-only, with a kill action.

**Backend:** the control plane's session table. A CLI session registers itself with its channel, source and process at start. A `/system/shell` session is listed as its own row, under the CLI session that started it. Web and API sessions come from their tokens at M8.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|

None.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| id | session table | - | MVP | |
| user | session table | name | MVP | |
| group | session table | group | MVP | |
| via | session table | via | MVP | console, ssh, shell, cli, web, api |
| address | session table | address | MVP | An IPv4-mapped source shows as IPv4. For a web session, the address of its last request |
| login-address | session table | - | MVP | Where the session logged in from, which does not change |
| key | `ExposeAuthInfo` | - | MVP | The fingerprint of the key that logged in, if one did |
| started | session table | when | MVP | |
| last-active | session table | - | MVP | Last input, not output |
| parent | session table | - | MVP | For a shell, the CLI session that started it |
| safe-mode | session table | - | MVP | True if this session holds safe mode |
| commit-mode | session table | - | MVP | `staged`, or `auto` when the session commits each change that validates at once, set by `/commit auto=on` or `auto=off`, or at the start of an interactive session by the `commit-mode` preference (D-05) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| kill | Ends the session: signals the SSH or console session's CLI, which exits, ends its shells, or revokes the web token. Audited. A session holding safe mode reverts, after the grace period, as any lost session does | MVP |

### Validation
- Warning: killing your own session.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Relayed-session flag | common platform field | No management relay protocol here |
| Messages to another session | common platform feature | Later |

## /system/user/group

Permission sets, by path prefix.

**Backend:** control plane authorisation, applied identically to the CLI, REST API and web UI since they share paths. One resolver (`auth.Resolve`) turns a group's name into its rules, permissions and channels, and the API socket, the login cache, API tokens and the `check` action all use it (A-1490).

**Rules.** A rule is `<path-prefix>:<verbs>`, for example `/firewall:read,write`.

- The longest matching prefix wins.
- `!` before a verb revokes it at that prefix.
- No match means no access.
- `read` never returns a secret value.

**Built-in groups:** `full` (`/:read,write` and every permission) and `read` (`/:read`, `login-channels` ssh and api, for the monitoring API user). Built-ins are in code and cannot be changed or given to a group of your own as a name (E-GROUP-1); the `builtins` action lists them. A user's `group` names a built-in or a row of this object (E-USER-5 if neither). A group change applies at the next request, in open sessions too, and the login cache is rewritten in the same commit.

**No escalation (A-1491).** Someone who is not root may not commit a group with a path verb or a permission they do not hold themselves, nor put a user, themselves included, in such a group. A login channel the committer's group lacks, or `totp-required` off under a committer whose group has it on, counts as something given too (A-3041). A token gives no more than both its user's group and its own scope and permissions (A-2810). `user-admin` may be given only by someone who holds every permission. E-GROUP-5 names the permission or rule.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | control plane | MVP | yes | `full` and `read` are reserved |
| path-rules | list of `<prefix>:<read,write>` | empty | policy | control plane | MVP | yes | Per-path read and write |
| permissions | list of commit, rollback, safe-mode, shell, tools, capture, reboot, user-admin, backup-secrets, addon, update, dns-raw | empty | policy | control plane | MVP | yes | `commit`: may apply the candidate. `rollback`: may roll back. `safe-mode`: may enter safe mode. `shell`: root on the box (A-126), audited. `tools`: ping, traceroute, dns-lookup, wol, bandwidth-test. `capture`: capture and traffic, which see traffic contents. `reboot`. `user-admin`: may change users, groups and tokens, separate from `/system/user:write` so a path rule alone cannot grant it. `backup-secrets`: may export secrets under a passphrase. `addon`: may install, upgrade, revert, remove, restart and clear addons. `update`: may install, keep, revert, retry and cancel an update; `activate`, `remove` and `force` also need `rollback`; checking and reading status need only read. `dns-raw`: may set the resolver's `custom-server` and `custom-toplevel`, which is root on the box through the resolver; a permission of its own so a group can hold it without `shell`, and a path rule on `/ip/dns` does not grant it |
| login-channels | list of console, ssh, web, api | console,ssh,web | ssh, web, api, local | login cache | MVP | yes | `api` is required for tokens |
| totp-required | yes, no | no | - | login cache | MVP | yes | Every member must give a TOTP code on a password login, and enrol first (a user's own flag also counts) |
| comment | string | empty | comment | control plane only | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| members | control plane | - | MVP | |
| builtin | control plane | - | MVP | Always no for a row; the built-ins are listed by `builtins` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| check | Says whether a user may do something (`path` with `verb`, or a `permission`) and the rule that decides it. Read-only | MVP |
| builtins | Lists the built-in groups with their rules, permissions, channels and members. Read-only | MVP |

### Validation
- **E-GROUP-1:** the name is a built-in group's. `is a built-in group's name: pick another`
- **E-GROUP-2:** a rule's prefix is not a path of this box. `{prefix} is not a path of this box: a rule's prefix must be a path, such as /firewall or /interface`
- **E-GROUP-3:** removing a group that has members. `group {name} has members ({users}): move them to another group first`
- **E-GROUP-4:** `commit` without `write` on any path, or `rollback` without `commit`. `commit needs write on at least one path, or it has nothing to commit`
- **E-GROUP-5:** a commit would give a group, or a user, more than the committer holds. `group {name} would give {what}, which you don't hold: you can only give what you have` Applies as well to changing how another user logs in (A-2261): their `password`, `allowed-address`, `principals`, `totp-required` or `disabled`, their SSH keys, API tokens and root keys, added, changed or removed, and the actions `set-password`, `expire-password`, `reset-totp` and token `rotate`, when the committer's group lacks something the user's group gives.
- **E-USER-5:** a user's group is neither a built-in nor a row of this object. `is neither a built-in group (full, read) nor a group of /system/user/group: add the group first, or move its members before removing it`
- **W-GROUP-1:** `write` on `/system/user` without `user-admin`, which has no effect.
- **W-GROUP-2:** `shell`, because a real shell bypasses path rules.
- **W-GROUP-3:** `capture`, because capture exposes traffic contents.
- **W-GROUP-5:** `dns-raw`, because the resolver's custom text is root-level. `dns-raw is root on the box through the resolver's custom text, whatever the path rules say`
- **W-GROUP-4:** the `api` channel with no rule giving read anywhere, so a token for the group could do nothing.
- Alarm `user-without-group`: a user's group does not exist, as after a rollback past its removal; the user has no access until it is added again or they move.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| skin | common platform property | Web UI per-group skins are not planned |
| Vendor GUI and telnet login policies | common platform policies | Those services do not exist here |
| ftp policy | common platform policy | No FTP service. Files use the API and SFTP. |
| password policy | common platform policy | Users can always change their own password |

## /system/user/ssh-key

Public keys for SSH login. From a web session, adding, changing or removing a key of the session's own user needs the current password, given with the commit (A-2921); an SSH or console session needs none, and another user's keys stay under the escalation rule (A-2261). A key of another user who reaches a shell, and a root key, need it from a web session too (A-3481).

**Backend:** the login cache, served to sshd by `AuthorizedKeysCommand`, which writes `restrict,pty`, `from="..."` and the key's own options for each key. `pty` because `restrict` alone refuses a terminal, and the CLI needs one for an interactive session; forwarding stays off through `DisableForwarding` (A-466). Changes apply at the next login. `ExposeAuthInfo` tells the CLI which key logged in, so `last-used` is exact.

**Key types**, from sshd(8): `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `ssh-rsa`, `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`. `ssh-dss` is refused, saying it's no longer supported by OpenSSH. A post-quantum hybrid key type is accepted once Alpine's OpenSSH has one (unverified).

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| user | user name | required | user | login cache | MVP | yes | |
| key | single-line OpenSSH public key | required | key | key output | MVP | yes | Set on add, then immutable. Options before the key type are refused: these settings are the options |
| allowed-from | list of IP prefixes | user's allowed-address | - | `from="..."` option | MVP | yes | Must be within the user's `allowed-address` |
| expires | date and time, or unlimited | unlimited | - | the helper leaves the key out after it, and writes `expiry-time=` | MVP | yes | Both, so an expired key fails even if the cache is stale |
| verify-required | yes, no | no | - | `verify-required` option | MVP | yes | Security keys: a PIN or other user verification |
| touch-required | yes, no | yes | - | `no-touch-required` option when no | MVP | yes | Security keys only |
| comment | string | empty | info | control plane only | MVP | yes | `key` keeps only the type and the key, so the key's own trailing comment goes here if wanted |
| disabled | yes, no | no | disabled | key omitted | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| key-type | parsed key | key-type | MVP | Security keys say so |
| bits | parsed key | bits | MVP | |
| fingerprint | parsed key, SHA-256 | fingerprint | MVP | |
| last-used | `ExposeAuthInfo`, recorded by the CLI at login, and sshd's `Accepted publickey` log line (A-413) | - | MVP | Exact, not an estimate (A-143) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| import | Stages one row per line of an `authorized_keys` file for one user, refusing the whole set if any line fails | MVP |

### Validation
- Error: `key` does not parse, has options, or is multi-line.
- Error: `key` is DSA.
- Error: an RSA key is below `required-rsa-size`.
- Error: the same key is on another user.
- Error: `allowed-from` is outside the user's `allowed-address`.
- Error: `verify-required` or `touch-required=no` on a key that isn't a security key.
- Warning: a key type is not in the SSH service's `pubkey-algorithms`, because it could never log in.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Private key import | common platform feature | The router does not need user private keys |
| `cert-authority` per user | authorized_keys option | `trusted-user-ca` on the SSH service, with `principals` per user, covers it (A-130) |

## /system/user/root-key

Root's public keys, for SSH login while `/system/service/ssh` `root-login=key` (A-300, A-410). Root has no `/system/user` row, so its keys are rows of their own: an ssh-key with no `user`, and with `allowed-from` required, as root has no `allowed-address` to fall back on. They exist so tests, the real-box phases and the trial library can drive the box as plain `ssh root@box cmd`, with stdin and the real exit code, on the image that ships.

**Backend:** the login cache's `root` section, written only while `root-login=key`, served to sshd by the same `AuthorizedKeysCommand` helper as users' keys, as `restrict,pty,from="..."` and the key's own options (A-411), as users' are (A-466). With `root-login=no` the section isn't written and the helper prints nothing for root, whatever sshd's config says, so the two layers agree and either alone keeps root out. The cache is on the state dataset and sshd keeps the config the core last wrote, so with the core down root login still works, or still doesn't. Changes apply at the next login.

**The account stage.** With `UsePAM yes`, sshd runs PAM's account stage after a key is accepted. For root, the helper lets it through only on SSH and only while the cache has `root`, and first appends the login to `root-logins.jsonl` beside the cache, under the state lock and synced. If that can't be written, the login is refused, so no root login goes unrecorded (A-413). The core moves each record into the audit log as a `login.root` event, with the source and the key's fingerprint, at boot, each pass, and before the log is read. sshd's `SSH_AUTH_INFO_0` is empty in the account stage on OpenSSH 10.3 (lab, 2026-11-13), so the fingerprint comes from sshd's own log line instead (A-828, A-413): the helper records the connection's pid with the login, `Accepted publickey for ... ssh2: TYPE SHA256:...` reaches logd under that pid, and the core, which reads those lines from logd every half second, keeps the key under the connection, sets the key's `last-used`, and adds the key to the record and to the audit entry when it takes the record. A line counts only from root's own `sshd` process, and is matched to a login by pid, user and time (within 30 seconds). A login by key whose key isn't known yet is held back from the audit for up to 3 seconds for the line to arrive; after that it is audited saying the key wasn't named, while `last-used` is still set if the line comes later.

**Every login is recorded (A-805).** Every SSH login, by key or password, and every refusal in either PAM stage, is appended by the helper to `logins.jsonl` beside the cache, root's only, under the state lock and synced: the user, the channel, the source, the method (`publickey` or `password`: sshd's `SSH_AUTH_INFO_0` is empty in the account stage on OpenSSH 10.3, so the auth stage, which runs only for a password, leaves a mark for the account stage, and a password whose mark can't be left is refused, A-806), the key's fingerprint where sshd names it, the result, and why a refusal was made. The console's login program records each password tried the same way. Nothing secret is kept: never a password, and a name the cache doesn't know is recorded as unknown, as it can be a password typed at the name prompt. The core moves each into the audit log as a `login` event when it moves root's. Past 1 MiB, a refused attempt is counted instead of written, and the count is audited, so nobody guessing from outside can fill the disk and nothing is dropped unseen; a good login is always written. A record that can't be written doesn't stop the login, as a full disk mustn't lock everyone out, unlike root's, which does.

**How the core knows how a session logged in (A-806).** A good login also leaves a session record in `sessions/` beside the cache, root's, mode 0700, named by the process holding the login and that process's start time: sshd's privileged process for the connection, which every process of the session descends from, or the console's login program, which becomes the CLI. When the CLI opens a session, the core walks up from the process the kernel names as its peer to the nearest one with a record, and takes the channel, source, method and key from it, in place of what the client says. Whether a second factor is asked is decided by that record alone. A process with no record, or another user's, is taken as a password login. The core removes records whose process has gone.

**Passwords never.** sshd's `PermitRootLogin prohibit-password` refuses a password for root, and the password helper refuses one too, without counting it towards lockout, as there's no password to guess and counting would only let anyone lock root's key out from a source (A-412). Certificates never log in as root: the principals helper prints none for it.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| key | single-line OpenSSH public key | required | key | key output | MVP | yes | Set on add, then immutable. Options before the key type are refused |
| allowed-from | list of IP prefixes | required | - | `from="..."` option | MVP | yes | Must be non-empty. A bare address is a /32 or /128. `allowed-from` on the SSH service still narrows it |
| expires | date and time, or unlimited | unlimited | - | the helper leaves the key out after it, and writes `expiry-time=` | MVP | yes | |
| verify-required | yes, no | no | - | `verify-required` option | MVP | yes | Security keys only |
| touch-required | yes, no | yes | - | `no-touch-required` option when no | MVP | yes | Security keys only |
| comment | string | empty | - | control plane only | MVP | yes | |
| disabled | yes, no | no | - | key omitted | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| key-type | parsed key | - | MVP | Security keys say so |
| bits | parsed key | - | MVP | |
| fingerprint | parsed key, SHA-256 | - | MVP | |
| last-used | sshd's `Accepted publickey` log line, read by the core from logd | - | MVP | A-828, A-413. The helper can't read the key: `SSH_AUTH_INFO_0` is empty in the account stage |

### Validation
- Error: `key` does not parse, has options, or is multi-line, or is DSA.
- Error: an RSA key is below `required-rsa-size`.
- Error E-KEY-4: the same key is a user's key too. A key logs in as one account only.
- Error E-KEY-5: `allowed-from` is empty.
- Error: `verify-required` or `touch-required=no` on a key that isn't a security key.
- Warning W-KEY-1: `allowed-from` includes `0.0.0.0/0` or `::/0`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Root by password | sshd's `PermitRootLogin yes` | Never (A-300). A password can be guessed, and a key is what scripts use |
| Root by certificate | `TrustedUserCAKeys` with a principal of `root` | Root's keys are listed one by one, so each is a row to see and remove (A-410) |
| Root on the console | `getty` login | The console logs in to the CLI as a user, and its rescue shell is for those users (A-125) |

## /system/user/api-token

Tokens for REST API access, scoped by path, with expiry.

**Backend:** the control plane generates 256 bits at random, shows the token once, and stores only its SHA-256 hash. A slow hash is unnecessary for a high-entropy random value. A token is `fwt_<id>_<secret>`: `id` is 16 base32 characters and public, to find a token from a log line; `secret` is 43 base64url characters. It is sent as `Authorization: Bearer`, and only so: a token in a query string or a cookie is refused and counted as a refused use (A-1492).

**Effective permission** is the intersection of the token's `scope` and its user's group, and of its `permissions` and its group's. A token can never exceed its user. The reference deployment's monitoring token uses a user in the built-in `read` group, with `allowed-from` set to the monitoring host.

**Shown once.** Adding a row, or `rotate`, returns the token on that reply and nowhere else: not in the commit, the candidate, the audit entry (which has the id only) or a later read.

**Reading the new token's secret, in each mode.** In the CLI, `add` and `rotate` print it to the creating session only. At a terminal a line says it is shown once and can't be shown again, then the line `token: fwt_...` follows. With output that is not a terminal (a pipe, `ssh box 'cmd'`, a script) standard output holds the `token:` line alone, and the note goes to standard error, so `... | grep '^token:'` takes it. With `--json` the whole reply is written as it came, the secret under `revealed`. In the web interface the reply is shown once in the window. Over REST the reply to the add carries it under `revealed`. A later `print`, `get`, `show-secrets` or export never has it, and neither do history, the audit log or the candidate.

**Retired for good.** `rotate` and `revoke` put the old secret in a retired set at once, synced, with no commit. A secret in it never authenticates, whatever the configuration says, so a rollback can't bring a revoked or rotated token back. The pair's replicator carries the set, merged by union.

**Use.** Checked in order, each refusal with its own reason in the audit log: retired, disabled, expired, user disabled, the user's group lacks `api`, source outside `allowed-from` (an IPv4-mapped source counts as its IPv4 address; a link-local source matches an entry with its zone), source locked out. No second factor: a token is a key. A refused use waits a second, counts toward `lockout-threshold` per source (IPv6 by `lockout-ipv6-prefix`), and a locked source is refused unchecked. Audited as `token.refused`, at most one entry per source per minute with a count of the rest.

**Request rate (A-5711).** A token that passed every check is then held to the api service's `token-request-rate` and `token-request-burst`, one bucket per token id, REST and MCP counted together. A request over it is answered 429 with `Retry-After` (E-TOKEN-10), counted in the token's `rate-limited-requests` and the api service's `refused-token-rate`, and audited as `token.rate-limited` at most once a minute for each source of a token (an IPv6 source counted by its prefix) with a count of the rest. It is not a refused use: it waits no second, counts toward no lockout and no `login-rate`, and one token's rate never holds another's requests.

**Self-service (A-1542).** A user may add, change, rotate and revoke tokens of their own account without `user-admin`, if their group's path rules allow write on this path and the `api` channel. Anyone else's need `user-admin`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | control plane | MVP | yes | Unique on the box, so a token is found by name |
| user | user name | required | user | control plane | MVP | yes | Immutable. The user's group must allow the `api` channel. |
| scope | list of `<prefix>:<read,write>` | required | - | control plane | MVP | yes | No default, so an unscoped token cannot exist |
| permissions | list of the group permissions | empty | - | control plane | MVP | yes | A subset of the user's group's (A-1543); `shell` and `dns-raw` are never allowed. `user-admin` is the one that lets a token change users, groups, SSH keys and other users' tokens through the API, with the group's own limits (E-GROUP-5) and the token's name in the audit record; without it a token writes nothing under `/system/user` (A-2753, A-2810) |
| expires | date, duration or unlimited | 90d | - | control plane | MVP | yes | A duration counts from creation and is kept as a date, so editing another field does not move it. `never` is allowed but draws a warning |
| allowed-from | list of IP prefixes | required | - | control plane | MVP | yes | Must be within the user's `allowed-address`. A link-local prefix needs its interface: `fe80::/64%lan0`, matched by the interface on this box, however the source's zone is spelled. A name that is no interface here never matches. The services' own `allowed-from` takes no zone |
| rate-limit | requests per minute, 1 to 100000, or none | unset | - | control plane | MVP | yes | A token's own rate, REST and MCP together, ahead of the api service's `token-request-rate` (A-5746). Unset follows the service; `none` puts no limit on this token. The burst stays the service's `token-request-burst` |
| token-id | string, 16 base32 characters | set by the box | - | control plane | MVP | yes | The public part of the token. Immutable and computed: the box makes it when the token is made, a client that gives it is refused (E-COMPUTED), and the web form draws it read-only |
| created | date | set by the box | - | control plane | MVP | yes | When the token was made. Immutable and computed: the box sets it, and a client that gives it is refused (E-COMPUTED) |
| secret | secret, write-only | made when the row is added | - | control plane | MVP | yes | Stored as a SHA-256 hash; reads say only that it is set. Shown once, as part of the token, when made |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | control plane | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| token | control plane | - | MVP | `is-set` only, after creation |
| state | control plane | - | MVP | active, disabled, expired, revoked, user-disabled, channel-refused, or no-secret (a rollback past its rotation) |
| id | control plane | - | MVP | `fwt_<id>`, the public part |
| expires-after | control plane | - | MVP | |
| last-used | control plane | - | MVP | Kept outside the configuration, so use makes no commit |
| last-used-from | control plane | - | MVP | |
| refused-uses | control plane | - | MVP | Right id with the wrong secret, or from outside `allowed-from`: the count |
| last-refused-from | control plane | - | MVP | The source of the last one |
| rate-limited-requests | control plane, in memory | - | MVP | Requests refused because the token was over the api service's `token-request-rate`, since the core started (A-5711). Not refused uses, and no lockout counts them |
| last-rate-limited-at | control plane, in memory | - | MVP | When the last of them was; left out until there has been one |
| request-count | control plane | - | Later | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| rotate | Issues a new secret, shown once, and retires the old one at once with no commit Never by a token (`no-token`); from a web session it takes `current-password` (A-3934, A-3991, A-3997). | MVP |
| revoke | Retires the secret at once with no commit. The row stays, with state `revoked`, until it is removed; a rollback can't undo it | MVP |

Making a token is adding the row: the reply shows the token once. There is no separate create action.

### Validation
- **E-TOKEN-1:** the user is not a Flintwall user of this box. `must be a Flintwall user of this box`
- **E-TOKEN-2:** `scope` goes beyond the user's group. It is rejected instead of silently narrowed. `the rule {rule} goes beyond the user's group, and a token is never narrowed silently: remove it or give the group more`
- **E-TOKEN-3:** `allowed-from` is empty, or outside the user's `allowed-address`. `{prefix} is outside the user's allowed-address: a token can't be used from where its user can't log in`
- **E-TOKEN-4:** `permissions` names one the user's group does not hold. `the {permission} permission is not one the user's group holds`
- **E-TOKEN-5:** `permissions` names `shell` or `dns-raw`. `{permission} is never allowed on a token: a leaked token must not be root on the box`
- **E-TOKEN-6:** the user's group does not allow the `api` channel. `the user's group doesn't allow the api channel, so a token for them could never be used`
- **E-TOKEN-8:** the row has an id and no secret, as after a restore from a plain export, which carries no secret (A-5731). `/export show-secrets` and a backup with secrets keep a token working with its original secret (A-5712). `the token has no secret, as after a restore from a plain export: restore from /export show-secrets or a backup with secrets to keep its original secret, or set secret=auto on it for a new one, shown once, or remove it`
- **E-TOKEN-9:** `rotate` or `revoke` could not write the retired set, so the old secret still works. The action fails and says so.
- **W-TOKEN-1:** `expires=unlimited`. `the token never expires: a leaked one works for ever`
- **W-TOKEN-2:** the token holds `backup-secrets`. `this token may take secrets off the box under a passphrase`
- Alarms: `token-expiring:<user>/<name>` when a token expires within 14 days, and `token-expired:<user>/<name>` until it is disabled or removed.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Scoped OAuth clients | common API pattern | Bearer tokens meet the requirement |

## /system/service

The management services: `ssh`, `web` and `api`. Each is a singleton under this path, `/system/service/ssh`, `/system/service/web` and `/system/service/api`, so each always exists and none can be added or removed (A-145). The REST paths are the ones a fixed row would have. `ssh` is built in M6, and `web` and `api` with the web UI in M8.

**No default reachability.** "A new VLAN can reach management" must not be possible.

- A service is reachable only from zones that name it. `allowed-zones` on a service and `management` on `/firewall/zone` are one stored relation, kept on the zone. At M6 it's edited there and shown on the service as status, and the web UI edits it from either side at M8 (A-145).
- `allowed-from` narrows further, within those zones. It never opens a service by itself, because a list with no zone would mean every zone.
- A new interface belongs to no zone. A new zone names no service. Adding an interface to a listed zone does grant access, and the commit preview says so.
- There is no `any` value. Allowing every address in a zone is the empty `allowed-from`, and a zone must still be named.
- First boot enables SSH and web only on the zone the installer names as management. The local console is always available.
- Sockets are also limited by `listen-address`, so there are two independent layers.
- A commit changing `disabled`, `port`, `listen-address`, `allowed-from`, `password-auth`, `password-auth-from`, `address-family` (A-317) or `root-login` (A-300) needs a confirm (A-128). Setting a field to its default when it was unset changes nothing, and needs none.

## /system/service/ssh

**Backend:** an `sshd_config` generated by the core, checked with `sshd -t` and applied with SIGHUP, which leaves existing sessions running, along with the files it names: trusted CA keys, revoked keys, the banner and the host certificate, each written atomically and checked before the reload. Host keys are generated by `ssh-keygen` the first time they're needed, on the state dataset. Reachability is enforced by the `management` row in `<zone> -> self`, defined in [firewall.md](firewall.md), which follows `port`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| disabled | yes, no | no | disabled | sshd running | MVP | yes | Checked on every pass, by sshd's pid file: `yes` with no sshd running starts it, `sshd -f <config>` as the OS's service does, and `no` stops one that runs, sessions already open staying (A-953). A start that fails is the `sshd-not-running` alarm with sshd's own words, tried again each pass, not a failed commit |
| port | list of int, 1-65535 | `[22]` | port | `Port`; the firewall's management row | MVP | yes | |
| listen-address | list of IP addresses or interface names | any | - | `ListenAddress` | MVP | yes | The nftables layer still applies. An interface's name binds its addresses as they are, and the next pass after they change binds the new ones, with SIGHUP: an IPv6 address only once it's no longer tentative, as one in duplicate address detection can't be, and not a link-local one. With none yet, sshd binds loopback and an alarm says so (A-185). A literal address the box hasn't got now (an HA address on the standby, one since removed) is left out the same way, with the `sshd-listen-address-absent` alarm, unless `ip-nonlocal-bind` is on, as sshd can't bind it (A-954). After each SIGHUP the core waits for sshd to listen again, and puts the config before back if it doesn't (A-952). `<interface>@<pool>` (A-107) follows with pools, in M7 |
| allowed-from | list of IP prefixes or alias names | empty | available-from | sshd `Match Address` refusing every other source, and the firewall's management row's source match | MVP | yes | Narrows within the allowed zones, in sshd and in the firewall's management row, and in the failsafe. Empty means the whole zone. An alias is what it holds now: the row matches its sets, and sshd's Match is rewritten as it changes. One with nothing lets nobody in. Past 8192 prefixes sshd's own Match is left out, with an alarm, and the row narrows alone (A-185) |
| max-sessions | int, 1-1000 | 20 | max-sessions | the core's session table | MVP | yes | Logged-in sessions only. Not `MaxStartups`, which limits connections not yet logged in (A-135) |
| address-family | any, inet, inet6 | any | - | `AddressFamily` | MVP | yes | |
| password-auth | yes, no | yes | - | `PasswordAuthentication` | MVP | yes | `yes` is needed until keys exist. A warning recommends turning it off once an administrator has one |
| password-auth-from | list of IP prefixes or alias names | empty | - | `PasswordAuthentication no`, then `Match Address` turning it on only there | MVP | yes | Empty means everywhere `allowed-from` allows. The usual hardening: passwords from the management LAN only |
| kbd-interactive-auth | yes, no | no | - | `KbdInteractiveAuthentication` | Later | yes | Not needed for TOTP, which the session asks for (A-502). When built, the auth stage's password mark (A-806) must follow PAM's conversation into the child process sshd runs it in |
| pubkey-auth | yes, no | yes | - | `PubkeyAuthentication` | MVP | yes | Keys and certificates |
| root-login | no, key | no | - | `PermitRootLogin no` or `prohibit-password`; the login cache's `root` section | MVP | yes | `key` lets root log in over SSH with its keys in `/system/user/root-key`, never by password, for tests and scripts (A-300). A standing alarm, `root-login`, says so while it's on, each root login is audited as `login.root`, and changing it needs a confirm (A-128). Turning it off refuses new root logins, and one already open stays until it ends, as sshd's reload leaves every session (A-415) |
| trusted-user-ca | list of OpenSSH public keys | empty | - | `TrustedUserCAKeys` file | MVP | yes | User certificates signed by these log in as the user whose `principals` they name (A-130) Changing it needs what a root key needs: a group that holds every permission, never an API token, and the current password from a web session or its terminal (schema guard `login`, A-3990). |
| revoked-keys | list of public keys, or one key revocation list in base64 | empty | - | `RevokedKeys` file | MVP | yes | Written atomically and checked before sshd reloads, as an unreadable file refuses every key login (A-130) Changing it needs what a root key needs: a group that holds every permission, never an API token, and the current password from a web session or its terminal (schema guard `login`, A-3990). A removal asks too: it lets a key in again. |
| host-certificate | string, an OpenSSH certificate for one of the host keys | none | - | `HostCertificate` | MVP | yes | Must certify a key in `host-key-types` |
| auth-methods | list | any | - | `AuthenticationMethods` | Later | yes | |
| kex-algorithms | list | OpenSSH default | - | `KexAlgorithms` | MVP | yes | Completion from `ssh -Q kex` |
| ciphers | list | OpenSSH default | - | `Ciphers` | MVP | yes | Completion from `ssh -Q cipher` |
| macs | list | OpenSSH default, minus `hmac-sha1` and `hmac-sha1-etm@openssh.com` | - | `MACs` | MVP | yes | Completion from `ssh -Q mac` |
| host-key-types | list of ed25519, ecdsa, rsa | ed25519, rsa | - | `HostKey` | MVP | yes | Keys are generated once and kept |
| host-key-algorithms | list | OpenSSH default | - | `HostKeyAlgorithms` | Later | yes | |
| pubkey-algorithms | list | OpenSSH default | - | `PubkeyAcceptedAlgorithms` | Later | yes | |
| required-rsa-size | int, bits, 1024-16384 | 2048 | - | `RequiredRSASize` | MVP | yes | Upstream default is 1024 |
| idle-timeout | duration, 0s-1d, 0 is off | 10m | - | `ChannelTimeout session=<n>`, `UnusedConnectionTimeout` | MVP | yes | sshd's backstop. `ClientAliveInterval` only probes for a dead peer and does not end an idle live session. The CLI's own timer, which counts input only, is the one that normally ends a session (A-137) |
| client-alive-interval | int, seconds, 1-60 | 5 | - | `ClientAliveInterval` | MVP | yes | Dead-peer detection, about 15 s with the default count, which is what safe mode's detection time assumes (A-134) |
| client-alive-count-max | int, 1-10 | 3 | - | `ClientAliveCountMax` | MVP | yes | 0 would turn termination off, so safe mode would never notice a dead session |
| max-auth-tries | int, 1-100 | 3 | - | `MaxAuthTries` | MVP | yes | Upstream default is 6 |
| max-startups | `start` or `start:rate:full` | 10:30:100 | - | `MaxStartups` | MVP | yes | Connections not yet logged in: past start, rate percent are refused, and all past full |
| per-source-netblock-size | string, `<ipv4 bits>:<ipv6 bits>` | 32:64 | - | `PerSourceNetBlockSize` | MVP | yes | Upstream counts each IPv6 address alone, so a /64 would be 2^64 sources (A-142) |
| per-source-max-startups | int, 1-10000, or unlimited | unlimited | - | `PerSourceMaxStartups` | MVP | yes | Per source, by `per-source-netblock-size`. The lower of this and `max-startups` holds |
| per-source-penalties | yes, no | yes | - | `PerSourcePenalties` | MVP | yes | sshd's own penalties, on by default in OpenSSH 10, run before PAM, beside the core's lockout. Written whole, every keyword, with OpenSSH's own defaults, as sshd -T prints them on 10.3_p1 (A-186) |
| penalty-crash | duration, 0s-1d | 90s | - | `PerSourcePenalties crash:` | MVP | yes | A client that makes sshd crash |
| penalty-authfail | duration, 0s-1d | 5s | - | `PerSourcePenalties authfail:` | MVP | yes | Disconnecting after failing to log in |
| penalty-invaliduser | duration, 0s-1d | 5s | - | `PerSourcePenalties invaliduser:` | MVP | yes | Trying a user that doesn't exist |
| penalty-noauth | duration, 0s-1d | 1s | - | `PerSourcePenalties noauth:` | MVP | yes | Disconnecting without trying to log in |
| penalty-grace-exceeded | duration, 0s-1d | 10s | - | `PerSourcePenalties grace-exceeded:` | MVP | yes | Not finishing within `login-grace-time` |
| penalty-refuseconnection | duration, 0s-1d | 10s | - | `PerSourcePenalties refuseconnection:` | MVP | yes | Refused by sshd's `RefuseConnection`, which Flintwall doesn't write |
| penalty-max | duration, 0s-1d | 10m | - | `PerSourcePenalties max:` | MVP | yes | The longest a source is refused |
| penalty-min | duration, 0s-1d | 15s | - | `PerSourcePenalties min:` | MVP | yes | Accrued before a source is refused at all |
| penalty-max-sources4 | int, 1-16777216 | 65536 | - | `PerSourcePenalties max-sources4:` | MVP | yes | IPv4 sources tracked |
| penalty-max-sources6 | int, 1-16777216 | 65536 | - | `PerSourcePenalties max-sources6:` | MVP | yes | IPv6 sources tracked, by `per-source-netblock-size` |
| penalty-overflow | permissive, deny-all | permissive | - | `PerSourcePenalties overflow:` | MVP | yes | When the IPv4 table is full: drop penalties early, or refuse every new source |
| penalty-overflow6 | permissive, deny-all | as penalty-overflow | - | `PerSourcePenalties overflow6:` | MVP | yes | The same for IPv6 |
| per-source-penalty-exempt | list of IP prefixes or alias names | empty | - | `PerSourcePenaltyExemptList` | MVP | yes | Never penalised, such as a monitoring host. An alias is what it holds now |
| login-grace-time | int, seconds, 1-600 | 30 | - | `LoginGraceTime` | MVP | yes | Upstream default is 120 |
| ssh-max-sessions | int | 10 | - | `MaxSessions` | Later | yes | Sessions per connection |
| log-level | QUIET, FATAL, ERROR, INFO, VERBOSE, DEBUG | INFO | - | `LogLevel` | MVP | yes | |
| rekey-limit | size and time | OpenSSH default | - | `RekeyLimit` | Later | yes | |
| compression | yes, no | yes | - | `Compression` | Later | yes | |
| ip-qos | DSCP names | OpenSSH default | - | `IPQoS` | Later | yes | |

The pre-login banner is `/system/note` `login-banner`, one text for SSH's `Banner` and the console's issue file.

Fixed sshd values, not settable: `PermitRootLogin no`, except `prohibit-password` while `root-login=key` (A-300, A-411), `DisableForwarding yes`, `X11Forwarding no`, `AllowTcpForwarding no`, `AllowAgentForwarding no`, `AllowStreamLocalForwarding no`, `PermitTunnel no`, `PermitUserRC no`, `PermitUserEnvironment no`, `PermitEmptyPasswords no`, `HostbasedAuthentication no`, `PrintMotd no`, `ExposeAuthInfo yes`, `UsePAM yes`, `AuthorizedKeysFile none`, `UseDNS no`, and the helpers in `AuthorizedKeysCommand` and `AuthorizedPrincipalsCommand`. `DisableForwarding` covers every kind of forwarding, and the others stay as a second statement of the same thing. `ExposeAuthInfo` tells the CLI which key or certificate logged in. `PrintLastLog` isn't written: Alpine's OpenSSH 10.3_p1 is built without lastlog, says `Unsupported option PrintLastLog` on every connection, and prints none, measured at M6.

**Measured at M6 on Alpine 3.24's `openssh-server-pam` 10.3_p1** (test/e2e/m6_linux_test.go):

- `pam_exec.so` is in Alpine's `linux-pam`, at `/usr/lib/security/pam_exec.so`, and `expose_authtok` gives the password on stdin ending at a NUL.
- sshd expands `%C` into one argument holding all four values, client address first, not four arguments.
- sshd's own `PerSourcePenalties` are on by default: after a few failures from one source, by `per-source-netblock-size`, it refuses connections from it for some seconds, before PAM is asked. That's beside the core's lockout, not instead of it: a lockout lasts `lockout-duration`, and the penalty seconds.  At M6's finish they are all settings of `/system/service/ssh` (A-186), and sshd logs each with `srclimit_penalise: ipv4: new 192.0.2.10/32 active penalty of 5.000 seconds for penalty: attempted authentication by invalid user` at `VERBOSE`, and each connection it then refuses with `drop connection #0 from [192.0.2.10]:59924 on [192.0.2.1]:22 penalty: ...`, measured on 10.3_p1.
- An account whose shadow password is `*` takes keys and the PAM password, over both families, and the shadow entry authenticates nothing on its own (A-144).

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | the core | - | MVP | running, disabled, failed |
| listening-on | socket table | - | MVP | Actual addresses and ports |
| allowed-zones | `/firewall/zone` `management` | - | MVP | The zones that name `ssh` |
| effective-prefixes | the core | - | MVP | What `allowed-from` leaves, or the whole zone |
| active-sessions | session table | - | MVP | |
| host-key-fingerprints | parsed host keys | - | MVP | |
| effective-kex, effective-ciphers, effective-macs, effective-host-key-algorithms, effective-pubkey-algorithms | `sshd -T` | - | MVP | What sshd will really offer, as the defaults are OpenSSH's and nothing else shows them |
| config-file | the core | - | MVP | The generated `sshd_config`, as written |
| effective-penalties | `sshd -T` | - | MVP | PerSourcePenalties as sshd will apply it |
| penalised-sources | sshd's log | - | MVP | The sources sshd last penalised, latest first, each once, with how long and why, from its `srclimit_penalise` lines, which it writes at `log-level=VERBOSE`. sshd has no other way to say: its table is shown only on SIGINFO, which Linux hasn't got. The log is `--sshd-log`, `/var/log/messages` by default |
| penalty-drops | sshd's log | - | MVP | Connections dropped for a penalty, in the last MiB of the log |

### Actions
| Action | What it does | Tier |
|---|---|---|
| regenerate-host-keys | Adds new host keys beside the old ones, so OpenSSH's host key update offers them to clients that trust the old, and removes the old ones on a second run with `remove-old`. Clients that haven't connected in between see a key-change warning | MVP |
| sshfp | Prints DNS SSHFP records for the host keys | Later |

### Validation
- Error: `sshd -t` rejects the generated config.
- Error: `password-auth=no` and `pubkey-auth=no`.
- Error: `password-auth=no` and no enabled user with full permissions has a key, and there's no `trusted-user-ca`, unless the console is the intended path.
- Error: a `trusted-user-ca` entry, a `revoked-keys` entry or the `host-certificate` doesn't parse, or a key revocation list isn't the only entry.
- Error: a commit that changes how management is reached, without a confirm (A-128).
- **N-SSH-1:** `password-auth=yes`, once an enabled user with full permissions has a key. A notice, shown in every preview without needing an acknowledge, as it's advice (D-77).
- Warning: `kex-algorithms` leaves out every post-quantum hybrid, such as `mlkem768x25519-sha256` and `sntrup761x25519-sha512`.
- Warning: `allowed-from` contains `0.0.0.0/0` or `::/0`, which does nothing beyond the zone.
- Warning: the allowed zones include a zone holding a WAN interface. M7, with WAN interfaces.
- Warning: `listen-address` is not on an interface in the allowed zones.
- Error E-SSH-6: `allowed-from`, `password-auth-from` or `per-source-penalty-exempt` names an alias that doesn't exist.
- Warning W-SSH-3: `listen-address` names an interface no row defines, so sshd listens there only once one of that name has addresses.
- Error E-PORT-1: two enabled services bind one port and protocol on overlapping addresses: ssh's `port`s, the resolver's `port`, `dot-port` and `doh-port` (on `encrypted-listen-address`, else `listen-address`, whose empty means loopback), and the NTP server's port 123 (UDP) and `nts-port`, whose empty `listen-address` means every address. A listener on every address overlaps any other; one on named addresses overlaps another that names the same address, IPv4 or IPv6. A listener on an interface's name is compared only with one on every address, as its addresses are not known when the commit is checked. The web service's `port`, its `http-port` while `http-redirect=yes`, and the API's `port` are in the check (A-1534); web and api may share one port when their listen fields agree (E-WEB-5). The ACME responder is not a fixed listener. SNMP's `listen-address` ports (UDP, 161 when none is given) are in the check.
- Alarms `sshd-listen-nothing`, `sshd-allowed-from-too-large` and `sshd-password-from-too-large`, as A-185 has them, `sshd-not-running` (A-953) and `sshd-listen-address-absent` (A-954). Each clears once the next pass no longer reports it (A-414).
- Warning W-SSH-4: `root-login=key`, and `/system/user/root-key` has no enabled key, so root can't log in yet.
- Warning W-SSH-5: `root-login=key`, and `pubkey-auth=no`, so root can't log in.
- Notice N-SSH-2: `root-login=key`, saying root can log in, from where, and that it's audited. Notice N-SSH-3: root has keys, which do nothing while `root-login=no`.
- Alarm `root-login`, a standing warning, raised by the commit that sets `root-login=key` and cleared by the one that sets it back (A-414).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| telnet, ftp, plain HTTP management, plain API | common platform services | Unencrypted management is not offered |
| Proprietary GUI and API protocols | common platform services | The one REST API serves the CLI and web UI |
| `VersionAddendum` | sshd_config(5) | The version string itself can't be hidden, and adding to it gains nothing |
| `Match` blocks in general | sshd_config(5) | Per-user source limits and `password-auth-from` cover the real uses, without a second configuration language |

## /system/service/web

`/system/service/api` has the same settings, apart from the ones marked web only. Both are one build (A-1530 to A-1534, A-1560 to A-1564), designed in [web-service-design.md](../../design/web-service-design.md). `api` takes bearer tokens (`/system/user/api-token`) and refuses `disabled=no` while none exist.

**Backend:** a separate process, `flintwall-web` (uid `flintweb`, no capabilities), doing TLS and HTTP with Go `net/http` and `crypto/tls`. The core binds the sockets, one per family with `IPV6_V6ONLY`, and hands them over; it keeps the sessions and checks passwords. Certificates reach the process on a tmpfs. With no usable certificate nothing is served: never plain HTTP, never a certificate the process made.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| disabled | yes, no | web: no (enabled); api: yes (disabled) | disabled | service state | MVP | yes | `yes` with no zone naming the service needs `force`. `api` refuses `yes` while no API token exists. |
| port | int, 1-65535 | 443 | port | the inherited listening socket | MVP | yes | If `api` and `web` share a port they share a listener, and their `listen-address` and `address-family` must agree (E-WEB-5), and the zones that name one must name the other (E-WEB-9). One TLS handshake on a shared socket serves both before the path is known, so there their `certificate`, `tls-version`, `tls-ciphers` and `tls-curves` must agree too (E-WEB-13); on separate ports each has its own. Each service's limits and request log are its own, on a shared socket too: see `max-connections` (A-1565). `shared-with` in the status says when they share. The firewall's management row follows this port. |
| listen-address | list of addresses or interface names, 32 | empty (every address) | - | one socket per address | MVP | yes | As ssh's: an interface name follows its addresses, IPv6 only once not tentative, never link-local. The firewall layer still applies. |
| address-family | any, inet, inet6 | any | - | one socket per family, `IPV6_V6ONLY` | MVP | yes | |
| allowed-from | list of IP prefixes or alias names, 64 | empty | available-from | source match on this service in the `management` row, and the core's login check | MVP | yes | As ssh's: an alias is what it holds now, and one with nothing lets nobody in. Empty means the whole zone. A link-local prefix is written with no zone (`fe80::/64`) and matches on any interface of the allowed zones; a token's `allowed-from` takes the zone (`fe80::/64%lan0`). |
| max-sessions | int, 1-1000 | 20 | max-sessions | the core's session table | MVP | yes | web only. |
| certificate | `management` or a certificate name | management | certificate | `tls.Config.GetCertificate` | MVP | yes | `Certificates` is left empty, so a new certificate applies without a restart. `management` is the box CA's certificate for the box's names and addresses. |
| tls-version | 1.2, 1.3 | 1.2 | tls-version | `tls.Config.MinVersion` | MVP | yes | Minimum version. |
| tls-ciphers | list of TLS 1.2 suite names, 32 | empty (Go's default) | - | `tls.Config.CipherSuites` | MVP | yes | Go's TLS 1.3 suites are not configurable, so this applies to TLS 1.2 only, and Go ignores the order. |
| tls-curves | list of curve names, 8 | empty (Go's default) | - | `tls.Config.CurvePreferences` | MVP | yes | Names as Go's, including `X25519MLKEM768`. Order is ignored. |
| client-ca | certificate name | none | - | `tls.Config.ClientCAs` | Later | yes | Mutual TLS. |
| http-redirect | yes, no | no | - | plain listener that only redirects to HTTPS | MVP | yes | web only. Off means no plaintext port is open at all, and the firewall opens no port 80. On, it also answers ACME http-01 challenges, and redirects only to a host that passes the Host check. It never serves content. |
| http-port | int, 1-65535 | 80 | port | the inherited listening socket | MVP | yes | web only, used when `http-redirect=yes`. Must differ from `port`. The firewall opens it only while `http-redirect=yes`. |
| hsts | yes, no | no | - | `Strict-Transport-Security` header | MVP | yes | web only. Never `includeSubDomains` or `preload`. A browser then refuses a certificate it doesn't trust, with no way to click through. |
| hsts-max-age | duration, 5m-730d | 365d | - | the header's `max-age` | MVP | yes | web only. |
| session-lifetime | duration, 5m-7d | 12h | - | control plane | MVP | yes | web only. Absolute limit. The idle limit comes from the user. |
| web-shell | yes, no | no | - | the core's shell gate | MVP | yes | web only. Lets a web session open the root shell in the browser's terminal. Off by default (A-328, A-1980). It is turned on only from an SSH or console session: a commit from a web session or a token that turns it on is refused (E-WEB-10, A-2262), and turning it off ends the web shells already open. It still needs the `shell` permission, is audited as from SSH, and is listed under the web session. Off, a web session is refused the shell and `/system/shell command=`; a CLI session is not held by it, and a token never holds `shell`. |
| allowed-hosts | list of DNS names or addresses, 32 | empty | - | the Host check | MVP | yes | web only. Extra names the browser may use for the box, beyond its own names and addresses, which are always accepted. Its own addresses include the link-local ones of the interfaces in the zones that reach the service, which a browser may name with its own zone (`[fe80::1%25eth0]`) or without (A-5470); a link-local address the box does not hold is refused. Guards against DNS rebinding. |
| max-connections | int, 1-10000 | 256 | - | the accept loop; on a shared socket, the request | MVP | yes | Open TCP connections, all sources, on each of the service's sockets. On a socket the two services share (one port), which service a connection is for is not known until its first request: the socket takes the larger of the two services' limits at accept, and the first request for a service on a connection counts it for that service, against that service's own limits, with 503 and `Retry-After` over them (A-1565). The status's `effective-` and `accept-` fields say which numbers hold. |
| per-source-max-connections | int, 1-1000 | 32 | - | the accept loop; on a shared socket, the request | MVP | yes | Per source address; an IPv6 source counts by its `lockout-ipv6-prefix`. One source is held to a sixteenth of `max-connections` whatever this says (A-1984), so the default 256 gives 16 and eight sources cannot fill the process. On a shared socket, as `max-connections`. |
| login-rate | int, 1-1000 per minute | 10 | - | the web process, before the core is asked | MVP | yes | Failed logins (web) or bad bearer tokens (api, REST and MCP) per source per minute before more are refused unchecked, with 429. Bounds the cost of password hashing. Each service counts its own, on a shared socket too: a source's bad tokens do not use up its web logins (A-1565). |
| request-log | none, refused, all | refused | - | logd topic `web` | MVP | yes | Which of the service's requests are written to the log, each line naming the service. On a shared socket a request with a bearer token, or to `/mcp`, is the API's, and any other the web service's (A-1565). |
| force | yes, no | no | - | commit check only | MVP | yes | Allows `disabled=no` with no zone naming the service. |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | the core | - | MVP | starting, running, disabled, failed |
| listening-on | socket table | - | MVP | Per family, as the kernel has it |
| allowed-zones | `/firewall/zone` `management` | - | MVP | |
| effective-prefixes | `allowed-from` and the zones | - | MVP | What `allowed-from` leaves, or the whole zone |
| active-sessions | session table | - | MVP | web only |
| certificate-expires-at | `/system/certificate` | - | MVP | A time, in UTC |
| certificate-name, certificate-fingerprint, certificate-names | the loaded pair | - | MVP | Name, SHA-256 fingerprint and names, to check a browser's warning against on first use |
| effective-ciphers, effective-curves | the TLS configuration | - | MVP | What will really be offered, as the defaults are Go's |
| effective-hosts | the Host check | - | MVP | web only. Every name and address accepted, the interfaces' link-local addresses without a zone among them |
| urls | listening addresses and the host name | - | MVP | `https://<address>:<port>/`, IPv6 in brackets; what the console prints at first boot |
| refused-host, refused-origin, refused-csrf, refused-rate, refused-connection-limit, refused-handshake, refused-bad-token | the web process | - | MVP | One counter each since the process started, left out until it has reported. `refused-rate` and `refused-connection-limit` are the service's own (A-1565); the rest are the process's |
| shared-with | the core | - | MVP | The other service, when the two share their sockets (one port); left out when this service's are its own (A-1565) |
| effective-tls-version | the web process's settings | - | MVP | The lowest TLS version a handshake on this service's sockets accepts |
| effective-max-connections, effective-per-source-max-connections | the web process's settings | - | MVP | The connection limits this service holds itself to, per-source after the sixteenth rule (A-1984) |
| accept-max-connections, accept-per-source-max-connections | the web process's settings | - | MVP | What each of its sockets takes at accept: its own, or on a shared socket the larger of the two services' |
| effective-login-rate, effective-request-log | the web process's settings | - | MVP | The `login-rate` and `request-log` this service's requests are held to |
| pid, uid, started-at | the supervisor | - | MVP | The web process's id, the user it runs as and when it started, as typed values; left out while none runs |
| restarts | the supervisor | - | MVP | How many times the process has been restarted since the core started |

### Actions
| Action | Notes | Tier |
|---|---|---|
| restart | Restarts `flintwall-web`. Sessions are the core's, so a browser reconnects without logging in. Audited. Needs write on the path; it changes no configuration | MVP |

### Validation
- **E-WEB-1:** `disabled=no` with no zone naming the service. The local console is the only way in to a box with every service unbound, so this needs `force`.
- **E-WEB-2:** a `tls-ciphers` entry is unknown or in Go's `tls.InsecureCipherSuites`, or a `tls-curves` entry is not a curve Go knows.
- **E-WEB-3:** `certificate` names no certificate, or one with no key, or a CA-only one.
- **E-WEB-4:** `allowed-from` names an alias that does not exist.
- **E-WEB-5:** `web` and `api` both on, on one port, with a different `listen-address` or `address-family`. `web and api share port {port}, so their listen-address and address-family must agree`
- **E-WEB-13:** `web` and `api` both on, on one port, with a different `certificate`, `tls-version`, `tls-ciphers` or `tls-curves`: one handshake on the shared socket serves both before the path is known, so these cannot differ there; on separate ports each service has its own (A-1565). `web and api share port {port}, where one TLS handshake serves both before the path is known, but {setting} is {value} on {service} and {value} on {other}: set the same on both, or give them separate ports`
- **E-WEB-6:** `http-port` equals `port` while `http-redirect=yes`.
- **E-WEB-10:** a commit from a web session, or an API token, turns `web-shell` on (A-2262). It is set from SSH or the console. Turning it off ends the web shells that are open. `web-shell can only be turned on from SSH or the console, not from the web UI or an API token: make this change in a CLI session`
- **E-WEB-7:** an `allowed-hosts` entry is neither a DNS name nor an address.
- **E-WEB-9:** `web` and `api` both on, on one `port`, and an enabled zone whose `management` names one of them and not the other. The firewall opens a shared port to the zones of both services, so that zone would reach the other service too. `web and api share port {port}, which the firewall opens to the zones of both, but {zones} names only one of them: name the same zones for both, or give them separate ports`
- **E-WEB-8:** `api` `disabled=no` while no API token exists.
- **E-PORT-1:** also web `port`, web `http-port` while `http-redirect=yes`, and api `port` (A-1534).
- **W-WEB-1:** `tls-version=1.2` with a non-AEAD suite in `tls-ciphers`.
- **W-WEB-2:** the allowed zones include a `wan` zone.
- **W-WEB-3:** `hsts=yes` with the box CA's certificate.
- **W-WEB-4:** `listen-address` names an interface no row defines.
- **W-WEB-5:** `tls-curves` is set and leaves out every post-quantum hybrid.
- **W-WEB-6:** `allowed-from` contains `0.0.0.0/0` or `::/0`.
- **W-WEB-7:** `listen-address` holds an address on no interface in the allowed zones.
- **W-WEB-8:** web and api share a port and their `max-connections`, `per-source-max-connections`, `login-rate` or `request-log` differ (the shared socket takes the larger connection limits at accept, then each request is held to its own service's). The warning names each difference and is acknowledged by the commit that makes it; nothing is refused.

A commit changing `disabled`, `port`, `listen-address`, `address-family`, `allowed-from`, `tls-version` or (web) `allowed-hosts` needs a confirm (A-128).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| reverse-proxy | common platform service | Omitted with the proxy family |
| Web and SOCKS proxy | common platform features | Not firewall functions |
| UPnP, NAT-PMP | common platform features | Hosts would change firewall state without a commit, which breaks the audited model |
| Captive portal, hotspot | common platform features | Whole feature omitted |
| vrf, container, netns | common platform properties | No VRF path in the agreed tree |
| `tls-version=any` | common platform value | The Go minimum is TLS 1.2 and older versions are not offered |
| Disable the Host check | common platform setting | `allowed-hosts` covers a proxy's or alias's name; an off switch only reopens DNS rebinding |
| Disable the origin or referer check | common platform setting | CSRF protection is not optional; a same-origin UI never needs it off |
| Custom response headers | common platform setting | The security headers are fixed; others gain nothing an appliance UI needs |
| Trusted proxies, X-Forwarded-For | common platform setting | The source is the TCP peer. A proxy in front would make every login one source for lockout |
| HTTP compression | common platform setting | Off for responses carrying a session's data (BREACH). Static assets are compressed at build time, which is not a setting |
| Session tickets, ticket keys | common platform setting | Go's default rotation. A setting would only let forward secrecy be weakened |
| OCSP stapling | common platform setting | The box CA has no responder, and public CAs are dropping OCSP |
| Encrypted Client Hello | common platform setting | Hides the name from the path, which a management LAN does not need. `Later` if asked |
| HTTP/2 off, timeouts, header size | Go `net/http` | Constants: header and handshake 10 s, idle 2 m, headers 64 KiB, 100 HTTP/2 streams |

## /system/service/api

The REST API over HTTPS for bearer tokens, with the web service's settings apart from the web-only ones (see [/system/service/web](#systemserviceweb)). It refuses `disabled=no` while no API token exists (A-1561).

**Backend:** a separate process, `flintwall-web` (uid `flintweb`, no capabilities), doing TLS and HTTP with Go `net/http` and `crypto/tls`. The core binds the sockets, one per family with `IPV6_V6ONLY`, and hands them over; it keeps the sessions and checks passwords. Certificates reach the process on a tmpfs. With no usable certificate nothing is served: never plain HTTP, never a certificate the process made.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| disabled | yes, no | yes | disabled | service state | MVP | yes | `yes` with no zone naming the service needs `force`, and it is refused while no API token exists. |
| mcp | yes, no | no | - | the `/mcp` route on this listener | MVP | yes | Serve the MCP endpoint at `/mcp` on the API listener, with the same bearer tokens and permissions as the REST API. Off by default; with it off `/mcp` answers 404. Refused while the api service is disabled (E-WEB-12). |
| port | int, 1-65535 | 443 | port | the inherited listening socket | MVP | yes | If `api` and `web` share a port they share a listener, and their `listen-address` and `address-family` must agree (E-WEB-5), and the zones that name one must name the other (E-WEB-9). One TLS handshake on a shared socket serves both before the path is known, so there their `certificate`, `tls-version`, `tls-ciphers` and `tls-curves` must agree too (E-WEB-13); on separate ports each has its own. Each service's limits and request log are its own, on a shared socket too: see `max-connections` (A-1565). `shared-with` in the status says when they share. The firewall's management row follows this port. On a port only the API uses, a web session cookie is refused and no page is served: that socket answers bearer requests only (SECUSER-13). |
| listen-address | list of addresses or interface names, 32 | empty (every address) | - | one socket per address | MVP | yes | As ssh's: an interface name follows its addresses, IPv6 only once not tentative, never link-local. The firewall layer still applies. |
| address-family | any, inet, inet6 | any | - | one socket per family, `IPV6_V6ONLY` | MVP | yes | |
| allowed-from | list of IP prefixes or alias names, 64 | empty | available-from | source match on this service in the `management` row, and the core's login check | MVP | yes | As ssh's: an alias is what it holds now, and one with nothing lets nobody in. Empty means the whole zone. A link-local prefix is written with no zone (`fe80::/64`) and matches on any interface of the allowed zones; a token's `allowed-from` takes the zone (`fe80::/64%lan0`). |
| certificate | `management` or a certificate name | management | certificate | `tls.Config.GetCertificate` | MVP | yes | `Certificates` is left empty, so a new certificate applies without a restart. `management` is the box CA's certificate for the box's names and addresses. |
| tls-version | 1.2, 1.3 | 1.2 | tls-version | `tls.Config.MinVersion` | MVP | yes | Minimum version. |
| tls-ciphers | list of TLS 1.2 suite names, 32 | empty (Go's default) | - | `tls.Config.CipherSuites` | MVP | yes | Go's TLS 1.3 suites are not configurable, so this applies to TLS 1.2 only, and Go ignores the order. |
| tls-curves | list of curve names, 8 | empty (Go's default) | - | `tls.Config.CurvePreferences` | MVP | yes | Names as Go's, including `X25519MLKEM768`. Order is ignored. |
| client-ca | certificate name | none | - | `tls.Config.ClientCAs` | Later | yes | Mutual TLS. |
| max-connections | int, 1-10000 | 256 | - | the accept loop; on a shared socket, the request | MVP | yes | As the web service's: the API's own, on a socket it shares with the web service too, counted for a connection's first request with a bearer token or to `/mcp` (A-1565). |
| per-source-max-connections | int, 1-1000 | 32 | - | the accept loop; on a shared socket, the request | MVP | yes | Per source address; an IPv6 source counts by its `lockout-ipv6-prefix`, held to a sixteenth of `max-connections` (A-1984). The API's own, as `max-connections`. |
| login-rate | int, 1-1000 per minute | 10 | - | the web process, before the core is asked | MVP | yes | Bad bearer tokens per source per minute, on REST and `/mcp` together, before more are refused unchecked, with 429 and `Retry-After: 60`. The API's own, on a shared socket too, counted apart from the web service's failed logins (A-1565). |
| request-log | none, refused, all | refused | - | logd topic `web` | MVP | yes | Which of the API's requests, REST and MCP, are written to the log (A-1565). |
| token-request-rate | int, 0-100000 per minute | 6000 | - | the core, after the token is authenticated | MVP | yes | Requests each valid API token may make a minute, REST and MCP together, before more are refused with 429, `Retry-After` and E-TOKEN-10 (A-5711). 0 is no limit. A token bucket per token id in the core's memory, so a restart refills it. Never applied to a bad token, which is `login-rate`'s and the lockout's, and never counted as a failed login. The default, 100 a second, is high on purpose: there was no limit before, so an unchanged box must not start refusing a busy client; it stops a tight loop, and is lowered for a token an assistant or an untrusted script drives. |
| token-request-burst | int, 1-100000 | 1000 | - | the core | MVP | yes | Requests a token may make at once beyond its rate: the bucket's size (A-5711). |
| force | yes, no | no | - | commit check only | MVP | yes | Allows `disabled=no` with no zone naming the service. |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | the core | - | MVP | starting, running, disabled, failed |
| listening-on | socket table | - | MVP | Per family, as the kernel has it |
| allowed-zones | `/firewall/zone` `management` | - | MVP | |
| effective-prefixes | `allowed-from` and the zones | - | MVP | What `allowed-from` leaves, or the whole zone |
| certificate-expires-at | `/system/certificate` | - | MVP | A time, in UTC |
| certificate-name, certificate-fingerprint, certificate-names | the loaded pair | - | MVP | Name, SHA-256 fingerprint and names, to check a browser's warning against on first use |
| effective-ciphers, effective-curves | the TLS configuration | - | MVP | What will really be offered, as the defaults are Go's |
| urls | listening addresses and the host name | - | MVP | `https://<address>:<port>/`, IPv6 in brackets; what the console prints at first boot |
| refused-host, refused-origin, refused-csrf, refused-rate, refused-connection-limit, refused-handshake, refused-bad-token | the web process | - | MVP | One counter each since the process started, left out until it has reported. `refused-rate` and `refused-connection-limit` are the service's own (A-1565); the rest are the process's |
| refused-token-rate | the core | - | MVP | Requests refused for `token-request-rate`, all tokens, since the core started (A-5711); each token's own count is its `rate-limited-requests` |
| shared-with | the core | - | MVP | The other service, when the two share their sockets (one port); left out when this service's are its own (A-1565) |
| effective-tls-version | the web process's settings | - | MVP | The lowest TLS version a handshake on this service's sockets accepts |
| effective-max-connections, effective-per-source-max-connections | the web process's settings | - | MVP | The connection limits this service holds itself to, per-source after the sixteenth rule (A-1984) |
| accept-max-connections, accept-per-source-max-connections | the web process's settings | - | MVP | What each of its sockets takes at accept: its own, or on a shared socket the larger of the two services' |
| effective-login-rate, effective-request-log | the web process's settings | - | MVP | The `login-rate` and `request-log` this service's requests are held to |
| pid, uid, started-at | the supervisor | - | MVP | The web process's id, the user it runs as and when it started, as typed values; left out while none runs |
| restarts | the supervisor | - | MVP | How many times the process has been restarted since the core started |

### Actions
| Action | Notes | Tier |
|---|---|---|
| restart | Restarts `flintwall-web`. Sessions are the core's, so a browser reconnects without logging in. Audited. Needs write on the path; it changes no configuration | MVP |

### Validation
- **E-WEB-1:** `disabled=no` with no zone naming the service. The local console is the only way in to a box with every service unbound, so this needs `force`.
- **E-WEB-2:** a `tls-ciphers` entry is unknown or in Go's `tls.InsecureCipherSuites`, or a `tls-curves` entry is not a curve Go knows.
- **E-WEB-3:** `certificate` names no certificate, or one with no key, or a CA-only one.
- **E-WEB-4:** `allowed-from` names an alias that does not exist.
- **E-WEB-5:** `web` and `api` both on, on one port, with a different `listen-address` or `address-family`. `web and api share port {port}, so their listen-address and address-family must agree`
- **E-WEB-13:** `web` and `api` both on, on one port, with a different `certificate`, `tls-version`, `tls-ciphers` or `tls-curves`: one handshake on the shared socket serves both before the path is known, so these cannot differ there; on separate ports each service has its own (A-1565). `web and api share port {port}, where one TLS handshake serves both before the path is known, but {setting} is {value} on {service} and {value} on {other}: set the same on both, or give them separate ports`
- **E-TOKEN-10:** a request with a valid token over `token-request-rate`, answered 429 with `Retry-After` (A-5711). `this token is over the API's request rate of {rate} a minute (burst {burst}): wait {seconds} seconds and try again`
- **E-WEB-9:** `web` and `api` both on, on one `port`, and an enabled zone whose `management` names one of them and not the other. The firewall opens a shared port to the zones of both services, so that zone would reach the other service too. `web and api share port {port}, which the firewall opens to the zones of both, but {zones} names only one of them: name the same zones for both, or give them separate ports`
- **E-WEB-8:** `api` `disabled=no` while no API token exists.
- **E-WEB-12:** `mcp=yes` while the api service is disabled. `mcp needs the API service: set disabled to no on the api service first, or turn mcp off`
- **E-PORT-1:** also web `port`, web `http-port` while `http-redirect=yes`, and api `port` (A-1534).
- **W-WEB-1:** `tls-version=1.2` with a non-AEAD suite in `tls-ciphers`.
- **W-WEB-2:** the allowed zones include a `wan` zone.
- **W-WEB-4:** `listen-address` names an interface no row defines.
- **W-WEB-5:** `tls-curves` is set and leaves out every post-quantum hybrid.
- **W-WEB-6:** `allowed-from` contains `0.0.0.0/0` or `::/0`.
- **W-WEB-7:** `listen-address` holds an address on no interface in the allowed zones.
- **W-WEB-8:** web and api share a port and their `max-connections`, `per-source-max-connections`, `login-rate` or `request-log` differ (the shared socket takes the larger connection limits at accept, then each request is held to its own service's). The warning names each difference and is acknowledged by the commit that makes it; nothing is refused.

A commit changing `disabled`, `port`, `listen-address`, `address-family`, `allowed-from`, `tls-version` or (web) `allowed-hosts` needs a confirm (A-128).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Everything omitted for the web service | | The same, see [/system/service/web](#systemserviceweb) |

## /system/logging/settings

Box-wide logging.

**Backend:** `flintwall-logd` (A-302), a process of its own beside the core, in Rust since A-801 (`rust/logd`; the Go one it replaced is in git history). It owns `/dev/log`, reads `/dev/kmsg` and the firewall's NFLOG group, and writes to memory, disk and remote collectors. The core sends it the config each commit makes, over `/run/flintwall/logd.sock`, and logd keeps the last one on the state dataset, at `/var/lib/flintwall/logd/config.json`, written before it's used. It starts before the core, and with the core stopped it carries on by that config. The protocol, the privilege split and the boot order are in [02-architecture.md](../02-architecture.md#logging) (A-430, A-434, A-435). `rsyslog` and `syslog-ng` are in main, but one small process gives per-action rate limits, drop counters at every stage, the CEF and GELF formats and zone-pair names, with no second configuration language.

**The built-in rules (A-436).** With `default-rules=yes`, three actions exist without rows: `memory` (1000 lines), `firewall` (1000 lines, so a port scan can't push system messages out) and `disk` (file `log`, 10M x 5), and three rules: everything but `firewall` and `connection`, at `info` and worse, to `memory` and to `disk`, and `firewall` at any level to `firewall`. An action row with one of those names replaces the built-in one, to change its size, say. They're logd's own defaults too, before the core has ever given it a config, so a fresh box logs from its first boot.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| default-rules | yes, no | yes | - | logd's actions and rules | MVP | yes | See above. With `no`, only rows of your own apply, and W-LOG-5 says if nothing durable takes `auth` or `commit` |
| retention | duration, 1h-3650d | 30d | - | Pruning rotated disk files, hourly | MVP | yes | The file being written is never removed. Each disk action is still bounded by `disk-max-size` x `disk-file-count`, and all of them by the log dataset's quota |
| session-history | int, 10-100000 | 1000 | - | Control plane | MVP | yes | Sessions kept per PPPoE or L2TP client. It was in `/log`'s table |
| hostname | string | empty | - | HOSTNAME in RFC 3164 and 5424, `host` in GELF | MVP | yes | Empty is `/system/identity`'s name |
| timestamp-precision | seconds, milliseconds, microseconds | milliseconds | - | RFC 5424 TIMESTAMP, GELF `timestamp` | MVP | yes | RFC 3164 and CEF's syslog header have whole seconds, as their format does |
| kernel-messages | yes, no | yes | - | Reading `/dev/kmsg` | MVP | yes | The firewall's own lines with `log-target=kernel` are read either way |
| src-address | IP address, or an interface's name | empty | - | the connection's source address, bound before it connects | MVP | yes | For remote actions with none of their own. An interface's address of the collector's family, followed with no commit (A-107). `<interface>@<pool>` waits for prefix pools |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| logd | the control socket | - | MVP | `running` or `not-answering`. An alarm while it isn't answering |
| config-revision | logd | - | MVP | The commit whose logging config logd runs, 0 for its own defaults |
| config-in-sync | logd and the running revision | - | MVP | An alarm when it isn't |
| nflog-group | logd | - | MVP | -1 for none, with `log-target=kernel` |
| received-syslog, received-kernel, received-nflog, received-core | logd counters | - | MVP | What came in at each source |
| dropped-syslog-socket | logd counter | - | MVP | Datagrams from `/dev/log` dropped as logd was behind: the parser's queue holds at most 16,384 datagrams and 16 MiB, and the intake 16,384 entries and 32 MiB, whichever comes first. A writer is never held up instead (A-433). An alarm when it rises |
| dropped-kernel | logd counter | - | MVP | From the gap in the kernel's record numbers, as when `/dev/kmsg` overran before logd read it (`EPIPE`). An alarm when it rises |
| dropped-nflog | logd counter | - | MVP | From the gap in NFLOG's sequence numbers (`NFULNL_CFG_F_SEQ`), so it's exact, and shows at the next line after the gap. An alarm when it rises |
| dropped-core | the core's counter | - | MVP | The core's own messages dropped while logd wasn't taking them (A-431) |
| unmatched | logd counter | - | MVP | Messages no enabled rule took |
| dropped-no-action | logd counter | - | MVP | Deliveries lost because the action they were owed to was being replaced by a config change and the lines logd holds for it meanwhile (up to 32 MiB, delivered to the new action in order) had passed their limit. A message counts once for each action it was owed to |
| requests-refused | logd counter | - | MVP | Requests to logd's control and helper sockets refused unserved: a line over 16 MiB, more than 10,000 entries or strings in a list, nesting over 64 deep, a line that isn't JSON, or an op the sender may not ask for, which is checked before the rest of the line is read. Said in logd's own log at most once a minute with the count. A refused submit's messages are lost, so an alarm when it rises (L-3) |
| syslog-truncated | logd counter | - | MVP | Datagrams from `/dev/log` longer than the 256 KiB buffer logd reads into (`MSG_TRUNC`), which a sender can only make by raising its send buffer past the default. The message is kept, cut, and ends with a mark saying so; said in logd's log at most once a minute with the count. An alarm when it rises |
| sequence-write-errors | logd counter | - | MVP | Reservations of the next block of sequence numbers (entry ids, and each remote action's `sequenceId`) that couldn't be written to the state dataset: full, read-only or failing. Numbers are reserved ahead of use so a crash never reuses one, at least 4,096 at a time and about two seconds' worth at the rate they were last used, at most 16,777,216, so a reservation is written about once a second at any rate; while the write fails the old reservation stays, the write is tried again at most once a second, and every failure is said in logd's log. Numbers given out meanwhile could be given again after a crash. An alarm when it rises |
| read-replies-cut | logd counter | - | MVP | Reads whose reply was cut off, the connection closed part way through it, because the reader hadn't taken it 10 s after logd began writing it. A reply is written as it's encoded, and a disk search's turn is held until it's written, so one search's entries are held at a time; the bound keeps a reader that stalls, or takes it a little at a time, from holding the turn and the entries. Said in logd's log at most once a second with the count and how much was written. Not an alarm: the core's client gives up on a call at 10 s, so a reply it asked for is never cut (A-837) |
| searches-refused | logd counter | - | MVP | Log searches of disk actions refused unserved: one runs at a time, and a search that waits 5 s for the one running is refused with how long that one has run, and said in logd's log at most once a second. A follow's look back isn't held to it. Not an alarm: nothing is lost, the asker is told to try again |
| search-lines-skipped | logd counter | - | MVP | Lines in disk actions' files over 16 MiB, which a search skips rather than read into memory whole. Every line logd writes came in on a request or a datagram shorter than that, so one is a damaged file. Each search counts what it skipped |
| search-priority | logd | - | MVP | What the last search ran at: `idle` (`SCHED_IDLE` on its own thread, with idle I/O priority), or what wasn't permitted and why. Said in logd's log the first time and when it changes. Empty before the first search |
| worker-restarts | logd's parent, through the worker | - | MVP | Times the worker (which reads and routes every message, A-434) stopped and was started again since the service started. Each loses what the worker held in memory and hadn't written. The worker runs behind a system call filter and an address space limit of half the box's memory, at least 1 GiB (A-3044), and Landlock, which holds it to its state and log directories (A-4160): a call outside its list or an allocation past the limit ends it, and the parent starts it again; a file outside its rules is refused to it, and a worker that cannot apply the sandbox stops, said, and is started again. An alarm, `logd-worker-restarted`, for ten minutes after each start, with how it stopped |
| worker-memory-limit | logd's parent, through the worker | - | MVP | The address space the worker may map, in bytes: half the box's memory, at least 1 GiB, fixed when the service starts. Not a setting, and listed under Omitted for it. A worker past it stops with `signal: aborted` and loses what its queues held; the sum of `queue-size` over remote actions and `memory-lines` over memory actions is what to keep well inside it; W-LOG-7 warns at commit when they could pass half of it |
| worker-last-exit | logd's parent, through the worker | - | MVP | How the worker last stopped: `exit status N` or `signal: ...`. `signal: bad system call` is the filter; `signal: aborted` is most often an allocation past the limit. Empty when it never stopped |

### Validation
- Warning W-LOG-5: no enabled rule sends `auth` or `commit` anywhere durable, to a disk action or to `tcp` or `tls`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Receiving syslog from other hosts | common platform feature | Not a log server, and an open listener is attack surface |
| The worker's memory limit | logd's `-worker-memory` flag | A protection for the box, half its memory and at least 1 GiB, fixed when the service starts: raising it past the box's memory is no limit, and changing it means a new worker that loses its queues. Shown in status as `worker-memory-limit` (A-3285) |

## /system/logging/action

Where log messages go.

**Backend:** `flintwall-logd`, as in `/system/logging/settings`. Each action has its own queue and, for a collector, its own sender, so a slow disk or a dead collector holds up only that action, which counts what it can't keep. A change to one action leaves the others' connections and queues alone.

**Disk.** Files under `/var/log/flintwall` on the log dataset, one JSON object a line, so `/log` reads them back with every field after a reboot, and ordinary tools can read them too. Writes are buffered and flushed once a second, to limit SSD wear. A message the core sent and asked to be acknowledged is synced first (A-432).

**Delivery.** UDP is sent as it is: one datagram per message, cut at `udp-max-size` and counted in `truncated`, as RFC 5426 says a receiver need take no more and fragments get lost. GELF over UDP is chunked instead, up to 128 chunks, uncompressed. TCP and TLS use octet-counted framing (RFC 6587 section 3.4.1 and RFC 5425), except GELF, whose messages end with a NUL. They reconnect with backoff, from 1 s to 30 s, and hold the queue while they can't (A-437).

A message is delivered once the collector's TCP has acknowledged its last byte, read from the socket's send queue. What's been sent and not acknowledged when a connection breaks is sent again, so a collector can see a message twice, with the same sequence number, but never lose one logd counted as delivered. A collector closing its end is seen at once, before a write would be lost into it (A-432).

**Sequence numbers.** Every message to a collector carries the action's number: `[meta sequenceId="n"]` in RFC 5424 (section 7.3), `_sequence` in GELF, `cn1` with `cn1Label=sequence` in CEF, and ` seq=n` at the end of RFC 3164's text. They carry on across restarts: from the spool with `queue-to-disk`, and otherwise from a reservation kept on the state dataset, which a crash skips the rest of, so a crash shows as a gap. When the queue is full the oldest go first, and the next one sent is preceded by `logging: action=<name> dropped=<n> reason=queue-full`, so the gap is said where it is, and the numbers show it too (A-432).

**One line, safe text (A-2625).** A record to a collector is one line in every format. The host is written as RFC 5424's HOSTNAME whatever the entry says: printable ASCII with no space, at most 255 characters, anything else `_`. In the message, the topic and the values, every control character (not only a newline), C1 control and the Unicode line and paragraph separators is escaped, and a field name with a space, `=`, a quote or a control character is quoted, so a name can't pose as a second key=value pair.

**RFC 5424.** `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [meta sequenceId="n"] MSG`. MSGID is the event, or the topic. A private SD-ID would be under the documentation enterprise number (A-314), which no collector knows to parse, so MSG starts with `topic=<topic>`, then the message and its fields as key=value.

**CEF.** In an RFC 3164 header: `CEF:0|Flintwall|Flintwall|<version>|<event or topic>|<message>|<severity>|<extensions>`. Severity maps emerg to 10, alert 9, crit 8, err 7, warning 5, notice 3, info 2 and debug 1. Extensions: `rt` in milliseconds, the sequence, and the whole line in `msg`. A firewall line's fields go to `act`, `src`, `spt`, `dst`, `dpt`, `proto`, `deviceInboundInterface` and `deviceOutboundInterface`, with the zone pair in `cs1` (`cs1Label=zonePair`) and the rule in `cs2` (`cs2Label=rule`). `|` and `\` are escaped in the header, `=` and `\` in values (unverified against the format's specification).

**GELF.** Version 1.1: `host`, `short_message` (the whole line), `timestamp`, `level` (the syslog level), and every field as its own: `_topic`, `_facility`, `_source`, `_sequence`, `_program`, `_pid`, `_object`, `_event`, and each of the message's fields, as `_<name>`. A field called `id` is sent as `_id_`, as `_id` is reserved.

**A name for `remote`** is looked up at each connection, on both families, trying each address in turn, and for UDP again each minute, as the C library's resolver doesn't give the record's TTL. The address in use is in `remote-address` (A-437).

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, letters and digits | required | name | logd | MVP | yes | `-` and `_` too |
| target | memory, disk, remote | required | target | logd | MVP | yes | `echo`, to open CLI sessions, is `Later`: it needs the CLI's live output (A-438) |
| memory-lines | int, 1-65535 | 1000 | memory-lines | ring buffer size | MVP | yes | Resizing keeps the newest lines. A line costs about 720 bytes of logd's memory (measured with firewall lines, 707 to 746 bytes by family and size), so 1,000 lines are about 0.7 MiB and 65,535 about 46 MiB ([log-search.md](../../design/log-search.md)) |
| memory-stop-on-full | yes, no | no | memory-stop-on-full | ring buffer policy | Later | yes | |
| disk-file-name | string | log | disk-file-name | file under `/var/log/flintwall` | MVP | yes | Letters, digits, `.`, `-` and `_`. Two disk actions can't share one, or one's name be the other's plus `.` and digits, which is its rotated file (E-LOG-3) |
| disk-max-size | size, 64K-1T | 10485760, which is 10M | - | rotation threshold | MVP | yes | Size per file. Lines per file do not map well to a storage budget |
| disk-lines-per-file | int, 1-65535 | none | disk-lines-per-file | rotation threshold | Later | yes | Whichever limit is hit first |
| disk-file-count | int, 1-65535 | 5 | disk-file-count | rotation count | MVP | yes | The one being written among them |
| disk-compress | yes, no | yes | - | gzip rotated files | Later | yes | |
| disk-stop-on-full | yes, no | no | disk-stop-on-full | logd | Later | yes | |
| remote | IP address or hostname | required for remote | remote | dial target | MVP | yes | |
| remote-port | int, 1-65535 | 514, or 6514 for tls | remote-port | dial target | MVP | yes | |
| remote-protocol | udp, tcp, tls | udp | remote-protocol | dial type | MVP | yes | |
| remote-log-format | rfc3164, rfc5424, cef, gelf | rfc5424 | remote-log-format | formatter | MVP | yes | `gelf` sends each field as its own searchable field, with no extractors needed |
| src-address | IP address, or an interface's name | the settings' `src-address`, or the route's preferred source | src-address | the connection's source address, bound before it connects | MVP | yes | An interface's address of the collector's family, followed with no commit (A-107). `<interface>@<pool>` waits for prefix pools |
| check-certificate | yes, no | yes | check-certificate | rustls's certificate check; `no` takes any certificate, its handshake signature still checked (A-801) | MVP | yes | |
| ca-certificate | certificate name | - | - | rustls's root store: this CA in place of the system's from `/etc/ssl/certs/ca-certificates.crt`, which is used when none is named | MVP (M7) | yes | A `/system/certificate` row marked trusted. Only with `remote-protocol=tls` and `check-certificate=yes`. Gives logd's `ca-pem` |
| client-certificate | certificate name | none | - | rustls's client certificate | Later | yes | Mutual TLS |
| tls-server-name | hostname | value of `remote` | - | the name rustls checks the certificate for, and sends as SNI; an address is checked as an address | MVP | yes | |
| remote-fingerprint | SHA-256 fingerprint | none | - | certificate pinning | Later | yes | RFC 5425 allows a fingerprint in place of a CA (unverified) |
| fallback-action | remote action name | none | - | logd | Later | yes | Takes over while this one can't deliver |
| tcp-framing | octet-counting, lf | octet-counting | - | formatter | Later | yes | Some collectors want newlines |
| syslog-facility | kern, user, mail, daemon, auth, syslog, lpr, news, uucp, cron, authpriv, ftp, ntp, security, console, solaris-cron, local0, local1, local2, local3, local4, local5, local6, local7 | daemon | syslog-facility | PRI field | MVP | yes | A rule can set its own |
| syslog-severity | auto, or a severity name | auto | syslog-severity | PRI field | Later | yes | `auto` uses the message's severity |
| add-topics-string | yes, no | no | add-topics-string | adds topics to the message | Later | yes | RFC 5424 has `topic=` already |
| cef-event-delimiter | string | `\r\n` | cef-event-delimiter | formatter | Later | yes | |
| udp-max-size | int, 480-65000 | 2048 | - | formatter | MVP | yes | RFC 5426: IPv4 receivers must take 480 octets, IPv6 receivers 1180, and all should take 2048. Longer syslog is cut and counted in `truncated`, GELF chunked |
| rate-limit | int, 0-1000000, messages per second, 0 is off | 0 | - | token bucket per action | MVP | yes | Per action, so a noisy topic cannot starve another destination. What it drops is counted, and said once a minute |
| rate-limit-burst | int, 0-100000000 | 10 x rate-limit | - | token bucket | MVP | yes | |
| queue-size | int, 1-1000000, messages | 10000 | - | bounded queue | MVP | yes | `remote` only. Oldest is dropped when full, counted, and the gap said where it was |
| queue-to-disk | yes, no | no | - | Spool on the log dataset | MVP | yes | tcp and tls. Holds messages through a collector outage, a WAN outage or a reboot, and sends them later with their original time, in order. Written in batches, to limit SSD wear, and synced for what the core asked to be acknowledged |
| queue-disk-max | size, 1M-1T | 268435456, which is 256M | - | Spool limit | MVP | yes | Oldest goes first when full, and that's counted, so a gap is visible |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | action inactive | MVP | yes | |

`remote-log-format=json`, newline-delimited JSON over TCP or TLS, is `Later`.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| messages-sent | logd counter | - | MVP | Kept in memory, written to disk, or acknowledged by the collector's TCP |
| dropped-rate-limit | logd counter | - | MVP | Drops by rate limit |
| dropped-queue-full | logd counter | - | MVP | |
| queued, queued-on-disk, oldest-queued | logd | - | MVP | How far behind delivery is |
| send-errors | logd counter | - | MVP | Writes on an open connection that failed |
| connect-errors | logd counter | - | MVP | Connections that could not be made (refused, no route, a name that does not resolve, a certificate that does not verify) |
| unconnected-seconds | logd | - | MVP | tcp and tls only, and only while messages wait: how long the action has been away from its collector, on logd's own clock. After five minutes the core raises `logd-collector:<action>` |
| truncated | logd counter | - | MVP | UDP messages cut at `udp-max-size` |
| connected | logd | - | MVP | tcp and tls, and udp once its socket is made |
| retention-removed, retention-held | logd | - | MVP | A disk action: rotated files removed by retention, and whether a pass is being held back because the clock looks wrong (it moved forward by more than 15 minutes against the clock that does not step, or most files seem expired at once). The hold ends when the clock is put right or after a day, and the core raises `logd-retention:<action>` meanwhile |
| remote-address | logd | - | MVP | The collector's address and port in use, after a name is looked up |
| sequence | logd | - | MVP | The last sequence number given |
| last-error | logd | - | MVP | With its time. An action logd could not make (a spool it could not open) says so here, refuses audit forwards, is made again every few seconds and raises the `logd-action` alarm while it is not made |
| last-sent | logd | - | MVP | |
| queue-depth | logd | - | MVP | |
| disk-used | filesystem | - | MVP | disk |
| write-errors | logd counter | - | MVP | disk |

When an action drops messages to its rate limit, one summary line a minute is delivered to it, past the limit: `logging: action=<name> dropped=<n> reason=rate-limit`.

### Actions
| Action | What it does | Tier |
|---|---|---|
| test | Sends one test message through this action | MVP |
| clear | Clears a memory buffer or deletes rotated disk files | MVP |
| show | Displays a memory or disk action Needs read on `/log` as well (A-3996). Without `backup-secrets` the `container` topic's lines are left out and counted in `withheld` (A-3937). | MVP |

### Validation
- Error E-LOG-1: `target=remote` with no `remote`.
- Error E-LOG-10: a log query argument that is not a severity, a time, a limit above 0 or an entry id. E-LOG-9: logd is not answering (it is not running); the request can be tried again. E-LOG-11: a log read is refused with 429 because its user already has as many log reads running as their share of the pool allows (half, at least one) and none finished in five seconds; the message names the user. E-LOG-12: a log read is refused with 429 because logging searches its files on disk one read at a time and another read held that turn for five seconds; the message is logging's own, and says to try again when the other search ends. E-LOG-13: a log read's `action` filter names no action that logging runs (400). A read whose answer would be longer than the core reads of one (256 MiB) is refused with E-VIEW-SIZE, which says to ask for fewer entries with `limit`.
- Error E-LOG-2: `queue-to-disk=yes` with `remote-protocol=udp`.
- Error E-LOG-3: two disk actions with one `disk-file-name`, or one the other's name plus `.<digits>` (its rotated file), the built-in `disk` action's `log` among them.
- Error: a field of another target, by its `When`.
- Notice N-LOG-1: `check-certificate=yes` with `remote-protocol=tls` where `remote` is an IP address with no `tls-server-name`: the certificate has to carry the address.
- Error E-LOG-5: deleting an action still used by a rule.
- Error E-LOG-6: `ca-certificate` names a certificate that is missing, disabled or not marked trusted.
- Warning W-LOG-3: `remote-protocol=udp` with `remote-log-format=cef`, since long CEF lines are cut.
- Warning W-LOG-2: `remote-protocol` is udp or tcp, because logs go unencrypted.
- Warning W-LOG-1: `check-certificate=no`.
- Later: the disk budget (`disk-max-size` x `disk-file-count` over all actions) against the log dataset's quota, `src-address` not on this router, and the firewall's output policy not permitting traffic to `remote`. Each needs something that isn't built yet: the dataset's quota from `/system/disk`, the interface addresses at commit, and a simulation of the box's own output.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| target email | common platform target | Alerts by mail are `/system/notification` (A-325) |
| target script, script | common platform target | Replaced by the event system |
| vendor cloud log target | common platform target | No outside dependency |
| remember | common platform property | `show` covers past messages |
| syslog-time-format | common platform property | The format fixes this: RFC 3164 uses BSD time, and RFC 5424 uses RFC 3339 |
| vrf | common platform property | No VRF path in the agreed tree |
| email-to, email-cc, email-start-tls | common platform properties | See target email |

## /system/logging/rule

Sends messages, by topic and severity, to an action.

**Backend:** `flintwall-logd`. Rules are evaluated for each message, and every matching rule fires. An action gets a message once however many rules send it there, with the first rule's facility.

**Topics**

| Topic | Source |
|---|---|
| firewall | NFLOG, or the kernel's log with `log-target=kernel`, see format below |
| system | kernel log, control plane, and any daemon not listed here |
| auth | sshd, the login helpers, control plane logins, lockouts, and anything sent with facility `auth` or `authpriv` |
| config | candidate edits |
| commit | commit, rollback, safe mode |
| addon | add-ons |
| connection | Connection records, see `/firewall/connection-log` |
| ppp | pppd, PPPoE sessions |
| dhcp-client | Leases issued, renewed, failed and expired, and delegated prefixes |
| l2tp | L2TP tunnels and sessions |
| interface | Link up and down |
| wireguard | control plane handshake and peer state |
| bgp | BIRD |
| ospf | BIRD's OSPF protocols, by name, once the core writes BIRD's config for them. Until then BIRD's lines are under `bgp` |
| routing | Route checks, and the default route changing interface |
| trigger | Triggers firing, and each action's result |
| ha | Role changes, sync, keepalived, conntrackd |
| update | Updates and boot environments |
| dhcp | Kea, the lease table and the relays |
| dns | unbound, DNS registrar |
| ntp | chronyd |
| snmp | snmpd |
| disk | SMART, ZFS events, pool state |
| certificate | Renewals, failed renewals, expiry |
| backup | Scheduled backups, pushes and their failures |
| tool | Capture runs and other tools |
| container | Containers' output, through their shims |
| logging | logd itself: drop notices, test messages |
| alarm | Each alarm raised or cleared, and each change of severity, at a level that follows the severity: info is notice, warning is warning, error is err, critical is crit. A new reading for an alarm already raised is not a line |

A daemon's lines go by its syslog tag, from a table in logd that the core can add to. The tag is the sender's to choose, so `uid` on each line, from the socket's credentials, says who really sent it.

**Severities** are the eight syslog levels. `severity` is a minimum.

**Firewall log format**, as one line, with key=value in this order. The example uses documentation addresses.

```text
fw action=drop rule=deny-iot-to-lan zone-pair=iot->lan in=vlan20 out=vlan10 proto=tcp src=192.0.2.10 spt=51515 dst=198.51.100.20 dpt=443 len=60 ttl=63 flags=SYN ct=new
```

- The firewall logs with `log group <n> prefix "fw:<from>><to>:<rule-name> "`, as defined in firewall.md, and logd parses that prefix into `zone-pair` and `rule`. Built-in rows use names such as `default-drop`, `invalid-drop`, `untracked-drop` and `stateless-miss`, and `fw:unzoned:deny ` gives `zone-pair=unzoned`.
- NFLOG carries no verdict, so `action` comes from the built-in row's name, or from the rule's `action`, which the core sends logd by the name the prefix carries. A name two rules share with different actions gives no `action`. It is `drop`, `reject` or `accept`.
- A user `log-prefix` replaces the structured prefix, so that line has `prefix=<text>` and no `rule` or `zone-pair`. A prefix that does not parse is treated the same way. A commit warning says so when `log-prefix` is set.
- IPv6 uses `hlim` instead of `ttl`, and its extension headers are walked to find the ports. A later fragment has no ports, rather than wrong ones. ICMP and ICMPv6 give `type` and `code`.
- `ct` is conntrack's state as NFLOG gives it: `new`, `established` or `related`, and missing for a packet with none, such as an invalid one.
- A line from NFLOG is severity `warning`, as nft's log statement defaults to, so a rule can route it by level like the kernel's lines. Lines from the kernel's log keep their own level (A-439).
- In CEF these map to `act`, `src`, `spt`, `dst`, `dpt` and `proto`, with zone pair and rule name in custom string fields (unverified against the format's specification).
- Rate limits apply at the action. `log-rate` in `/firewall/settings` protects the CPU before that, and its drops are not visible in `dropped-rate-limit`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| topics | list of topics, `!` to exclude | empty, meaning all | topics | logd match | MVP | yes | Any listed matches, and none excluded may |
| severity | emerg, alert, crit, err, warning, notice, info, debug | info | - | logd match | MVP | yes | Minimum |
| action | action name | required | action | logd routing | MVP | yes | A row's, or a built-in one with `default-rules=yes` |
| syslog-facility | action, kern, user, mail, daemon, auth, syslog, lpr, news, uucp, cron, authpriv, ftp, ntp, security, console, solaris-cron, local0, local1, local2, local3, local4, local5, local6, local7 | action | - | PRI field | MVP | yes | `action` is the action's own, so `firewall` can go as `local4` and `auth` as `authpriv` to one collector |
| severity-max | a severity name | none | - | logd match | Later | yes | For "info only" streams |
| prefix | string | empty | prefix | logd | Later | yes | Added before the message |
| regex | RE2 expression | empty | regex | logd match, an RE2-syntax engine to be chosen when it's built | Later | yes | |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | logd | MVP | yes | |

**First-boot rules** are the built-in ones, in `/system/logging/settings` `default-rules`.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| matched | logd counter | - | MVP | Since logd started |
| last-match | logd | - | Later | |

### Actions
| Action | What it does | Tier |
|---|---|---|

None.

### Validation
- Error E-LOG-4: `action` does not exist.
- Error: a topic is unknown, by its type.
- Warning W-LOG-5: no enabled rule sends `auth` or `commit` anywhere durable.
- Warning W-LOG-6: `topics=firewall` to a `disk` action with no `rate-limit`, because a port scan could fill the partition.
- Warning W-LOG-8: `ca-certificate` set where it is not used (not `tls`, or `check-certificate=no`).
- Warning W-LOG-7: `queue-size` summed over the enabled `remote` actions, plus `memory-lines` over the enabled `memory` actions, at 1 KiB a line, passes half of `worker-memory-limit` (half the box's memory, at least 1 GiB, so 512 MiB on a box up to 2 GiB). The figure is an estimate: measured firewall lines weigh 840 to 970 bytes, and a longer line weighs more. A remote action with `queue-to-disk` holds in memory only what waits for its spool's writer, 16,384 records and at most 16 MiB by weight, so it is counted as 16,384 lines; a memory queue is also bounded at 128 MiB by weight, whatever its `queue-size`. The message says to lower `queue-size` or `memory-lines`. Not raised where the box's memory can't be read.
- Warning W-FW-45: the `connection` topic to a UDP action, which can lose records with nothing to say so.
- Warning W-LOG-4: an enabled rule's action is disabled.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Vendor topic list | common platform topics | Replaced by the topics above |

## /system/logging/audit

Who changed what. This is separate from general logging: it has its own store and does not depend on any rule, so no logging rule can turn it off. A singleton, so it always exists.

**Backend:** an append-only log under the core's root, `/config/audit` on a box, written by the control plane before an operation reports success. Each record carries the hash of the previous one, so a removed or altered record is detectable. The chain shows tampering but does not prevent it, since root on the box could rewrite the whole file. Remote forwarding is the protection against that.

**Segments, anchor and pruning (A-1493).** The active file `audit.log` is sealed into `audit/<first-seq>.log` at 16 MiB, and a new one begins. Old records go a whole segment at a time, oldest first, when their newest record is older than `retention`, and then, if the log is still larger than `max-size`, more until it is not (A-1545: the active file is never removed, and a change is never refused for want of room). A prune is **on the record**: an `audit.prune` entry holding the range removed and the last hash removed is appended first, then `audit/anchor.json` (the number of the first kept record and the hash before it) is written atomically, then the files go. An interrupted prune finishes at the next start. Verification begins at the anchor, and a log that begins later than the anchor says, with no `audit.prune` entry to agree, is a break: a cut that is not on the record cannot pass.

**The clock does not decide alone (A-3456).** A cut by age is held while the clock is doubted: when the wall clock has moved forward by more than 15 minutes against a clock that does not step (a hand set, a time source that is wrong), the cut waits until the clock is put back or a day has passed, and a pass that would remove more than half of what a place holds by age is refused whatever the cause. The same rule holds the age cuts of the commit history, the open candidates, the saved packet captures, the DHCP forensic log files, the connection log, the scheduled snapshots and the log daemon's files. The hold is kept in the same file, so a restart of the core does not forget it: in the same boot it goes on by the boot clock and ends when the clock is put back or the day is over; after a reboot, and when the core starts with the clock far ahead of the stamp of the last time it was known right (a step made before it ran), it lasts until this boot's clock has been checked against a time source or a day of the boot has passed, whichever is first, and the alarm says which (A-4080). The 7 days of a refusal are accepted only once the boot's clock has been checked. A forward step that one plain source made, and the stamp held, also takes away the marker that says the clock was checked (A-4081). The log daemon reads a file the core keeps in `/run/flintwall` while it holds. Whatever is held is listed in the alarm `retention-held`. The size limit is not held. A refusal by the half rule that has stood for 7 days on the same place (counted on the clock that does not step, and kept in `/var/lib/flintwall/clockguard.json` so a restart of the core does not begin it again: within a boot by the boot clock, after a reboot by the wall clock, then by the new boot's clock; a pass that was allowed in between, or a forward step's hold, starts the count again; a record that cannot be read starts every count now, and the alarm says so) (A-3654) is accepted and the cut goes ahead, and the alarm says so for a day; `release-retention` of `/system/clock` lifts the refusals once, sooner (A-3606). A box whose clock was wrong at install and is right now would otherwise keep the cap for ever.

**Recorded events:** every candidate edit, commit, rollback, safe-mode entry and exit, login, failed login (a refused `login` with its reason, lockouts among them), session kill, `token.create`, `token.rotate`, `token.revoke` (id, user, never the secret), `token.refused` (id, source, reason; one a minute per source with a count of the rest), a local account refused on the socket (`auth.refused`), shell entry and exit, shell command, backup export, restore, `audit.prune`, and reboot. Every request made with a token carries `token-name`. Capture start and stop and the clock being set are recorded by those objects' areas when they are built.

**Reading the log (A-2929).** `/rest/audit` and the `print` action return 200 entries when no limit is given (or 0), and at most 10,000 whatever is asked; `after` pages. `limit` counts the entries the reader may read, so a reader held to some paths gets full pages. `export` writes each line as the log is read and stops at 32 MiB of lines with `next-after`, from which `after` continues; the audit entry for an export says it was cut.

**Secrets:** the record has `is-set` changes only, never a value.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| retention | duration | 365d | - | control plane pruning | MVP | yes | Pruning is itself recorded |
| max-size | size | 104857600 | - | control plane pruning | MVP | yes | Oldest is pruned first, on the record, and `audit-pruned-early` is raised (A-1545) |
| forward-action | remote action name, or none | none | - | pipeline | MVP | yes | Sends a copy to a remote collector, straight to the action and not through the rules, so no rule can drop it (A-1546) |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| entries | audit log | - | MVP | Records kept |
| first-seq, last-seq | audit log | - | MVP | The numbers of the oldest and the newest record kept; the first moves up when old segments are pruned |
| size | audit log | - | MVP | Bytes on disk |
| oldest | audit log | - | MVP | When the oldest kept was written |
| chain | control plane | - | MVP | `ok`, or the first break. Checked every few hours and on a verify |
| last-verified | control plane | - | MVP | |
| forwarded-seq | control plane | - | MVP | The newest record sent to the forward-action |
| forward-state | control plane | - | MVP | `off`, `current`, `behind` or `unreachable` |

### Entry fields
A record, as `print` and `export` give it (not status of the object):

| Field | Notes |
|---|---|
| seq | Monotonic, from 1 on the box's first record |
| time | UTC, RFC 3339 |
| user, group | Who |
| via | console, ssh, web, api, cli, addon or system |
| token-name | `<user>/<name>`, when an API token was used |
| source-address | |
| session-id | |
| event | |
| path, field | What it was about |
| old-value, new-value | Secrets show `is-set` |
| commit-id | |
| result | success, denied, failed, or started: an entry written before an action whose outcome follows in an entry of its own, as a root shell's (A-1000) |
| detail | Words for a person |
| prev-hash, hash | The chain |

### Actions
| Action | What it does | Tier |
|---|---|---|
| verify | Checks the hash chain from the anchor and reports the first break; also says if the commit log's newest records are missing | MVP |
| print | Lists records, narrowed by `user`, `event` (or a family: `commit`), `path` (a prefix), `result`, `via`, `from`, `to`, `after` and `limit`. Read-only, and an entry about a path the reader can't read is not shown | MVP |
| export | Returns the records in a time range (`from`, `to`) as JSON lines Audited (A-3997). | MVP |

### Validation
- **E-AUDIT-1:** `forward-action` is not a remote action of this box. `must be a remote action: a copy kept on this box protects nothing`
- **W-AUDIT-1:** shown as a notice, not one that stops a commit, while `forward-action` is none and the row is set, because a local chain alone cannot survive a compromised box. `nothing is sent off the box, so a chain kept only here can't survive someone with root on it`
- **W-AUDIT-2:** `forward-action` is over UDP, which has no delivery. `this action sends over UDP, which has no delivery: a record can be lost in transit without either side knowing. Use tcp or tls`
- Alarm `audit-pruned-early`: the size limit forced records out before their retention was up.
- Alarm `retention-held` (`/system/clock`): something kept for a period was not cut by age, because the clock moved forward or the cut would have taken most of it at once. It ends when the clock is put back, the boot's clock is checked against a time source (for a hold the box's start found), a day has passed, or the cut is small again. A refusal of the half rule that stood 7 days, or that `release-retention` lifted, is let through, and the alarm says so for a day.
- Alarm `audit-forward-behind`: more than 1000 records, or 10 minutes, behind the collector.
- Alarm `integrity` (the core's): the chain, or the commit log, is broken. Alarm `integrity-unchecked`: they could not be read to check.
- Runtime: if the audit log cannot be written, configuration changes fail closed. Login on the local console still works.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Disable audit | | Deliberately not possible |
| Delete individual records | | Would break the chain |

## /system/certificate

X.509 certificates and keys: issued by the box-local CA, self-signed, ordered from an ACME CA, imported, or signed elsewhere from a request made here. A `trusted` row is a CA that peers are checked against. Used by NTS (client and server), the ACME client's own connection to a private CA, `/ip/dns` for DNS over TLS, and from M8 by `web` and `api`.

**Backend:** Go `crypto/x509`, in the core's `certificate` subsystem (`internal/recon/certificate`, with the X.509 work in `internal/certs`). ACME is `golang.org/x/crypto/acme` v0.58.0, vendored, with renewal information (RFC 9773) as a plain GET beside it, as the library has none. PKCS#12 is read by Flintwall's own PBES2 code, as OpenSSL 3 writes AES and PBKDF2 by default and x/crypto's `pkcs12` reads only the legacy algorithms, which it's kept for (RC2 and 3DES). RFC 2136 updates with TSIG are Flintwall's own, in `internal/certs/dnsupdate`.

**Where things are kept (A-471).**

- An `imported` or `csr` row's certificate is config, and its key is a secret field, as a WireGuard key is: in the secret store, under the master key, and never in config, history, logs or replies.
- What the core makes, for `local-ca`, `self-signed` and `acme` rows and the management certificate, isn't config: it's made again after a rollback rather than restored (D-03). It's kept by the subsystem on the state dataset, the key in the secret store, and reaches the rest of the box through the dynamic layer, as a DHCP lease's address does: the row's `certificate` and `private-key`, with provenance `dynamic:certificate`. The engine keeps secrets the dynamic layer refers to.
- The box CA's key and the ACME accounts' keys are in a store of the subsystem's own, under the same master key, and are in no config, export or backup (A-470).

**Making and renewing.** A commit that adds or changes a `local-ca` or `self-signed` row issues it in that commit, with a new key, and what uses it picks it up in a pass straight after, as the pass that issued it built the dynamic layer before it existed (A-472). A `local-ca` or `self-signed` certificate is made again when `renew-before` falls due, `auto` being two thirds of the way through its life, and a `local-ca` one when the box CA is rotated. An `acme` row is ordered in the background: the commit's preview says so, and status says how it goes.

**Keys on disk.** A daemon that needs a key in a file, such as chronyd for NTS, gets it on a tmpfs (`--ntp-key-dir`, `/run/flintwall/ntp`), mode 0400 and owned by the daemon's user, so a key is on the persistent disk only encrypted.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | control plane | MVP | yes | `management` is refused, E-CERT-1, as it's the word for the management certificate |
| source | local-ca, self-signed, acme, imported, csr | local-ca | - | control plane | MVP | yes | `local-ca` is issued by the box CA |
| common-name | string | none | common-name | `x509.Certificate.Subject` | MVP | yes | With none, the first subject alternative name |
| subject-alt-name | list of DNS names, wildcards, addresses and emails | empty | subject-alt-name | `x509.Certificate` SAN fields | MVP | yes | One spelling stored: lower case, RFC 5952 |
| organization | string | none | organization | `Subject` | MVP | yes | A-303 |
| unit | string | none | unit | `Subject` | MVP | yes | |
| locality | string | none | locality | `Subject` | MVP | yes | |
| state | string | none | state | `Subject` | MVP | yes | |
| country | string, two capitals | none | country | `Subject` | MVP | yes | |
| key-type | ec, ed25519, rsa | ec | key-type | Go `crypto` key generation | MVP | yes | For a key made here |
| key-size | auto, prime256v1, secp384r1, secp521r1, 2048, 3072, 4096 | auto | key-size | Go `crypto` key generation | MVP | yes | `auto` is prime256v1 for ec and 2048 for rsa. A size of the other type is E-CERT-2 |
| days-valid | int, 1-3650 | 397 | days-valid | `x509.Certificate.NotAfter` | MVP | yes | `local-ca` and `self-signed` only. A browser takes at most 825 days from a CA a user added |
| key-usage | list of digital-signature, key-encipherment, key-agreement, tls-server, tls-client | digital-signature, tls-server | key-usage | `KeyUsage`, `ExtKeyUsage` | MVP | yes | key-encipherment goes on an RSA key only, and key-agreement on an EC one |
| renew-before | duration, 1h-3650d, or auto | auto | - | the subsystem's timer | MVP | yes | `local-ca`, `self-signed` and `acme`. `auto` is once two thirds of the lifetime have gone, or half of one under ten days. For `acme`, the CA's renewal information comes first |
| trusted | yes, no | no | trusted | the trust sets of NTS, DoT and the ACME client | MVP | yes | A CA peers are checked against |
| certificate | PEM, multi-line string | none | - | control plane | MVP | yes | `imported` and `csr`. Read and written again leaf first, each link checked (E-CERT-6). For the others it's the dynamic layer's |
| private-key | write-only secret | none | - | secret store | MVP | yes | `imported` and `csr`. Unencrypted PKCS#8, PKCS#1 or SEC1: an encrypted key goes through `import` with its passphrase |
| expiry-warning | list of durations | 30d, 7d, 1d | - | the subsystem's alarms | MVP | yes | `certificate-expiring:<name>` from the first one reached, on the earliest end in the chain; the alarm names the smallest one reached and its severity rises at each (warning at the first, critical at the last), so each later one is an event and ends an acknowledgement |
| acme-account | name of an ACME account | none | - | ACME client | MVP | yes | `acme` only |
| acme-challenge | http-01, dns-01 | dns-01 | - | ACME client | MVP | yes | `dns-01` needs no inbound port |
| acme-http-zones | list of firewall zones | empty | - | the implicit row `acme-http-01` | MVP | yes | Port 80 to the box from these zones, only while a challenge is open (A-473) |
| acme-dns-update | name of a DNS update server | none | - | RFC 2136 with TSIG | MVP | yes | `dns-01` |
| acme-profile | string, a profile's name | none | - | `newOrder` `profile` | MVP | yes | A CA's profile, such as a short-lived one. Checked against the directory's list |
| acme-preferred-chain | string | none | preferred-chain | `Link: rel="alternate"` | MVP | yes | The root's common name an offered chain should end at |
| acme-reuse-key | yes, no | no | - | ACME client | MVP | yes | Keep the key across renewals, for a peer that pins it |
| acme-renewal-info | yes, no | yes | - | RFC 9773 | MVP | yes | |
| comment | string | empty | comment | control plane only | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | the subsystem | - | MVP | ok, waiting, failed, expired, revoked, disabled or no-certificate, with why |
| fingerprint | SHA-256 of DER | fingerprint | MVP | |
| serial-number | certificate | serial-number | MVP | |
| subject | certificate | - | MVP | |
| issuer | certificate | issuer | MVP | |
| names | certificate | - | MVP | The SANs it really holds |
| invalid-before | certificate | invalid-before | MVP | |
| invalid-after | certificate | invalid-after | MVP | |
| expires-after | computed | expires-after | MVP | |
| expired | computed | expired | MVP | |
| key-type | certificate | key-type | MVP | |
| private-key | secret store | private-key | MVP | `is-set` only |
| authority | certificate | authority | MVP | |
| akid, skid | certificate | akid, skid | MVP | |
| chain-length | certificate | - | MVP | |
| chain-expires-after | computed | - | MVP | The earliest end in the chain, as an intermediate can end first |
| chain-complete | computed | - | MVP | Ends at a root it holds, or at a trusted row |
| in-use-by | config | - | MVP | Each user, and whether it picks a new one up live or with a restart |
| csr | the row's key | - | MVP | `csr`: the request as PEM |
| last-issued | the subsystem | - | MVP | |
| next-renewal | the subsystem | - | MVP | |
| renewal-from | the subsystem | - | MVP | renewal-info, renew-before or none |
| acme-status | ACME client | acme-status | MVP | idle, queued, ordering, challenge, finalizing, issued, rate-limited, failed, revoked |
| acme-order-url | ACME client | - | MVP | |
| acme-last-attempt | ACME client | - | MVP | |
| acme-last-result | ACME client | - | MVP | |
| acme-last-error | ACME client | - | MVP | The CA's problem type and detail, subproblems included |
| acme-challenge-used | ACME client | - | MVP | Each identifier and how it was proved |
| acme-retry-after | ACME client | - | MVP | A failure waits a minute, doubling to six hours, and a rate limit the CA's `Retry-After`, an hour if it gives none |
| acme-failures | ACME client | - | MVP | Failed orders in a row |
| acme-renewal-window | RFC 9773 | - | MVP | |
| acme-renewal-explanation | RFC 9773 | - | MVP | |
| revoked | the subsystem | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| import | Stages an `imported` row from a certificate with its chain, as PEM or DER in base64, and its key, PKCS#8, PKCS#1 or SEC1, encrypted or not, or from a PKCS#12 bundle in base64: PBES2 with AES, and the legacy RC2 and 3DES. The key is checked against the certificate, the chain's links and order are checked, and the passphrase reaches nothing but the decoder | MVP |
| create-csr | Stages a `csr` row with a key made here, and returns the request, which is also in status | MVP |
| import-signed | Stages the signed certificate on a `csr` row, if it's for that row's key | MVP |
| export | The certificate and chain as PEM. With a passphrase, the key too, as an encrypted PKCS#8 (PBES2, PBKDF2-HMAC-SHA-256 with 600,000 iterations, AES-256-CBC), which needs `backup-secrets` (A-474) | MVP |
| renew | Makes or orders a new certificate now | MVP |
| revoke | Asks the ACME CA to revoke it, with a reason, and orders a new one at once | MVP |

Expiry warnings raise `certificate-expiring:<name>`, and an ended certificate `certificate-expired:<name>`. Each failed ACME order raises `certificate-acme-failed:<name>` until one succeeds.

### Validation
- Error E-CERT-1: a row called `management`.
- Error E-CERT-2: a key-size of the other key type.
- Error E-CERT-3: `local-ca`, `self-signed` or `csr` with no common-name and no subject-alt-name.
- Error E-CERT-4: `imported` with no certificate.
- Error E-CERT-5, at commit: an imported key that isn't the certificate's, and a signed certificate for another request's key.
- Error E-CERT-6: a chain whose links don't hold.
- Error E-CERT-7: RSA below 2048 bits.
- Error E-CERT-8: `acme` with no account. E-ACME-1: its account hasn't agreed to the terms.
- Error E-CERT-9: `acme` with no names. E-CERT-10: an email address. E-CERT-11: a wildcard by http-01. E-CERT-12: an address by dns-01, as RFC 8738 has only http-01 and tls-alpn-01 for one.
- Error E-CERT-13: http-01 with no zones. E-CERT-14: dns-01 with no update server. E-CERT-15: a name whose challenge record isn't in the update server's zone.
- Error: deleting a certificate in use, as for any reference.
- Warning W-CERT-1: the chain ends within the first `expiry-warning`.
- Warning W-CERT-2: http-01, which needs port 80 reachable from the CA.
- Warning W-CERT-3: an Ed25519 key for `tls-server`, as browsers take none.
- Warning W-CERT-4: a trusted row that isn't a CA.
- Warning W-CERT-6: a disabled row that an ACME account, the update source, a container registry, the resolver or NTS still names as a trusted CA. What names it stops trusting it.
- Notice N-CERT-1: a chain that doesn't end at a root it holds or a trusted row.
- Notice N-CERT-2: an imported row with no key, which can only be trusted.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| generate-self-signed | common platform action | A row with `source=self-signed` is that, renewed like any other |
| sign, sign-certificate-request | common platform feature | The box CA signs only the box's own certificates, and is limited to its own names (A-470). A general CA is not a firewall's job |
| SCEP, scep-server, add-scep, scep-renew | common platform feature | Enterprise enrolment, with no current need |
| CRL | common platform feature | Only relevant with client certificate deployments |
| OCSP stapling and checks | common platform feature | Public CAs are dropping OCSP (unverified timing) |
| Smart-card keys, card-reinstall, card-verify | common platform feature | No such hardware in scope |
| Digest algorithms md5, sha1 | common platform values | Unsafe. Go selects SHA-256 or better. |
| RSA 1024, 1536, 8192 | common platform values | Too weak, or too slow to be useful |
| tls-alpn-01 | RFC 8737 | It needs port 443 answered by the core during a challenge, which is `web`'s from M8. http-01 and dns-01 cover the need |
| ACME `replaces` (RFC 9773 section 5) | RFC 9773 | x/crypto's order has no field for it. Renewal information decides when; a CA that exempts replacements from limits doesn't get the hint |
| DNS hosts' own APIs | many | Addons (A-312). RFC 2136 is what's built in |
| builtin certificate bundle | common platform feature | Alpine's CA bundle is used |

## /system/certificate/authority

The box-local CA (A-322). It issues the management certificate and `local-ca` rows, so installing it once in a browser removes the warning for good, including after an address change makes a new management certificate. Made on the first start that has none, which on an installed box is the installer's first boot, and logged with its fingerprint. Its key never leaves the core (A-470).

**Name constraints (A-470).** With `name-constraints=yes` the CA's certificate permits only the box's own names: its host name, the special-use suffixes `home.arpa`, `internal`, `local` and `lan`, and the blocks its management addresses are in, the whole RFC 1918, shared or ULA block for a private address and the configured prefix for any other, plus `permitted-names`. Email and URI names are permitted nowhere. So a browser that trusts the CA trusts nothing else it could be made to sign. They're fixed when the CA is made, which waits for the first address on an interface of a zone with management, as made on an empty box it would permit none of the box's: a management certificate name outside them, such as a new host name, or an address moved to outside the blocks, is left out, listed in its `uncovered`, with the `certificate-uncovered:management` alarm, until the CA is rotated with it permitted. Checked with OpenSSL's verifier in T-CERT-1.

**Changes.** A setting here takes effect at `rotate`: the `certificate-ca-pending` alarm stays up until then, and `differs-from-config` says so. Rotating issues everything the CA signed again, and browsers have to be given the new CA. Nothing rotates it by itself: `certificate-expiring:box-ca` is raised 90 days before its end.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| common-name | string | none | - | `Subject` | MVP | yes | Empty is `Flintwall CA <host> <date>` |
| key-type | ec, rsa | ec | - | Go `crypto` | MVP | yes | |
| key-size | auto, prime256v1, secp384r1, secp521r1, 2048, 3072, 4096 | auto | - | Go `crypto` | MVP | yes | |
| days-valid | int, 365-7300 | 3650 | - | `NotAfter` | MVP | yes | |
| name-constraints | yes, no | yes | - | `NameConstraints`, critical | MVP | yes | W-CERT-5 when off |
| permitted-names | list of DNS suffixes and prefixes | empty | - | `NameConstraints` | MVP | yes | Beside the box's own |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| fingerprint | SHA-256 of DER | - | MVP | To check against what a browser shows |
| subject | certificate | - | MVP | |
| serial-number | certificate | - | MVP | |
| invalid-before | certificate | - | MVP | |
| invalid-after | certificate | - | MVP | |
| expires-after | computed | - | MVP | |
| key-type | certificate | - | MVP | |
| constrained | certificate | - | MVP | |
| permitted | certificate | - | MVP | Read from the certificate itself |
| certificate | the subsystem | - | MVP | PEM, to install |
| differs-from-config | the subsystem | - | MVP | |
| issued | the subsystem | - | MVP | Certificates in use it signed |
| created | the subsystem | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| rotate | A new CA from these settings, and everything it signs issued again | MVP |
| export | The CA's certificate as PEM. Its key is never exported | MVP |

### Validation
- Error E-CERT-2: a key-size of the other key type.
- Warning W-CERT-5: `name-constraints=no`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Intermediate CAs, path length | common CA practice | One level. The CA signs leaves only (`pathlen:0`) |
| Importing a CA key | common platform feature | The key is the box's alone (A-322). An organisation's CA signs a `csr` row instead |

## /system/certificate/management

The default leaf for management: the box CA's certificate for the box's host name and the addresses of interfaces in zones with any management service, made again with no commit when they change, as a DHCP address or an address commit changes them (A-322). It's what a service's certificate setting means by `management`. `web` and `api` take it from M8. A box installed before this, with its first-boot self-signed certificate, keeps that certificate going stale as addresses change, which is the known gap this closes.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| include-host-name | yes, no | yes | - | SAN | MVP | yes | |
| include-addresses | yes, no | yes | - | SAN | MVP | yes | |
| extra-names | list of DNS names and addresses | empty | - | SAN | MVP | yes | |
| key-type | ec, rsa | ec | - | Go `crypto` | MVP | yes | |
| key-size | auto, prime256v1, secp384r1, secp521r1, 2048, 3072, 4096 | auto | - | Go `crypto` | MVP | yes | |
| days-valid | int, 1-825 | 397 | - | `NotAfter` | MVP | yes | |
| renew-before | duration, 1h-3650d, or auto | auto | - | the subsystem's timer | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | the subsystem | - | MVP | |
| fingerprint | certificate | - | MVP | |
| serial-number | certificate | - | MVP | |
| subject | certificate | - | MVP | |
| issuer | certificate | - | MVP | |
| names | certificate | - | MVP | |
| uncovered | the subsystem | - | MVP | Names the CA's constraints don't permit, left out |
| invalid-before | certificate | - | MVP | |
| invalid-after | certificate | - | MVP | |
| expires-after | computed | - | MVP | |
| key-type | certificate | - | MVP | |
| certificate | the subsystem | - | MVP | PEM |
| last-issued | the subsystem | - | MVP | |
| issued-because | the subsystem | - | MVP | new, what it's for changed, renewal due, the box CA changed, asked for |
| next-renewal | the subsystem | - | MVP | |
| in-use-by | config | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| renew | Makes it again now | MVP |
| export | The certificate and the CA's, as PEM | MVP |

### Validation
- Error E-CERT-2: a key-size of the other key type.
- Error E-CERT-3: no host name, no addresses and no extra names.

## /system/certificate/acme-account

An account at an ACME CA (A-312). Registered when a certificate first needs it, with External Account Binding when the CA asks for it. Its key is made by the core and kept in the CA's store, never exported. No CA is assumed: the directory is always named, and nothing in the tests reaches a real one.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | control plane | MVP | yes | |
| directory-url | https URL | required | directory-url | ACME directory | MVP | yes | A new directory registers a new account |
| contact | list of email addresses | empty | email | `contact`, as `mailto:` | MVP | yes | Sent again when changed |
| key-algorithm | es256, es384, rs256 | es256 | - | account key | MVP | yes | A change rolls the key over at the CA |
| terms-agreed | yes, no | no | - | `termsOfServiceAgreed` | MVP | yes | Required to register, E-ACME-1. The terms' URL is in status |
| eab-key-id | string | none | eab-kid | `externalAccountBinding` | MVP | yes | |
| eab-hmac-key | write-only secret | none | eab-hmac-key | `externalAccountBinding` | MVP | yes | base64url, as CAs give it |
| trusted-certs | list of certificate names | empty | - | the client's TLS roots | MVP | yes | For a private CA. Empty is the system bundle Only an enabled row marked `trusted` counts: a disabled one, or one that isn't trusted, gives no CA, and a connection that depended on it fails. |
| comment | string | empty | comment | control plane only | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | ACME client | - | MVP | unregistered, valid, deactivated, failed |
| account-url | ACME client | - | MVP | |
| contact | the CA | - | MVP | |
| terms-of-service | directory | - | MVP | |
| website | directory | - | MVP | |
| profiles | directory | - | MVP | |
| renewal-info | directory | - | MVP | |
| external-account-required | directory | - | MVP | |
| key-algorithm | ACME client | - | MVP | |
| registered | ACME client | - | MVP | |
| last-error | the CA | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| deactivate | Deactivates the account at the CA. A certificate that needs it registers a new one | MVP |
| rotate-key | Rolls the account key over | MVP |

### Validation
- Error E-ACME-2: an EAB key id with no key, or a key with no id.
- Notice N-ACME-1: `terms-agreed=no`.

## /system/certificate/dns-update

A server that takes RFC 2136 dynamic updates signed with TSIG (RFC 8945), for dns-01 (A-312). The challenge's TXT record is added, asked for at the server until it answers with it, and taken away once the CA has looked.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | control plane | MVP | yes | |
| server | IP address | required | - | UPDATE's destination | MVP | yes | IPv4 or IPv6 |
| port | int, 1-65535 | 53 | - | | MVP | yes | |
| zone | DNS name | required | - | UPDATE's zone section | MVP | yes | |
| tsig-key-name | DNS name | required | key name | TSIG | MVP | yes | |
| tsig-algorithm | hmac-sha1, hmac-sha224, hmac-sha256, hmac-sha384, hmac-sha512 | hmac-sha256 | algorithm | TSIG | MVP | yes | |
| tsig-secret | write-only secret | none | secret | TSIG | MVP | yes | base64, as `tsig-keygen` writes it. E-DNSUP-1 when missing |
| transport | udp, tcp | udp | - | | MVP | yes | UDP with TCP when a reply is cut short |
| ttl | int, 1-86400 | 60 | - | the record's TTL | MVP | yes | |
| check-visible | yes, no | yes | - | a query to the server | MVP | yes | |
| propagation-delay | duration, 0s-1h | 0s | - | | MVP | yes | For secondaries the CA may ask instead |
| comment | string | empty | comment | control plane only | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| last-update | the client | - | MVP | |
| last-result | the server's rcode | - | MVP | |
| last-error | the server | - | MVP | rcode and TSIG error, such as NOTAUTH and BADSIG |
| updates | the client | - | MVP | Since the core started |
| failures | the client | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| test | Adds a TXT record at `_flintwall-test` in the zone, asks for it, and takes it away | MVP |

### Validation
- Error E-DNSUP-1: no tsig-secret.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| GSS-TSIG, SIG(0) | RFC 3645, RFC 2931 | Kerberos and public-key updates have no need here yet. TSIG is what servers commonly take |
| hmac-md5 | RFC 8945 | Deprecated |

## /system/certificate/challenge

The ACME challenges open now: a view, with no settings. An http-01 challenge is also the implicit firewall row `acme-http-01:<certificate>` in each named zone's pair to `self`, accepting TCP port 80 with a counter, compiled from this view's rows, so it's there only while the challenge is (A-473). The core answers on port 80 only while a token is open, and only that token's path.

**Port 80 from M8.** The responder is an `http.Handler` keyed by token. When `web` serves port 80 for its redirect, the core doesn't listen: `web` asks the core over its socket for `/.well-known/acme-challenge/<token>`, through `ChallengeResponse`, and the implicit row is made the same way. Until M8, the core listens itself, and a port 80 already taken fails the order with that reason.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| certificate | ACME client | - | MVP | |
| identifier | ACME client | - | MVP | |
| type | ACME client | - | MVP | |
| zones | config | - | MVP | http-01 |
| record | ACME client | - | MVP | dns-01 |
| state | ACME client | - | MVP | |
| started | ACME client | - | MVP | |

## /system/backup

Backups of the configuration, kept on the box and pushed off it (A-313, A-503). A backup is the configuration as `/export` gives it, plus the users' own state, not a disk image. It is **always** sealed under a passphrase: the header (which box, which revision, when, whether it has secrets) is readable without it, and the rest is not.

**Backend:** the control plane, `internal/backup` for the file and `internal/recon/backup` for running it. The file is `FWBAK1`, a header in JSON, then the body, XChaCha20-Poly1305 with a key from the passphrase by argon2id, the header bound into the tag so a changed header opens nothing. It is named `<box>-<revision>-<UTC time to the millisecond>-<8 random hex digits>.fwbak`, so two backups made in the same second, by one box or by two restored from one file, never share a name, and **a backup never replaces a file**: on the box, at an SFTP server or in a bucket, a name that is taken is a failed run, not an overwrite.

**What a backup holds.** The config document, the users' preferences and, with secrets, their TOTP enrolments (A-502). It holds no commit log, no audit log and no managed store: history is this box's own record, and the managed store is rebuilt by the services that fill it. **It never holds the master key** (D-14, A-500), in any form.

**Secrets.**

- With `include-secrets=no` every secret is left out, and a restore lists the settings that need theirs again.
- With `include-secrets=yes` the secrets travel sealed under the passphrase, and a restore puts each back **under the restoring box's own master key**. A backup made on a box with a TPM restores onto a box with none, and onto a box with another TPM.
- Taking a backup with secrets by hand needs `backup-secrets`, and so does downloading any backup, restoring one that has secrets, and `restore-personal` of a file that holds TOTP enrolments (a file with only preferences needs `write`). `restore-personal` checks the whole file first and writes nothing if any part is refused. A TOTP enrolment in the file is written under the rule every other change of how a user logs in is under: an API token is refused, and for a user other than the actor the user's group must give nothing the actor's group does not hold. The answer names the users whose enrolments were replaced and how many recovery codes came back.
- SSH host keys and the DHCPv6 DUID are not in backups yet: a replacement box has new ones (`Later`, with the host keys' own settings).

**Restore.** A restore never applies directly. `restore-preview` opens the file, puts its secrets in the secret store, and loads the config into a candidate, which shows its diff in the commit preview and goes through normal commit, with safe mode offered. A wrong passphrase, a changed file or a newer config version loads nothing. The users' preferences and TOTP enrolments are not config, so `restore-personal` puts them back, for the users the box has once the config is committed.

**Container volumes (A-1880).** `backup-datasets` names container mounts of type dataset. A backup then holds, for each, the `zfs send` stream of the volume's newest snapshot (so it is as old as that snapshot, which `/system/snapshot` takes), sealed with the rest under the passphrase, and the header counts them. Status `dataset-sizes` lists each with its snapshot, the snapshot's time and the stream's size, from `zfs send -nP`, before a backup is made; a volume with no snapshot or no dataset is listed with why, and a backup that names one fails with the alarm `backup-failed` and is not made without it. The backups after a commit leave volumes out. A backup with volumes needs `backup-secrets`, as a container may keep secrets in its data. There is no limit on the size of the volumes but the box's disk: the file is streamed (below), and a backup is refused before it starts when the estimated streams, with a margin, do not fit the free space of the backup directory. `restore-datasets` runs after the restored config is committed: it checks every volume first, makes any volume whose dataset is missing (as on a box whose containers have never started) as the container host makes it, `canmount=noauto`, its mount point, `setuid=off`, `devices=off`, with the container's own dataset `canmount=off` if that is missing too (A-2720), receives each stream into a dataset of its own while its container still runs, and only when the whole file is read and authenticated, for each container stops it, swaps the received dataset in for the volume with the volume's own properties carried over, destroys the old one, and starts the container again if it was running. A container that was stopped is left stopped. **The ids of the files (A-2744).** The files in a volume are owned by the container's own ids shifted by the box's id range for it, which is another on another box. The container host records the range in the volume dataset's `flintwall:idbase` property, as it does for a root clone, and the backup records the value the snapshot held (the snapshot's own, not the volume's now) with each volume. A restore puts that value on the restored volume, replacing the one of the volume it replaced, and the container's next start moves the files from that range into the container's range here, once, by descriptor and without following links, as for a root clone. A volume with no record (a backup made before the record existed, or a volume made before volumes recorded it) is taken to be in the container's range already and is marked so at its next start: nothing is moved for it.

**The streamed file (version 3, A-2666, A-2710 to A-2714).** A backup with container volumes is written and read as a stream, so no part of it but one frame is ever whole in memory. A backup with no volumes is still version 1, which every image reads.

- **Layout.** `FWBAK1`, the header's length and the header in JSON as in version 1, with `version` 3, the argon2id salt, a random 16-byte `nonce-prefix`, the `frame-size` (1 MiB) and the count of volumes; then frames. A frame is a 4-byte big-endian length and that many bytes of XChaCha20-Poly1305 ciphertext. The key is argon2id of the passphrase and the salt, so every file has its own; a frame's nonce is the nonce prefix and the frame's sequence number (8 bytes, big-endian, from 0); its additional data is the SHA-256 of the header bytes. Inside, the first byte is the frame's kind: `1` a piece of the payload (the config, the users' state and the list of volumes, as JSON, without the streams), `2` a piece of one volume's stream after its 4-byte index, `3` the end. The end frame says how many frames came before it, how many payload bytes and how many bytes of each volume; it is the last thing in the file.
- **Order.** Payload frames first, then each volume's frames in the order of the list, every volume at least one frame, then exactly one end frame, then nothing. Anything else is a damaged file.
- **What this detects.** A changed byte or header fails a frame's tag. A frame moved, dropped, repeated or taken from another file fails its tag too, as the sequence number is in the nonce and the header in the additional data, and another file has another key. A file cut short has no end frame, and a file cut after an end frame of a shorter file cannot happen because that frame's count and sequence would not match. A wrong passphrase fails the first frame. A length beyond the frame size is refused before anything is read into memory.
- **Making one.** The payload is framed, then each volume's `zfs send` is piped through the framer, then the end frame. It is written to a hidden file in the backup directory, synced and linked to its name (never replacing one), then pushed from that file to each target; a target `run-now` that keeps no copy on the box removes the hidden file after. A failed run removes what it wrote.
- **Pushing.** SFTP writes the stream into the `.part` file, checks its size and renames it. S3 sends a file up to 16 MiB in one put, and a bigger one as a multipart upload: a check that the name is free, then parts of 16 MiB (more for a file that would need over 10,000), each signed with its own SHA-256, and the upload completed with `If-None-Match: *` (a store that answers that with 501 completes without it, the name having been checked); any failure aborts the upload so no parts are left behind. A target's `timeout` is per request, and for data the longest a transfer may go without progress: a large file takes as long as the link needs.
- **Reading one.** Every frame is authenticated before any of its bytes are used. `restore-preview` and `restore-personal` read the payload and then every remaining frame up to the end frame before staging anything, so a damaged or cut file is refused whole, not half used. `restore-datasets` gives `zfs receive` only authenticated bytes, into a dataset no container sees, and swaps nothing in until the end frame has been read: a bad frame, a cut file or a failed receive destroys every dataset it received and leaves the volumes and containers as they were. Abort rather than buffer: buffering a whole stream before the receive would need its size again in memory or on disk and protect nothing more, as the receive sees no unauthenticated data and its result is not used until the file is proven whole.
- **Older files.** Versions 1 and 2 are read as before, whole, up to 384 MiB; a version 2 file's volumes are restored by the same receive-then-swap. An older image refuses a version 3 file and says to update the box.
- **Download and upload.** `download` and `upload` carry a file as base64 in one reply and stay limited to 384 MiB; a bigger backup is fetched from a target, or restored from one directly.
- **Uploaded backups are held to the box's own rules (A-4092).** The name is held to the rule `delete`, `download` and the restores use (200 characters before the ending), each chunk needs the free space a backup of its size needs (E-BACKUP-4), and the part file of an upload still for a day is removed, checked hourly. A retry that a target's SFTP server left a part file for removes it and starts again, and an SFTP listing stops past 128 MiB of reply or 200,000 objects (A-4093).
- **Memory.** One frame read and one written (about 2 MiB), the payload, and for S3 one part (16 MiB): the same for a 1 GiB volume as for a 1 MiB one.

**Running.** `schedule` makes a backup at `schedule-time` and every `schedule-interval` from it, in the box's time zone. A run missed while the box was off is made up once, and turning the schedule on starts its clock without making one. `on-change` makes one a few seconds after the last of a burst of commits. A run keeps the backup on the box, pushes it to every enabled target, lists the target to check the file is there at its full size, and removes this box's older files past each target's `keep`. **Only files named as this box names its backups are ever removed**; anything else in the directory, or another box's, is left alone.

**Failure.** A run that fails, in making the backup, keeping it or pushing it to a target, raises an alarm (`backup-failed`, or `backup-target-failed:<name>`) that says why, tries again after ten minutes, and clears when a run works. Status shows each target's last result.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| passphrase | string, 12 bytes or more, write-only | none | password | argon2id key derivation | MVP | yes | Every backup is sealed under it. Lose it and the backups are lost While the backups carry secrets or volumes, changing it needs `backup-secrets` (schema guard `backup-secrets`, A-507, A-3990). |
| include-secrets | yes, no | no | show-sensitive | control plane | MVP | yes | Needs the passphrase. A backup by hand with secrets needs `backup-secrets` Turning it on needs `backup-secrets` (schema guard, A-507, A-3990). |
| schedule | yes, no | no | - | control plane timer | MVP | yes | Needs the passphrase |
| schedule-interval | duration, 1h to 30d | 1d | - | control plane timer | MVP | yes | |
| schedule-time | time of day, HH:MM | 03:00 | - | control plane timer | MVP | yes | |
| on-change | yes, no | no | - | control plane, after each commit | MVP | yes | Needs the passphrase |
| backup-datasets | list of `/container/mount` rows of type dataset | none | - | `zfs send` of each volume's newest snapshot | MVP | yes | Opt-in. Scheduled and by-hand backups hold them, those after a commit do not. Needs `backup-secrets`. No size limit but the box's free disk: the file is streamed (A-2666, A-2710) While the backups carry secrets or volumes, changing it needs `backup-secrets` (schema guard `backup-secrets`, A-507, A-3990). |
| local-keep | int, 1-100 | 10 | - | retention on `/var/lib/flintwall/backup` | MVP | yes | Only this box's own files are removed, oldest by the time in the name. Nothing is removed while one of them has a higher revision but an earlier time than another (a wrong clock), with alarm `backup-prune-held`; the file just made is never removed (A-1132) |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| last-run | control plane | - | MVP | |
| last-result | control plane | - | MVP | ok, or failed and for which |
| next-run | control plane | - | MVP | |
| local-count | control plane | - | MVP | |
| local-bytes | control plane | - | MVP | |
| backups | control plane | - | MVP | Name, size, time, revision, has-secrets |
| dataset-sizes | `zfs list` and `zfs send -nP` | - | MVP | Each volume in `backup-datasets`: container and mount, snapshot, its time and the stream's size in bytes, or why it cannot go in |

### Actions
| Action | What it does | Tier |
|---|---|---|
| run-now | Makes a backup, keeps it and pushes it to every enabled target | MVP |
| create | Makes a backup on the box only. Arguments: `passphrase`, `include-secrets`, `include-datasets` | MVP |
| list | Lists the backups on the box | MVP |
| download | Gives a backup as base64, up to 384 MiB (a bigger one is fetched from a target). Needs `backup-secrets` | MVP |
| upload | Puts a backup file, as base64, on the box, up to 384 MiB | MVP |
| delete | Removes a backup from the box | MVP |
| restore-preview | Loads a backup, from the box or a target, into the candidate and shows the diff (an empty `candidate` makes a new one, A-1883). Arguments: `file`, `passphrase`, `target`, `candidate`, `keep-node-specific` | MVP |
| restore-datasets | Puts the container volumes of a backup back, stopping and starting their containers for the swap only, and making a volume whose dataset is missing (A-2720). Arguments: `file`, `passphrase`, `target`. Needs `write` and `backup-secrets` | MVP |
| restore-personal | Puts back the users' preferences and TOTP enrolments. Needs `write`, and `backup-secrets` for a file that holds TOTP enrolments; an enrolment of another user needs the user's group to give nothing the actor's does not, and a token can't restore one. Answers `totp-users` and `recovery-codes` | MVP |

### Validation
- Error: `schedule`, `on-change` or `include-secrets` with no passphrase.
- Error: a backup, by hand or run, with no passphrase.
- Error: restore of a file with a newer config version than this image supports.
- **E-BAK-8:** `backup-datasets` names a mount of type tmpfs. `backup-datasets names the mount {name}, which is memory and has no dataset: name a mount of type dataset`
- Error: wrong passphrase, or a changed file. The tag fails, and nothing is loaded or stored.
- Error: the user lacks `backup-secrets` when asking for secrets, a download, or a restore of a file that has them.
- Warning: `schedule` or `on-change` with no enabled target, since a dead disk loses the backups with the configuration.
- **N-BAK-1:** `schedule` or `on-change` with `include-secrets=no`: scheduled backups hold no secrets, so a restore needs every secret entered again.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Binary system backup | common platform feature | A config document is diffable and portable. Disk images are outside this feature |
| Unencrypted backup | common platform option | Backups are always sealed, so a leaked file or a bucket's contents say nothing |
| An unsealed export with secrets | common platform option | Secrets only ever leave under a passphrase |
| Vendor cloud backup | common platform feature | No outside dependency |
| target-type | earlier design | The box's own copy is always kept, and the targets are rows of `/system/backup/target` |
| export-text | earlier design | It is `/export`, the one text export (A-141) |
| restore-discard | earlier design | The candidate's own discard does it |
| Pull of backups through the SFTP tree | A-129 | `Later`: with the SFTP tree itself |

## /system/backup/target

Where backups are pushed to: an SFTP server or S3-compatible storage (A-313). A target keeps its own number of this box's backups.

**Backend:** `internal/backup/remote`. SFTP is `github.com/pkg/sftp` over `golang.org/x/crypto/ssh`, with the host key pinned and no trust on first use, and each upload written to a `.part` file and renamed with the plain SFTP rename, which refuses to replace a file, after checking the name is free. S3 is a client of its own with Signature Version 4 written here and checked against the published test vectors, path-style by default, which every S3-compatible server takes. A put carries `If-None-Match: *`, so an object that is there is never replaced; a store that answers that with 501 has the key checked first instead (A-505). Both take the file as a stream: SFTP writes it into the `.part` file as it comes, and S3 sends one over 16 MiB as a multipart upload that is completed only if the name is free and aborted on any failure (A-2713). Neither follows a redirect, and neither uses a proxy from the environment: traffic goes where the routes say, from `src-address` if set (A-107).

**Keys.** `sftp-key` is made on the box when an SFTP target is added, an ed25519 key. Its public half is the field's fingerprint, to put in the server's `authorized_keys`. The private half is never shown, and goes in a backup only with secrets.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | letters, digits, - and _ | required | - | control plane | MVP | yes | |
| type | sftp, s3 | required | - | control plane | MVP | yes | |
| push | yes, no | yes | - | control plane | MVP | yes | Push backups to it. A target that is not pushed to is not contacted, and stays listed so it can be restored from. `disabled` takes the row out altogether |
| keep | int, 1-100000 | 30 | - | retention at the target | MVP | yes | Only this box's own files are removed, as for `local-keep`; a held retention raises `backup-prune-held:<target>` (A-1132) |
| timeout | duration, 5s to 1h | 1m | - | client timeouts | MVP | yes | Per request, and for a file's data the longest it may go without progress; a large file is not cut off by it (A-2713) |
| src-address | IP address, or an interface's name | route's preferred source | - | `net.Dialer.LocalAddr` | MVP | yes | An interface's address of the server's family |
| sftp-host | hostname or IP | none | - | Go SFTP client | MVP | yes | Required for sftp |
| sftp-port | int, 1-65535 | 22 | - | Go SFTP client | MVP | yes | |
| sftp-user | string | none | - | Go SFTP client | MVP | yes | Required for sftp |
| sftp-key | private key, write-only | made on the box | - | Go SSH client | MVP | yes | `auto` makes one, `none` clears it |
| sftp-password | string, write-only | none | password | Go SSH client | MVP | yes | Tried after the key |
| sftp-host-key | public key | none | - | Go SSH host key check | MVP | yes | Required for sftp, with no trust on first use |
| sftp-path | string | login directory | - | Go SFTP client | MVP | yes | Must exist |
| s3-endpoint | URL, https or http | none | - | S3 client | MVP | yes | Required for s3. http gets a notice |
| s3-region | string | us-east-1 | - | SigV4 scope | MVP | yes | |
| s3-bucket | string | none | - | S3 client | MVP | yes | Required for s3 |
| s3-prefix | string | empty | - | S3 client | MVP | yes | |
| s3-access-key | string | none | - | S3 client | MVP | yes | Required for s3 |
| s3-secret-key | string, write-only | none | - | S3 client | MVP | yes | Required for s3 |
| s3-path-style | yes, no | yes | - | S3 client | MVP | yes | No puts the bucket in the host name, which needs a name and not an address |
| s3-ca-certificate | PEM | system roots | - | `tls.Config.RootCAs` | MVP | yes | For a server with a private CA |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | control plane | - | MVP | never-run, ok, failed or off |
| last-run | control plane | - | MVP | |
| last-success | control plane | - | MVP | |
| last-error | control plane | - | MVP | |
| last-file | control plane | - | MVP | |
| last-size | control plane | - | MVP | |
| files | control plane | - | MVP | This box's backups there after the last push |
| pruned | control plane | - | MVP | Files the last push removed |

### Actions
| Action | What it does | Tier |
|---|---|---|
| test | Connects, lists, and writes, reads and removes a small file, `flintwall-test-<random>.tmp` | MVP |
| list | Lists the files at the target | MVP |
| run-now | Makes a backup and pushes it to this target alone. The box keeps no copy, unless the push fails: then the file stays under its name and the retries send it again, and it goes once its push works (A-3181) | MVP |

### Validation
- Error: an enabled target with no passphrase in `/system/backup`.
- Error: an sftp target without `sftp-host`, `sftp-user` or `sftp-host-key`, or with neither a key nor a password.
- Error: an s3 target without `s3-endpoint`, `s3-bucket`, `s3-access-key` or `s3-secret-key`, a prefix that starts with a slash, or `s3-path-style=no` with an address as the endpoint.
- **N-BAK-2:** an sftp target with a password and no key: a key is safer, and `sftp-key=auto` makes one.
- **N-BAK-3:** an s3 target whose `s3-endpoint` is plain http: the backup is sealed, but the requests and the bucket's listing are open to anyone on the path.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Trust on first use of an SFTP host key | common platform feature | A box that accepts any key can be talked into sending its backups elsewhere |
| Other protocols (FTP, WebDAV, SMB, cloud vendors' own) | common platform feature | SFTP and S3 cover the hosts and storage in use, and a plain-text protocol has no place here. `Later` on request |
| Client certificates for S3 | common platform feature | Requests are signed with the key pair |
| Proxy for S3 | environment | Traffic goes where the routes say |

## /tool/ping

Sends ICMP or ICMPv6 echo, and with `arp-ping` or `nd-ping` asks who has an address on a link. Needs the `tools` permission. Built in M7 (A-308, A-512, A-520).

**Backend:** `ping` from `iputils-ping`, not the BusyBox applet, `arping` from `iputils-arping` and `ndisc6` from `ndisc6`, all run by the core with an argv and no shell. `command` in the result shows the whole command line that ran, so it can be copied to a shell (A-116).

**It runs as from a shell** (A-520). In the CLI each line shows as ping prints it, and Ctrl-C stops the run, which then prints ping's own summary, as ping does on an interrupt. Over REST, `?stream=1` sends the lines as they come, and the run ends when the caller goes. A caller that names its run in the `X-Flintwall-Run` header stops it as Ctrl-C does with `POST /rest/stream/<name>/interrupt`, and gets the summary on the stream; only the same session can (A-4911). The web interface's Stop is that. `count=0` runs until stopped, which needs a caller watching, and is the default for one (A-4912). Every run also returns when it ends, with the lines parsed and the summary, and a run nobody is watching lasts an hour at most. `stop` ends the runs that are going, as Ctrl-C does to one.

**A command, not a table** (A-5500). In the CLI the path runs it: `/tool/ping 192.0.2.1`, `/tool/ping 2001:db8::1 count=4`, `/tool/ping address=host.example.net interface=eth1`. `address` can be given first without its name, or by name anywhere on the line, and `run` still names the action, as REST and scripts do. `/tool/ping` alone prints its usage and arguments (exit 2 in a script), and the verbs of a table (`print`, `get`, `set`, `monitor` and the rest) are not offered there: typed, they are answered with what it takes. `/ping` at the root is the same path. A REST read of `/rest/tool/ping` still gives the last run's status.

**Per-table probes.** The tool picks a reserved mark (one of four, bit 31 and two bits of slot), adds `ip rule add fwmark <m>/0xe0000000 lookup <table>` at a preference of its slot's own (900 to 903, a band for the tools alone) for the run, runs `ping -m <m>`, and removes the rule when it ends. For IPv4 a second rule, `to <target> iif lo`, lets the replies' source check use the table. A fifth run probing by a table is refused until one ends. A run the core did not outlive leaves its rules, and the next check removes every rule in the band that no run holds, so the box's own traffic to the target goes back to its ordinary route.

**Finding the path's MTU** (A-2400). With `discover-mtu` the tool sends a small do-not-fragment ping first. A target that doesn't answer it is down or filters echo, so the run stops there and says so, rather than reporting a tiny MTU. Then it tries the starting size (the interface's MTU, or `max-mtu`, or 1500, less 28 bytes of headers for IPv4 and 48 for IPv6): if that gets through, that is the answer. If not, it looks for the largest size that does, trying the size a router or this box's own route names in a refusal (Fragmentation Needed, Packet Too Big, "message too long") and the byte above it, and bisecting when none is named. A named MTU is a claim: it counts as found only when it got through and one byte more did not, and a number the other probes contradict is ignored and said. The answer is checked again at the end, and a path that drops a size that worked is reported as unsteady. `mtu-source` says how it was found: `full-size`, `router-hint`, `local` (this box's own route named the limit, from an interface or route MTU or a path MTU the kernel learned earlier and keeps for ten minutes, so the path beyond may carry more) or `probing`. A path that drops big packets and says nothing, such as a mobile network behind a 1500-byte interface, can only be found by probing, and then a filter on large ICMP looks the same, so the result carries a warning. The MTU is for this path to this target: another destination can take another route. A result under the protocol's own floor (576 for IPv4, 1280 for IPv6) says that something filters. IPv6 isn't automatic here: the kernel learns a path MTU from Packet Too Big on its own, but a diagnostic still has to send the probes to read it.

### Arguments
| Argument | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | IP address or hostname | required | address | positional | MVP | yes | Positional in the CLI: `/tool/ping 192.0.2.1` (A-5500) |
| count | int, 0-10000 | 0 (until stopped) for a caller watching, 4 for one waiting for the answer | count | `-c`, or none for 0 | MVP | yes | 0 runs until stopped, as a shell's ping does, and needs a caller watching: the CLI and the web interface are, so unset is continuous there and Ctrl-C or Stop ends it with ping's summary (A-4912). Watched by nobody, count times interval is an hour at most. ARP and neighbour pings take 1 or more, and 4 if unset |
| interval | duration, 2ms or more | 1s | interval | `-i` | MVP | yes | iputils allows under 2ms only to root, and Flintwall keeps that as the floor |
| size | int, bytes, 0-65507 | 56 | size | `-s` | MVP | yes | Data bytes |
| do-not-fragment | yes, no | no | do-not-fragment | `-M do` | MVP | yes | |
| discover-mtu | yes, no | no | - | a search over `ping -M do` (A-2400) | MVP | yes | Finds the path's MTU. A small ping first, to show the target answers at all, then do-not-fragment pings from the starting size down to the largest that gets a reply. It sets its own sizes and ends when it has an answer, so `size`, `count`, `pattern` and `deadline` are refused, and it takes `interface`, `src-address`, `table`, `ttl`, `dscp`, `interval` (between the tries at one size, 200ms if unset), `timeout` and `ipv6`. Each probe shows as it is made. See below |
| max-mtu | int, 100-65535 | the interface's MTU with `interface`, else 1500 | - | where the search starts | MVP | yes | Packet size with headers. Only with `discover-mtu`. Raise it to find a jumbo path |
| tries | int, 1-5 | 2 | - | `-c` for each size | MVP | yes | Only with `discover-mtu`. Pings at each size before it counts as not getting through, so one lost packet doesn't lower the answer |
| src-address | IP address, or `<interface>` or `<interface>@<pool>` (A-107) | route's preferred source | src-address | `-I <address>` | MVP | yes | An interface is read as that interface's address in the target's family. An `@<pool>` form that has no address now, or more than one, is an error |
| interface | interface name | none | interface | `-I <interface>` | MVP | yes | |
| ttl | int, 1-255 | 64 | ttl | `-t` | MVP | yes | |
| table | routing table name | main | - | `-m <mark>` with a temporary `ip rule` | MVP | yes | Requires CAP_NET_ADMIN or CAP_NET_RAW |
| ipv6 | yes, no | inferred | - | `-6`, or `-4` when no | MVP | yes | Needed when a name has both families |
| dscp | int, 0-63 | 0 | dscp | `-Q <dscp shifted left 2>` | MVP | yes | |
| timeout | duration, 1s to 1m | 10s | - | `-W` | MVP | yes | How long to wait for each reply. With `discover-mtu` and no `timeout`, a second or two from the slowest reply so far: a full-size packet takes longer than the small first ping, and too short a wait would lower the answer |
| deadline | duration, 1s to 1h | none | - | `-w` | MVP | yes | |
| pattern | up to 16 bytes hex | none | - | `-p` | MVP | yes | |
| use-dns | yes, no | no | - | absence of `-n` | MVP | yes | |
| arp-ping | yes, no | no | arp-ping | `arping` from `iputils-arping` | MVP | yes | Separate binary. Needs `interface` and an IPv4 address. `count` is `-c`, `interval` is `-i` in whole seconds, as arping refuses a part of one, `timeout` and `deadline` bound the run, `src-address` is `-s` |
| nd-ping | yes, no | no | nd-ping | `ndisc6` from `ndisc6` | MVP | yes | Separate binary. Needs `interface` and an IPv6 address. `count` is `-r`, `interval` is `-w`, `src-address` is `-s` |

### Status (read-only)
One line for each probe, in `lines`, and a summary beside them. The tool's own status is the last run's.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | the tool | - | MVP | How many pings are going |
| stopped | the tool | - | MVP | Whether the last run was ended by stop or Ctrl-C |
| command | the tool | - | MVP | The command line that ran |
| seq | stdout | seq | MVP | |
| host | stdout | host | MVP | |
| size | stdout | size | MVP | |
| ttl | stdout | ttl | MVP | |
| time | stdout | time | MVP | Milliseconds |
| status | stdout | status | MVP | ok, timeout, duplicate, or what a router said |
| sent | stdout | sent | MVP | |
| received | stdout | received | MVP | |
| packet-loss | stdout | packet-loss | MVP | |
| min-rtt, avg-rtt, max-rtt | stdout | min-rtt, avg-rtt, max-rtt | MVP | |
| error-from | stdout | - | MVP | The router that sent an error instead of a reply, such as "Destination unreachable" or an IPv6 Packet Too Big (A-512) |
| error-type | stdout | - | MVP | What it said: `host-unreachable`, `net-unreachable`, `fragmentation-needed`, `packet-too-big`, `ttl-exceeded` and so on |
| mtu | stdout | - | MVP | The next-hop MTU a Packet Too Big or Fragmentation Needed carried. What path MTU debugging needs |
| duplicate | stdout | - | MVP | Yes for a reply that has been seen already |
| mac | arping, ndisc6 | - | MVP | The link-layer address that answered |
| path-mtu | discover-mtu | - | MVP | The largest packet that got a reply, headers included |
| payload | discover-mtu | - | MVP | The largest data size that got a reply |
| mtu-source | discover-mtu | - | MVP | `full-size`, `router-hint`, `local` or `probing` |
| probes | discover-mtu | - | MVP | Sizes tried, the small first ping included |
| mtu-tried | discover-mtu | - | MVP | A line's packet size with headers, where `size` is its data bytes |
| step | discover-mtu | - | MVP | `preflight`, `full-size`, `check` or `confirm`, where a line is one of them |

With `discover-mtu` each line is a size tried: `size` (data bytes), `mtu-tried` (the packet, with headers), `status`, `host`, `time`, `step` (`preflight`, `full-size`, `check` or `confirm` where it is one), and `mtu` when a router or this box named one. A `status` of `local-too-big` is this box refusing to send the size, because its own route's MTU is smaller: current iputils says only "Message too large" and no number, so the limit is found by trying sizes, and the result's `mtu-source` is `local`.

### Actions
| Action | What it does | Tier |
|---|---|---|
| run | Starts a run, shows its lines as they come to a caller watching, and returns when it ends | MVP |
| stop | Stops the runs that are going, which return what they had, as Ctrl-C does to one | MVP |

### Validation
- Error: `discover-mtu` with `size`, `count`, `pattern`, `deadline`, `arp-ping` or `nd-ping`. `max-mtu` or `tries` without `discover-mtu`. A run nobody is watching is refused when the search could outlast the hour, at its `tries`, `interval` and `timeout`. Anything ping says on stderr other than that the size was too big, such as no route or a rule refusing the probe, ends the search with its words, since counting it as a size that failed would lower the answer with nothing said.
- Stopped (Ctrl-C, `stop` or the hour): returns the sizes tried so far with `stopped` and no MTU, and a size that was being probed is not counted.
- Error: `discover-mtu` and a target that doesn't answer a small ping, or a `max-mtu` with no room above the first ping.
- Warning: a `discover-mtu` result found by probing alone, one that ended under the protocol's floor, a router's number that was ignored, and a size that answered once and then didn't, which also drops the `router-hint` or `local` label, as nothing confirmed the answer.
- Error: `count=0` with no caller watching, or with `arp-ping` or `nd-ping`, whose programs have no such mode.
- Error: `arp-ping` with an `interval` that isn't whole seconds.
- Error: `src-address` and `interface` together. iputils has one `-I`. Combining them would need a route or a different backend (unverified whether a workaround exists).
- Error: `interface` and `table` together.
- Error: `size` above the protocol maximum.
- Error: `arp-ping` or `nd-ping` with `size`, `do-not-fragment`, `ttl`, `table`, `dscp`, `pattern` or `use-dns`, with no `interface`, or with an address of the other family. Both together is an error too.
- Warning: `do-not-fragment=yes` with `size` above the interface's MTU minus headers, when `interface` says which.
- Limit: eight runs at once over every tool, so a tool cannot be used as a flood source. Per user is not built, since an action doesn't carry the user (A-512).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Flood, `-f` | iputils | Dangerous, and `/tool/bandwidth-test` is the load tool |
| Preload, `-l` | iputils | Same reason |
| Timestamp options, `-T`, record route | iputils | Rarely useful, and often filtered |
| vrf | common platform property | `table` covers it, and no VRF path is in the agreed tree |

## /tool/traceroute

Path discovery. Needs the `tools` permission. Built in M7 (A-308, A-512, A-520).

**Backend:** none. It is written in Go in `internal/recon/tool`, sharing the health checks' probe setup (`SO_BINDTODEVICE`, `SO_MARK`, class and hop limit, `/routing/check`'s `control`), with raw ICMP sockets to read the routers' answers. ICMP echo, UDP and TCP SYN probes go with rising TTLs, on IPv4 and IPv6, and a hop is whoever sent the Time Exceeded that quotes the probe. Nothing is sent out to look an address up. Per-table runs use the same mechanism as `/tool/ping`. A caller watching sees each hop as it's found, as a shell's traceroute prints it, and with `repeat` the table after every round, and Ctrl-C stops it (A-520). A run returns when it ends, and `stop` ends one that is going.

**A command, not a table** (A-5500). In the CLI the path runs it: `/tool/traceroute 192.0.2.1`, `/tool/traceroute 2001:db8::1 protocol=udp`. `address` can be given first without its name, or by name anywhere on the line, and `run` still names the action, as REST and scripts do. `/tool/traceroute` alone prints its usage and arguments (exit 2 in a script), and the verbs of a table (`print`, `get`, `set`, `monitor` and the rest) are not offered there: typed, they are answered with what it takes. `/traceroute` at the root is the same path.

### Arguments
| Argument | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | IP address or hostname | required | address | positional | MVP | yes | Positional in the CLI: `/tool/traceroute 2001:db8::1` (A-5500) |
| protocol | icmp, udp, tcp | icmp | protocol | probe type | MVP | yes | |
| port | int, 1-65535 | 33434, or 443 for tcp | port | destination port | MVP | yes | Fixed port for tcp, base port for udp, one more for each probe |
| max-hops | int, 1-255 | 30 | max-hops | highest TTL | MVP | yes | |
| first-hop | int, 1-255 | 1 | - | lowest TTL | MVP | yes | |
| queries | int, 1-10 | 3 | count | probes per hop | MVP | yes | |
| timeout | duration, 100ms to 1m | 5s | timeout | wait for each probe | MVP | yes | |
| size | int, bytes, 28-65000 | 60 for IPv4, 80 for IPv6 | size | packet length, with the IP header | MVP | yes | At least the headers: 28 for ICMP and UDP over IPv4, 48 over IPv6, and 40 and 60 for TCP |
| do-not-fragment | yes, no | no | do-not-fragment | `IP_MTU_DISCOVER` do, or `IPV6_DONTFRAG` | MVP | yes | |
| discover-mtu | yes, no | no | - | path MTU discovery | Later | yes | Needs the ICMP Packet Too Big handling to drive the size down. `/tool/ping` with `do-not-fragment` shows the MTU a router names, which covers the need for now |
| src-address | IP address, or `<interface>` or `<interface>@<pool>` (A-107) | route's preferred source | src-address | bind | MVP | yes | |
| interface | interface name | none | interface | `SO_BINDTODEVICE` | MVP | yes | |
| table | routing table name | main | - | `SO_MARK` with a temporary `ip rule` | MVP | yes | |
| ipv6 | yes, no | inferred | - | family | MVP | yes | |
| dscp | int, 0-63 | 0 | dscp | `IP_TOS` or `IPV6_TCLASS` | MVP | yes | |
| use-dns | yes, no | no | use-dns | reverse lookups, through the box's own resolver | MVP | yes | Each hop's address is looked up once, as the hop is found, in the background, eight at a time, and a caller watching is sent the name as it comes (`{"name": {"hop", "address", "name"}}` beside an indented text line), so a slow resolver never holds the probes up. A name not found within 2 seconds is left out. The result waits for the lookups still out and carries every name found (A-4913) |
| source-port | int, 1-65535 | random | - | bind | MVP | yes | For udp and tcp |
| simultaneous | int, 1-64 | 16 | - | probes in flight | MVP | yes | |
| send-wait | duration, 0 to 10s | 0 | - | pause between probes | MVP | yes | |
| tcp-flags | list | syn | - | raw TCP flags | Later | yes | The kernel's connect sends a SYN and nothing else. Other flags need raw TCP packets |
| repeat | yes, no | no | - | rounds of probes | MVP | yes | After one pass to find the path, probes every hop each round, with rolling per-hop statistics |
| count | int, 0-3600 | 0 (until stopped) for a caller watching, 10 for one waiting for the answer | - | rounds | MVP | yes | With `repeat` only. 0 goes on until stopped, and needs a caller watching (A-4912) |
| interval | duration, 100ms to 1m | 1s | - | between rounds | MVP | yes | With `repeat` only |

### Status (read-only)
One line for each probe, or with `repeat` for each hop, in `lines`. The tool's own status is the last run's.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | the tool | - | MVP | How many traceroutes are going |
| stopped | the tool | - | MVP | Whether the last run was ended by stop or Ctrl-C |
| command | the tool | - | MVP | What ran |
| hop | the probe | - | MVP | |
| address | the probe | address | MVP | Who sent the answer. Empty for no answer |
| name | reverse lookup | - | MVP | With `use-dns` |
| time | the probe | last | MVP | Milliseconds, one value per probe |
| status | the probe, including `!H`, `!N`, `!X`, `!F`, `!P`, `!S` | status | MVP | `ok` for a router that said the TTL ran out, `reached`, `timeout`, `error` for a probe that could not be sent, or a refusal |
| error | the probe | - | MVP | Why a probe could not be sent (a source port in use, the box's own output policy, no route, a size over the route's MTU with do-not-fragment). A run in which no probe went out stops at the first hop with this as its error (A-4134) |
| loss, sent, avg, best, worst, std-dev | the rounds | loss, sent, avg, best, worst, std-dev | MVP | With `repeat` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| run | Starts a run, shows each hop, or each round's table, to a caller watching, and returns when it ends | MVP |
| stop | Stops the runs that are going, which return what they had, as Ctrl-C does to one | MVP |

### Validation
- Error: `repeat` with `count=0` and no caller watching.
- Error: `port` or `source-port` with `protocol=icmp`, since the meaning differs.
- Error: `interface` and `table` together.
- Error: `size` below the headers and the probe's own header.
- Error: `count` or `interval` without `repeat`.
- Error: `first-hop` above `max-hops`.
- Warning: the firewall output policy would drop the chosen protocol. Waits for a way to ask the firewall about the box's own output.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Source routing, `-g` | traceroute | Commonly filtered and a known abuse vector |
| Methods udplite, dccp, raw, tcpconn | traceroute | Specialist, and the three protocols cover the requirement |
| IPv6 flow label, `-l` | traceroute | Specialist |
| `--back` | traceroute | Specialist |
| vrf | common platform property | `table` covers it |

## /tool/capture

Packet capture, its text shown as it comes and its packets saved as a pcap. Needs the `capture` permission. Audited, with the whole command recorded. Built (A-1536, A-1571 to A-1573).

**Backend:** `tcpdump` from main, one for each run, as the capture user `flintcap` (uid and gid 989) with `CAP_NET_RAW` as its only capability, in a process group of its own and at nice 10. The core stops a run at its size limit, which it checks four times a second, because `-C` with `-W 1` would truncate the file and start again; the capture dataset's quota is the hard stop, and the core reads the dataset's free space with the size check and ends a run as `quota` below 64 KiB (A-1610), because tcpdump itself says nothing when a write fails. Without `save` the run is watched and nothing is kept.

**The filter is passed as one argv element after `--`**, so it can never be read as an option, and first compiled with `tcpdump -d` as the same user to reject bad syntax (E-CAPTURE-1, with tcpdump's own words).

**Raw syntax and helpers together.** `filter` takes any tcpdump expression, unchanged. The helper arguments each compile to tcpdump syntax, and everything given is joined with `and`, each part in brackets, with `vlan` first (a `vlan` term moves the offsets of what follows), so `dst-service=dns filter="host 192.0.2.5"` captures `((tcp and dst port 53) or (udp and dst port 53)) and (host 192.0.2.5)`. A prefix of either family compiles to `net`, a whole address to `host`, and `ip-protocol` to `ip proto N or ip6 proto N`, which matches IPv4 and IPv6 both (pcap-filter has no bare `proto`; `icmp` is IPv4 alone and `icmp6` IPv6 alone). A service whose protocol has no ports in tcpdump (`udplite`, `dccp`) matches the protocol alone, and an ICMP service matches `icmp` and `icmp6`. `command` in the status shows the whole tcpdump command line that ran, filter and all, so it can be copied to a shell (A-116).

**Output is tcpdump's own text.** With a caller watching, the lines stream through a bounded queue of 1,000; past it lines are skipped, a `skipped <n> lines` line is sent and `lines-skipped` counts them, and the pcap still has every packet. With `save`, `-w <file> --print` writes the pcap and prints the text from the one tcpdump. The text goes to the caller only: it is never in a status, the log, the audit, a backup or an export.

**Saved captures** are `<name>.pcap` and a `<name>.json` record beside it, on `zroot/data/capture` (A-1571): a quota of 1 GiB, no snapshots, owned by `flintcap`, mode 0700, in no backup, export, support bundle or sync. Every holder of `capture` may list, download and delete every capture, each audited with the maker named (A-1573). A capture is kept 24 hours and then deleted and audited as expired (A-1572). A run in progress leaves a record that says `core-restart`, so a capture the core did not outlive is listed with that reason.

### Arguments
| Argument | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name, or any | required | filter-interface | `-i` | MVP | yes | E-CAPTURE-2 when it is not there. Positional in the CLI: `/tool/capture eth1` (A-5500); `list`, `download`, `delete` and `stop` are its other commands, so an interface of one of those names is given as `interface=` |
| filter | BPF expression | empty | - | tcpdump filter expression | MVP | yes | Structured filter fields compile to this |
| direction | any, rx, tx | any | filter-direction | `-Q inout`, `-Q in`, `-Q out` | MVP | yes | |
| save | yes, no | yes | - | `-w <file> --print` | MVP | yes | A run nobody watches must save (E-CAPTURE-3) |
| file-name | string | `<interface>-<utc time>` | file-name | `-w` | MVP | yes | 1 to 64 of `A-Za-z0-9._-`, no leading dot, not taken (E-CAPTURE-4) |
| size-limit | size, 1M to the free quota | 100M | file-limit | the core stops the run | MVP | yes | Over the free quota is E-CAPTURE-5 |
| file-count | int | 1 | - | `-W` | Later | yes | A ring of files, which overwrites. For a fault that waits |
| rotate-seconds | seconds | none | - | `-G` | Later | yes | |
| count | int, 0 is unlimited | 0 | - | `-c` | MVP | yes | |
| duration | duration, 1s to 1h | 5m | - | control plane stop | MVP | yes | No unlimited run from the API |
| max-packet-size | int, 64 to 262144 | 262144 | max-packet-size | `-s` | MVP | yes | tcpdump's default snaplen |
| only-headers | yes, no | no | only-headers | `-s 192` | MVP | yes | 96 would cut IPv6: 14 + 4 + 40 + extension headers + 60 for TCP is past it |
| promiscuous | yes, no | yes | - | absence of `-p` | MVP | yes | |
| buffer-size | KiB | tcpdump default | - | `-B` | MVP | yes | |
| verbosity | int, 0 to 3 | 0 | - | `-v` to `-vvv` | MVP | yes | |
| link-header | yes, no | no | - | `-e` | MVP | yes | |
| payload | none, hex, hex-with-link, ascii | none | - | `-X`, `-XX`, `-A` | MVP | yes | |
| timestamp | default, absolute, delta, since-start, none | default | - | `-tttt`, `-ttt`, `-ttttt`, `-t` | MVP | yes | |
| use-dns | yes, no | no | - | no `-n` | MVP | yes | Each address seen sends a query from the box, which the capture then sees |
| quiet | yes, no | no | - | `-q` | MVP | yes | |
| exclude-own-session | yes, no | yes | - | `not (host <caller> and tcp port <service port>)` | MVP | yes | The API or SSH session asking, so a streamed capture of its interface does not capture its own output. Shown in `command`. A console or timer has none |
| src-address | list of IP addresses or prefixes | any | filter-src-ip-address | `src net`, `src host` | MVP | yes | Filter helper, either family |
| dst-address | list of IP addresses or prefixes | any | filter-dst-ip-address | `dst net`, `dst host` | MVP | yes | Filter helper |
| address | list of IP addresses or prefixes | any | filter-ip-address | `net`, `host` | MVP | yes | Filter helper |
| src-port | list of ports and ranges | any | filter-src-port | `src port`, `src portrange` | MVP | yes | Filter helper |
| dst-port | list of ports and ranges | any | filter-dst-port | `dst port`, `dst portrange` | MVP | yes | Filter helper |
| port | list of ports and ranges | any | filter-port | `port`, `portrange` | MVP | yes | Filter helper |
| src-service | list of `/firewall/service-list` names | any | - | each protocol and port, joined with `or` | MVP | yes | Filter helper. A dynamic service is read when the capture starts (A-116) |
| dst-service | list of `/firewall/service-list` names | any | - | the same, as the destination | MVP | yes | Filter helper |
| mac-address | MAC | any | filter-mac-address | `ether host` | MVP | yes | Filter helper |
| ip-protocol | name or number | any | filter-ip-protocol | `ip proto N or ip6 proto N` | MVP | yes | Filter helper. Both families, not `ip proto` alone |
| vlan | int, 1-4094 | any | filter-vlan | `vlan` | MVP | yes | Filter helper, compiled first |
| size | length or range | any | filter-size | `len` | MVP | yes | Filter helper |
| timestamp-precision | micro, nano | micro | - | `--time-stamp-precision` | Later | yes | |
| timestamp-type | name | host | - | `-j` | Later | yes | |
| zone | `/firewall/zone` name | none | - | `-i any` with `ifindex` terms | Later | yes | libpcap support unverified |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | control plane | running | MVP | How many captures are going |
| stopped | control plane | - | MVP | Whether the last run was ended by stop or Ctrl-C |
| command | control plane | - | MVP | The tcpdump command line as run, with the filter built from every helper and `filter`, so it can be reused in a shell |
| packets | tcpdump exit summary | - | MVP | |
| received-by-filter | tcpdump exit summary | - | MVP | |
| dropped-by-kernel | tcpdump exit summary | - | MVP | |
| dropped-by-interface | tcpdump exit summary | - | MVP | |
| bytes-written | filesystem | - | MVP | |
| file-name | control plane | - | MVP | |
| stopped-by | control plane | - | MVP | count, size, duration, stop, caller-gone, quota or error, with tcpdump's words for an error |
| lines-skipped | control plane | - | MVP | Lines a slow caller missed. The pcap has them |
| runs | control plane | - | MVP | Each run going: who, which interface, since when and how many bytes |

### Actions
| Action | What it does | Tier |
|---|---|---|
| run | Starts a capture and shows its text as it comes | MVP |
| stop | Stops the captures that are going, whoever's they are | MVP |
| list | The saved captures: name, size, who made it, start and end, interface, command and packets | MVP |
| download | Gives a saved capture as base64 in pieces of at most 4 MiB, with its sha256 at the end; streamed in 64 KiB chunks when the caller watches | MVP |
| delete | Deletes a saved capture | MVP |

### Validation
- **E-CAPTURE-1:** `filter` fails `tcpdump -d`, before anything runs. `E-CAPTURE-1: tcpdump refused the filter: {tcpdump's words}`
- **E-CAPTURE-2:** `interface` does not exist. `E-CAPTURE-2: there is no interface {interface}`
- **E-CAPTURE-3:** a run nobody watches with `save=no`, which has nowhere to go. `E-CAPTURE-3: a capture nobody watches has nowhere to go: set save=yes`
- **E-CAPTURE-4:** `file-name` is not 1 to 64 of `A-Za-z0-9._-` with no leading dot and no separator, or a capture of that name is there already. `E-CAPTURE-4: a capture called {name} is there already`
- **E-CAPTURE-5:** `size-limit` is over the capture dataset's free space, or the free space can't be read. `E-CAPTURE-5: size-limit {n} bytes is over the {free} free on the capture dataset`
- **E-CAPTURE-6:** a user already has a run going, or two are going in all. `E-CAPTURE-6: {user} already has a run of this tool going`
- **E-CAPTURE-7:** no capture dataset, no capture user, or no tcpdump, so nothing runs and nothing falls back to another dataset. `E-CAPTURE-7: there is no capture dataset on this box`
- A capture of the interface that carries your own session leaves that session out (`exclude-own-session`), and says so in `command`.
- A run is refused when its start can't be written to the audit log.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| streaming-enabled, streaming-server, filter-stream | common platform properties | Sending encapsulated captures to a remote host adds a traffic-copy path with no authentication. Stream over the API instead. |
| memory-limit, memory-scroll | common platform properties | Replaced by the stream and file modes |
| filter-cpu | common platform property | Not a useful filter here, and not in BPF |
| filter-operator-between-entries | common platform property | BPF expresses this directly |
| quick-rows, quick-show-frame | common platform properties | Replaced by the UI |
| output | the catalogue's first pass | Replaced by `save`: the text always streams to a watcher, and the pcap is what `save` keeps |
| captures (status) | the catalogue's first pass | A list of filters and users, which hold addresses, so it is the `list` action and needs `capture` |

## /tool/traffic

Live per-flow traffic on an interface. Needs the `capture` permission. Audited at start and stop. Built (A-1537).

**Backend:** a helper process, `flintwalld traffic`, run by the core as the capture user `flintcap` (uid and gid 989) with `CAP_NET_RAW` as its only capability and at nice 10. Its settings are one JSON line on stdin, and it sends one JSON table per interval on stdout; closing its stdin stops it. It reads an `AF_PACKET` `SOCK_DGRAM` socket on a `TPACKET_V3` ring (4 blocks of 1 MiB) with a filter that keeps the first 128 bytes of each packet: headers, never data. `SOCK_DGRAM` gives the network header on every link type (Ethernet, PPP, WireGuard), the protocol from the socket, the VLAN from the kernel's aux data, and the direction from the packet type. A hostile packet can break the helper, not the core: the run ends with `stopped-by=error`. The core checks every table before it shows it (addresses must be addresses, numbers in range, at most 10,000 flows, one table a line) and ends the run on one that fails.

**Parsed:** IPv4 (a fragment past the first has no ports and counts as a fragment), IPv6 with its extension-header chain inside the captured bytes (hop-by-hop, routing, destination options, fragment, AH; ESP ends it; at most 16 headers), one inner 802.1Q tag, TCP, UDP, SCTP and UDP-Lite ports, ICMP and ICMPv6 type and code, DSCP. Anything else is shown by its ethertype. A packet whose headers run past what was captured is counted as `malformed`.

**Not seen:** hardware offload carries traffic past the CPU, so a traffic run on such a port under-counts. A software flowtable's packets pass the packet socket on both sides: measured in the lab on both families, a TCP stream the kernel reports as offloaded (conntrack's OFFLOAD flag) was read at its rate on the way in and on the way out. `dropped-by-kernel` is read from the ring's own counter each interval: a traffic run that drops under-counts, and says so.

**The last table** of a run is of a full interval: a table for under 200 ms left at the duration is not sent (A-1611).

**What is kept.** Nothing is stored. A table goes to the caller watching, flows included. The status keeps the last run's totals, the remainder, the drop and malformed counts and why it ended, with no address, port or flow.

### Arguments
| Argument | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | required | interface | `AF_PACKET` bind | MVP | yes | Any interface, tunnels and PPP included (E-TRAFFIC-1). Positional in the CLI: `/tool/traffic eth1` (A-5500) |
| src-address | IP address or prefix of either family, `!` to negate | any | src-address | filter in the helper | MVP | yes | One field for both families; the prefix knows its family. An IPv4-mapped prefix (`::ffff:192.0.2.0/120`) is the IPv4 prefix it maps, and one shorter than /96 is refused, as it maps none. This replaces the catalogue's `src-address` and `src-address6` |
| dst-address | IP address or prefix of either family, `!` to negate | any | dst-address | filter in the helper | MVP | yes | Replaces `dst-address` and `dst-address6` |
| address | IP address or prefix of either family, `!` to negate | any | - | filter in the helper | MVP | yes | Matches either end |
| family | any, ipv4, ipv6 | any | - | filter in the helper | MVP | yes | |
| direction | any, rx, tx | any | - | the packet type | MVP | yes | |
| mac-protocol | name or number | any | mac-protocol | filter in the helper | MVP | yes | ip, ip6, arp, lldp, vlan, pppoe or a number |
| ip-protocol | name or number | any | ip-protocol | filter in the helper | MVP | yes | |
| port | int, 1-65535 | any | port | filter in the helper | MVP | yes | Either end |
| vlan-id | int, 0-4095 | any | vlan-id | filter in the helper | MVP | yes | |
| dscp | int, 0-63 | any | dscp | filter in the helper | MVP | yes | |
| group-by | list of src-address, dst-address, port, ip-protocol, mac-protocol, vlan-id, dscp | src-address, dst-address, port, ip-protocol | - | aggregation in the helper | MVP | yes | |
| max-flows | int, 10-10000 | 1000 | - | aggregation in the helper | MVP | yes | The lowest rates fold into `other`. The helper holds at most ten times this many flows in an interval, and counts the rest as folded |
| interval | duration, 1s-10s, whole seconds | 1s | - | how often a table is sent | MVP | yes | |
| duration | duration, 1s-1h | 5m | - | the helper's own end | MVP | yes | No unlimited run |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | control plane | - | MVP | How many traffic runs are going |
| stopped | control plane | - | MVP | Whether the last run was ended by stop or Ctrl-C |
| command | control plane | - | MVP | The settings that ran |
| total | helper | - | MVP | Every packet the filter let in, in bits and packets a second, over the last interval |
| other | helper | - | MVP | What the flows beyond max-flows came to |
| flows-folded | helper | - | MVP | How many flows that was |
| dropped-by-kernel | `PACKET_STATISTICS` | - | MVP | A traffic run that drops under-counts, so this is not Later |
| malformed | helper | - | MVP | Packets whose headers ran past what was captured |
| stopped-by | control plane | - | MVP | duration, stop, caller-gone or error |
| runs | control plane | - | MVP | Each run going: who, which interface, since when |

### Table (streamed, not kept)
| Column | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| src-address, dst-address, family | helper | src-address, dst-address | MVP | |
| src-port, dst-port | helper | src-port, dst-port | MVP | |
| ip-protocol, mac-protocol | helper | ip-protocol, mac-protocol | MVP | |
| vlan-id, dscp | helper | vlan-id, dscp | MVP | With the arguments |
| first-seen | helper | - | MVP | The first packet of the flow in this run, as far as the helper remembers it |
| tx, rx | helper | tx, rx | MVP | Bits per second |
| tx-packets, rx-packets | helper | tx-packets, rx-packets | MVP | Packets per second |
| total, other, flows-folded, flows-held | helper | - | MVP | What the top list leaves out, and how many flows the interval held |

### Actions
| Action | What it does | Tier |
|---|---|---|
| run | Starts a traffic run and sends a table every interval | MVP |
| stop | Stops the traffic runs that are going, whoever's they are | MVP |

### Validation
- **E-TRAFFIC-1:** `interface` does not exist. `E-TRAFFIC-1: there is no interface {interface}`
- **E-TRAFFIC-2:** address filters of different families (a source of one and a destination of the other), or one that the `family` contradicts, since no packet can match. `E-TRAFFIC-2: the address filters are of different families`
- **E-TRAFFIC-3:** a user already has a traffic run going, or two are going in all, since each costs CPU on a busy interface. `E-TRAFFIC-3: {user} already has a run of this tool going`
- **E-TRAFFIC-4:** no capture user, or no helper, so nothing runs with more than the capture user's rights. `E-TRAFFIC-4: there is no capture user on this box`
- A run is refused when its start can't be written to the audit log.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| src-address6, dst-address6 | the catalogue's first pass | `src-address` and `dst-address` take either family |
| cpu | common platform property | Per-CPU traffic is not visible usefully at this layer |
| freeze-frame-interval | common platform property | The UI can pause display |

## /tool/dns-lookup

Queries any DNS server directly and prints the answer as zone-file lines. Needs the `tools` permission. Built (A-1538, A-1574).

**Backend:** Go `github.com/miekg/dns` v1 in the control plane (vendored, A-1574) for udp, tcp and tls, and `net/http` for https (RFC 8484), so no extra package is needed. The answer is network text: every line is escaped for a terminal, at most 500 records show, and a line is cut at 2,048 bytes with the cut said. The socket is bound as `/tool/ping`'s is: `SO_BINDTODEVICE` for `interface`, the reserved marks and a temporary rule for `table`, and a bind for `src-address`.

**A command, not a table** (A-5500). In the CLI the path runs it: `/tool/dns-lookup example.com type=AAAA`, `/tool/dns-lookup 2001:db8::53` (a PTR question), `/tool/dns-lookup name=example.net server=192.0.2.53`. `name` can be given first without its name, or by name anywhere on the line, and `run` still names the action, as REST and scripts do. `/tool/dns-lookup` alone prints its usage and arguments (exit 2 in a script), and the verbs of a table (`print`, `get`, `set`, `monitor` and the rest) are not offered there: typed, they are answered with what it takes. `/dns-lookup` at the root is the same path.

### Arguments
| Argument | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | DNS name, or IP address for PTR | required | name | query name | MVP | yes | Positional in the CLI: `/tool/dns-lookup example.com` (A-5500) |
| type | any record type name, or `TYPE<n>` | A (PTR for an address) | type | query type | MVP | yes | A, AAAA, CNAME, PTR, TXT, MX, SRV, NS, SOA, DS, DNSKEY, RRSIG, NSEC, NSEC3, CDS, CDNSKEY, HTTPS, SVCB, CAA, NAPTR, TLSA, SSHFP, DNAME, ANY and the rest of the library's list |
| class | IN, CH | IN | - | query class | MVP | yes | CH asks `version.bind` or `id.server`: which instance of a server answered |
| server | IP address or hostname | local resolver | server | client target | MVP | yes | Default the box's own resolver on loopback |
| port | int | 53, 853 for tls, 443 for https | - | client target | MVP | yes | |
| protocol | udp, tcp, tls, https | udp | - | `dns.Client.Net`, `net/http` | MVP | yes | |
| url | https URL | `https://<server>/dns-query` | - | DoH endpoint | MVP | yes | With `protocol=https`, as `doh-upstream` takes. With no `server`, the request goes to the URL's host, and a host that is loopback, unspecified or one of the box's own addresses, on either family, or a name that resolves to one, is refused (E-LOOKUP-5): a request to this box would probe what listens on it. Give `server` to say that is meant. A name is resolved once, every address of it is checked, and the request goes to the address that was checked |
| tls-name | hostname | the server's name, when it is one | - | `tls.Config.ServerName` | MVP | yes | Needed with an address and `tls-verify=yes` (E-LOOKUP-2) |
| tls-verify | yes, no | yes | - | `tls.Config` verification | MVP | yes | Against the system trust, the resolver's own |
| recursion-desired | yes, no | yes | - | RD flag | MVP | yes | |
| dnssec | yes, no | no | - | DO bit | MVP | yes | Needs `edns` |
| checking-disabled | yes, no | no | - | CD flag | MVP | yes | Separates a bogus result from a broken upstream |
| timeout | duration, 1s-30s | 5s | - | `dns.Client.Timeout` | MVP | yes | |
| src-address | IP address, or `<interface>` or `<interface>@<pool>` (A-107) | route's preferred source | - | `net.Dialer.LocalAddr` | MVP | yes | |
| interface | interface name | none | - | `SO_BINDTODEVICE` | MVP | yes | Needed for an IPv6 link-local server (E-LOOKUP-3) |
| table | table name | main | - | `SO_MARK` with a temporary `ip rule` | MVP | yes | Not with `interface` (E-LOOKUP-4) |
| ipv6 | yes, no | by the server's address | - | family of a server name | MVP | yes | |
| edns-buffer-size | int, 512-4096 | 1232 | - | OPT record | MVP | yes | |
| edns | yes, no | yes | - | OPT record | MVP | yes | |
| nsid | yes, no | no | - | EDNS NSID option (RFC 5001) | MVP | yes | |
| tcp-fallback | yes, no | yes | - | a second question over TCP | MVP | yes | A truncated UDP answer is asked again; `truncated` says so |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| answer | response | - | MVP | One record a line |
| authority, additional | response | - | MVP | |
| rcode | response | - | MVP | |
| flags | response | - | MVP | Including AD |
| time | client | - | MVP | |
| server-used | client | - | MVP | The transport and the address |
| extended-error | response | - | MVP | RFC 8914 code and text: why a SERVFAIL happened |
| nsid | response | - | MVP | |
| size | response | - | MVP | Bytes of the answer |
| truncated | client | - | MVP | The UDP answer was cut and TCP was used |
| edns-udp-size | response | - | MVP | |
| tls | client | - | MVP | Version, certificate subject, verified or not checked |
| notice | client | - | MVP | A refusal, and where to look |
| running | the tool | - | MVP | How many lookups are going |
| stopped | the tool | - | MVP | Whether the last run was ended by stop or Ctrl-C |
| command | client | - | MVP | What was asked |
| answered-from | `/ip/dns/static`, lease registrar, forward or upstream | - | Later | Only for the local resolver |

### Actions
| Action | What it does | Tier |
|---|---|---|
| run | Runs one query | MVP |

### Validation
- **E-LOOKUP-1:** `name` is not a valid DNS name (a label over 63 bytes, over 254 in all, a space or a control character). `E-LOOKUP-1: {name} is not a valid DNS name`
- **E-LOOKUP-2:** `protocol=tls` or `https` with a server given by address, `tls-verify=yes` and no `tls-name`. `E-LOOKUP-2: tls-name is needed to check the certificate of a server given by address`
- **E-LOOKUP-3:** a link-local server with no `interface`. `E-LOOKUP-3: a link-local server needs interface`
- **E-LOOKUP-4:** `interface` and `table` together: the table decides the path. `E-LOOKUP-4: interface and table together`
- **E-LOOKUP-5:** `protocol=https` with a `url` and no `server`, and the URL's host is loopback, unspecified, one of the box's own addresses or a name that resolves to any of them. `E-LOOKUP-5: the url's host {host} is {address}, an address of this box: a request to it would probe what listens here. Give server= to say that is meant, such as server={address}`
- Notice, in the result: the server answered REFUSED, and if it is this box's resolver `/ip/dns/access` decides who may ask. An action has no commit warning, so this is the `notice` status field.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Zone transfer | DNS clients | Out of scope |
| client-subnet, cookie, trace from the root | DNS clients | Specialist. `Later` if asked |

## /tool/bandwidth-test

Throughput test. Needs the `tools` permission. Built in M7 as an iperf3 client (A-308, A-512, A-520). `/tool/bandwidth-server` is the other end.

**Backend:** `iperf3` from main, with `--json-stream` and `--forceflush`, so each second arrives as it ends and the results are structured. It works with any iperf3 peer. It runs as from a shell (A-520): a caller watching sees each second and the totals as iperf3 prints them, and Ctrl-C stops the test, which returns the seconds it had. A run returns when the test ends, with the seconds and the totals. `command` in the result shows the command line that ran.

**A command, not a table** (A-5500). In the CLI the path runs it: `/tool/bandwidth-test 192.0.2.1 duration=30s`. `address` can be given first without its name, or by name anywhere on the line, and `run` still names the action, as REST and scripts do. `/tool/bandwidth-test` alone prints its usage and arguments (exit 2 in a script), and the verbs of a table (`print`, `get`, `set`, `monitor` and the rest) are not offered there: typed, they are answered with what it takes.

### Arguments
| Argument | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | IP address or hostname | required for client | address | `-c` | MVP | yes | Positional in the CLI: `/tool/bandwidth-test 192.0.2.1` (A-5500) |
| port | int, 1-65535 | 5201 | - | `-p` | MVP | yes | |
| protocol | tcp, udp | tcp | protocol | `-u` for udp | MVP | yes | |
| direction | transmit, receive, both | transmit | direction | default, `-R`, `--bidir` | MVP | yes | |
| local-tx-speed | bits per second, 0 is unlimited | 0 for tcp, 1M for udp | local-tx-speed | `-b` | MVP | yes | iperf3's defaults |
| duration | duration, 1s to 1h | 10s | duration | `-t` | MVP | yes | |
| connection-count | int, 1-255 | 1 | connection-count | `-P` | MVP | yes | |
| size | bytes | iperf3 default | local-udp-tx-size | `-l` | MVP | yes | |
| src-address | IP address, or `<interface>` or `<interface>@<pool>` (A-107) | route's preferred source | - | `-B` | MVP | yes | |
| interface | interface name | none | - | `--bind-dev` | MVP | yes | |
| window | bytes | system default | - | `-w` | MVP | yes | TCP only |
| mss | bytes | system default | - | `-M` | MVP | yes | TCP only |
| omit-seconds | seconds | 0 | - | `-O` | MVP | yes | Skips TCP slow start |
| zero-copy | yes, no | no | - | `-Z` | MVP | yes | |
| ipv6 | yes, no | inferred | - | `-6`, or `-4` when no | MVP | yes | Needed when a name has both families |
| user | string | none | user | `--username` | Later | yes | iperf3's authentication needs the server's public key as a file, which has nowhere to be imported yet |
| password | write-only | none | password | iperf3 credential mechanism with `--rsa-public-key-path` | Later | yes | As `user` |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | the tool | - | MVP | How many bandwidth tests are going |
| stopped | the tool | - | MVP | Whether the last run was ended by stop or Ctrl-C |
| command | the tool | - | MVP | |
| status | iperf3's events | status | MVP | done, or stopped |
| tx-current, rx-current | iperf3 interval data | tx-current, rx-current | MVP | Bits a second in the last second. `intervals` has every second |
| tx-total-average, rx-total-average | iperf3 end summary | tx-total-average, rx-total-average | MVP | |
| lost-packets | iperf3 end summary, udp | lost-packets | MVP | |
| retransmits | iperf3 end summary, tcp | - | MVP | |
| local-cpu-load, remote-cpu-load | iperf3 end summary | local-cpu-load, remote-cpu-load | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| run | Starts a test, shows each second to a caller watching, and returns when it ends | MVP |
| stop | Stops the tests that are going, as Ctrl-C does to one | MVP |

### Validation
- Error: `src-address` and `interface` together.
- Error: `mss` or `window` with `protocol=udp`.
- **E-BANDWIDTH-1:** no account for iperf3 to run as, or one that is root or missing, so the test does not run as root. `E-BANDWIDTH-1: there is no unprivileged account for iperf3 on this box, so the bandwidth tools do not run as root`
- Error: `duration` above a fixed maximum of one hour.
- Warning: `protocol=udp` at a high rate, since this loads the network and the CPU of a router.
- Warning: a test run on the router's own CPU measures the router's limits, not only the path. Always given.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Native test protocol of other platforms | common platform feature | iperf3 is the open, widely available choice |
| mode, server | common platform property | The server is its own tool, `/tool/bandwidth-server`, as its arguments and lifetime differ (A-520) |
| allowed-zones | common platform property | `/tool/bandwidth-server`'s `source` limits who reaches it. A zone would open the port on interfaces that may not be up, and a server lasts one session |
| Always-on test server | common platform feature | An open test port is an attack surface. The server runs in the foreground of one session, and its port is open only while it runs (A-520) |
| random-data | common platform property | iperf3 sends random data by default (unverified) |
| remote-tx-speed, remote-udp-tx-size | common platform properties | iperf3's client settings apply to the whole test |

## /tool/bandwidth-server

An iperf3 server, for a throughput test from another box to this one. Needs the `tools` permission. Built in M7 (A-520).

**It runs as from a shell.** `/tool/bandwidth-server run` starts one `iperf3 -s` in the foreground of the CLI session, printing what iperf3 prints as it prints it, until Ctrl-C, or the session ending, stops it. It's never a background service, and there's one at a time. Over REST, `?stream=1` sends the output as it comes, and the server stops when the caller goes. The server holds a port open in the firewall, so it ends after `max-run` even when watched, which is an hour unless set (A-520), or at `stop`. `max-run=none` has no end but `stop` and the session ending, for long runs. A caller not watching holds it for `max-run` too, or until `stop`. The `iperf3` binary is in the image, so it also works from `/system/shell`, where nothing opens its port.

**A command, not a table** (A-5500). It takes no target, so `/tool/bandwidth-server run` starts it with its defaults and `/tool/bandwidth-server port=5202 source=192.0.2.0/24` with arguments. `/tool/bandwidth-server` alone prints its usage rather than open a port on a missing word, and the verbs of a table (`print`, `set`, `monitor` and the rest) are not offered there.

**Its port is open only while it runs.** The firewall compiles an empty chain `tool` into every ruleset, and `input` jumps to it right after loopback, ahead of the zones. Once iperf3 is listening, the tool puts one accept in that chain, for the port on TCP and UDP, from `source` when it's set, arriving on `zone`'s interfaces or on `in-interface` when either is set (A-520). With none of `source`, `zone` and `in-interface` it is open only on the interfaces of the enabled zones that are not WAN-role, read when the run starts, and the notice at the start names those zones (A-2062); a test from the WAN side names `zone=` on purpose, and a `source` alone leaves every interface open to that source. With no such interface the run is refused. The accept has a counter and the comment `tool:bandwidth-server`, and takes it out when the server stops, however it stops. The firewall never rewrites the chain once it's there, so a commit doesn't close a running server's port, and a rule left by a crash of the core is removed at the next check and logged. The start is in the audit log as it happens, with its port and source.

**Backend:** `iperf3 -s -p <port> --forceflush`, run by the core with an argv and no shell, as the bandwidth account (`--bandwidth-user`, `flintiperf` by default: uid and gid 987, no shell, no files, no capabilities; the capture user only on an image that lacks it, A-2378, and never a helper user whose output the firewall drops, such as the image's capture user: that is refused with E-BANDWIDTH-1, A-2378) with no capabilities, and `nft` for the chain. The test (`/tool/bandwidth-test`) runs iperf3 as that account too.

### Arguments
| Argument | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| port | int, 1-65535 | 5201 | - | `-p` | MVP | yes | Opened for TCP and UDP. A UDP port something else holds is refused, as is a TCP one, which iperf3 can't bind |
| source | address or prefix, either family | anyone | - | `ip saddr` or `ip6 saddr` on the accept | MVP | yes | An address is that one host. The other family isn't let in at all |
| zone | name of a firewall zone | every zone that is not WAN-role | `in-zone` on a firewall row | `iifname { <the zone's interfaces> }` on the accept | MVP | yes | IPv4 and IPv6 alike, as `iifname` is no family's. The interfaces are read from the running configuration when the run starts; a zone changed meanwhile changes nothing until the next run. Refused: an unknown or disabled zone, or one with no interfaces. Not with `in-interface` (A-520) |
| in-interface | interface name | none (see `zone`) | `in-interface` on a firewall row | `iifname { "<name>" }` on the accept | MVP | yes | By name, so it survives a PPP reconnect, and need not exist yet. IPv4 and IPv6 alike. Not with `zone` (A-520) |
| max-run | duration of 1m or more, or `none` | 1h | - | the run's own deadline | MVP | yes | How long the server runs at most; the port closes then. `none` has no end but `stop` and the caller going. The first line of the notice says what is open, to whom, where and until when (A-520) |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | the tool | - | MVP | How many bandwidth servers are going |
| stopped | the tool | - | MVP | Whether the last run was ended by stop or Ctrl-C |
| command | the tool | - | MVP | The command line that runs, or ran |
| status | the tool | - | MVP | running, stopped, or failed when iperf3 ended by itself |
| port | the tool | - | MVP | |
| source | the tool | - | MVP | Empty is anyone |
| zone | the tool | - | MVP | The zone whose interfaces the port is open on. Empty is the zones that are not WAN-role, or the one in `in-interface`, or every interface when `source` is the only limit |
| in-interface | the tool | - | MVP | The one interface the port is open on |
| max-run | the tool | - | MVP | How long the run lasts at most, or `none` |
| rule | the tool | - | MVP | The accept, as it went into the chain, while it runs |

### Actions
| Action | What it does | Tier |
|---|---|---|
| run | Runs the server until it's stopped, showing its output to a caller watching, with the port open while it runs | MVP |
| stop | Stops the server, which closes its port | MVP |

### Validation
- Error: a server is running already.
- Error: `zone` and `in-interface` together; a zone that is not there, is disabled or has no interfaces; `max-run` that is not a duration of a minute or more, or `none`.
- Error: the port is in use on UDP by something else, or iperf3 can't listen on it.
- Error: `port` under 1024, which the unprivileged iperf3 can't listen on.
- **E-BANDWIDTH-1:** no account for iperf3 to run as, or one that is root or missing, so the server is not started and no port is opened. `E-BANDWIDTH-1: there is no unprivileged account for iperf3 on this box, so the bandwidth tools do not run as root`
- Error: the firewall isn't loaded, or has no `tool` chain: the server isn't started, as its port can't be opened.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Always-on server, `-D` | iperf3 | A test port open all the time is an attack surface (A-520) |
| One test and exit, `-1` | iperf3 | Ctrl-C ends it as a shell does. A second test against the same run is useful |
| Bind address, `-B` | iperf3 | `source` decides who reaches it. Binding one address would need its own check that nothing else holds the port there |
| Authentication, `--rsa-private-key-path`, `--authorized-users-path` | iperf3 | The server's key and users have nowhere to be stored yet. Later, with `/tool/bandwidth-test`'s `user` |
| Several servers at once | iperf3 | One at a time keeps the chain to one visible rule |

## /system/master-key

The secret store's master key (D-14, A-500). Every secret, every certificate's key and the box CA's key are encrypted under it. It's sealed to the TPM when the box has one, and is otherwise a root-only key file. Nothing here ever shows the key.

**Backend:** `internal/masterkey`, with `github.com/google/go-tpm` on `/dev/tpmrm0`. Its files are in `/var/lib/flintwall/keys`, on a dataset excluded from backups:

- `master.key`: the key itself, 32 bytes, mode 0600, on a box with no TPM. It protects leaked backups, exports and history, not a stolen disk, and moves with the disks.
- `master.tpm`: the key sealed to the TPM, as a keyed-hash object under the TCG's reference ECC P-256 storage root key, made from the owner seed at each use and never kept in the TPM. It's `fixedTPM`, `fixedParent` and `noDA`, and goes to and from the TPM in a session salted to the storage root key, encrypted. A new blob is unsealed and compared before it replaces the old one. The file also holds the name the TPM gave its storage root key when the key was first sealed (A-2264, A-2346): every later seal and unseal checks the name the TPM gives now, before the key is used for anything, and a TPM that answers with another one is refused.
- `master.recovery`: the key encrypted under the recovery key, XChaCha20-Poly1305 with a key from argon2id. The recovery key itself is never stored.

**Which mode.** A new box seals a new key to its TPM if it has one, and makes a key file if not (`flintwalld --tpm=auto`, `--tpm-device`). A key file isn't moved into a TPM that appears later by itself: the `master-key-file-with-tpm` alarm says it is there and `seal-to-tpm` moves it (A-2347). The installer runs `flintwalld --init-master-key`, which prints the recovery key once (D-14). A box that seals its key without the installer has no recovery key, and the `master-key-no-recovery-key` alarm says so until `new-recovery-key` makes one (A-1332).

**Locked.** When the TPM won't unseal the key, as on new hardware, a cleared TPM, or a changed Secure Boot state under `tpm-policy=pcr7`, the box still comes up, with the key locked: the `master-key-locked` and `secrets` alarms name why, nothing can be read from or written to the secret store, and what needs a secret can't be applied, while everything else is. The login cache isn't rewritten, so logins go on working from the last one. `recover` with the recovery key unlocks it at once, with no restart, seals it to this TPM, or writes a key file on a box with none, and reconciles. A TPM that names its storage root key otherwise than the name kept beside the sealed key is refused in the same way, whether it is new hardware, a cleared TPM or something answering in the TPM's place on its bus: the key stays locked, the `master-key-tpm-changed` alarm stands beside `master-key-locked`, and only the recovery key goes on, which records the new TPM's name (A-2264). A recovery copy with no sealed key beside it is locked too, rather than replaced by a new key that would open nothing. A box with no key at all but secrets already stored (the key's dataset did not mount) is locked the same way, rather than given a new key that would lose them: `flintwalld --init-master-key` is the way to start over with a new key and give those secrets up: it moves every secret file of the stores to `given-up/<time>/<store>` under the root, kept for forensics (A-1743), so nothing on disk is a secret the new key can't open, and the `secrets` alarm then names each row and field of the running configuration whose secret is no longer in the store, to be entered again. The alarm ends when the last is replaced. The stores checked are `secrets`, `certs/keys` and `ha/keys` under the root.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| tpm-policy | none, pcr7 | none | - | the sealed object's `authPolicy`: empty, or `TPM2_PolicyPCR` on PCR 7 of the SHA-256 bank | MVP | yes | `none` means no update or revert can make the secrets unreadable (D-14). `pcr7` binds the key to the Secure Boot state too, after which a change to it needs the recovery key. A change reseals the key. A box with no TPM ignores it |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| mode | key directory | - | MVP | tpm or file |
| state | the keeper | - | MVP | unlocked or locked |
| locked-reason | the keeper | - | MVP | Why the TPM wouldn't unseal it |
| tpm-present | `/dev/tpmrm0` | - | MVP | |
| tpm-policy-actual | `master.tpm` | - | MVP | What the sealed key has, which drift compares with `tpm-policy` |
| tpm-identity | `master.tpm` | - | MVP | recorded: the TPM's storage root key name is kept and checked. unrecorded: sealed before it was kept, so the next start keeps it. changed: a TPM named it otherwise and was refused |
| recovery-key | `master.recovery` | - | MVP | Whether one exists |
| recovery-key-created | `master.recovery` | - | MVP | |
| recovery-key-id | `master.recovery` | - | MVP | A hash of the salt, so one recovery key can be told from the next |

### Actions

| Action | What it does | Tier |
|---|---|---|
| new-recovery-key | Makes a recovery key, retiring the old one, and shows it once: 32 letters and digits in groups of four. TPM only. Needs `backup-secrets` | MVP |
| seal-to-tpm | Moves a key kept in a file into the TPM of a box that has one now: the sealed key is checked before anything on disk changes, the sealed file is put in place, and the key file is removed. The sealed key has no recovery key until `new-recovery-key` makes one. Needs `backup-secrets` | MVP |
| recover | `recovery-key=...`: unlocks a locked key, checks it opens the secret store, and seals it to this TPM, or writes a key file on a box with none. Needs `backup-secrets` | MVP |

### Validation

- Error: `new-recovery-key` on a box with a key file, which moves with the disks (D-14), or with the key locked.
- Error: `seal-to-tpm` on a sealed key, a locked key, or a box whose TPM can't be opened. Nothing on disk changes.
- Error: a policy change (`tpm-policy`) while the TPM names its storage root key otherwise than the name kept: refused, nothing written, and the `master-key-tpm-changed` alarm is raised.
- Error: `recover` with the key unlocked, a wrong or retired recovery key, or a key that doesn't open the secret store. Nothing on disk changes.
- Alarm `master-key-no-recovery-key` (A-1332): the key is sealed to a TPM and no recovery key exists. It stands until `new-recovery-key` has made one, and clears at the next reconcile after that. Its detail says to run `new-recovery-key` and store the key it shows, once, away from the box (a password manager, or paper in a safe). If the key is already locked with no recovery key, the detail says that it cannot be unlocked here, because the TPM it was sealed to must come back or the secrets must be entered again. A box that keeps a key file never raises it: the file moves with the disks, so the file is the recovery path, and `new-recovery-key` is refused there.
- Alarm `master-key-locked`: the key is locked, with the reason; it clears when `recover` unlocks it.
- Alarm `master-key-tpm-changed` (A-2264): a TPM answered with a storage root key other than the one the key was sealed under, and was refused. It stands until the key is unlocked with `recover`, or the right TPM is back at the next start.
- Alarm `master-key-file-with-tpm` (A-2347): the key is a file though the box has a TPM that opens. It clears when `seal-to-tpm` has moved it.
- Alarm `master-key-exposed`: the key file, the sealed file or the recovery file can be read or written by someone other than root. The key is still used, so the box comes up; the alarm names the file. It clears when the mode is 0600 and the owner root (A-1495).
- Alarm `secrets` names every secret the key cannot open, with the rows that use it, never a value. Every secret is tried at start and after `recover`, so one damaged file is found then, not by the commit that first needs it (A-1495).
- Alarm `keep-auth` (the core's, error): the users and keys an activation's `keep-auth=yes` carried over from another version were not applied, so this version's own stand, with why and where the file was set aside; or they could not be written again after a commit for the version they are for (A-1882); or logins were held at start for the carry and the hold ran out, after 120 s, before it was decided, so logins went on meanwhile against this version's own users, or the hold could not be set or lifted (A-1940). It clears when a carry is applied.
- Alarm `integrity-unchecked` (the core's): the commit log or the audit log could not be read to check their chains, so they are no longer being checked. It clears when a check works (A-1495).
- Error: both `master.key` and `master.tpm` present. The daemon doesn't start, as which holds the key can't be guessed.

### Omitted

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| PCRs other than 7 | TPM2_PolicyPCR | Firmware and boot loader measurements change with every update, which would lock the secrets away after one (D-14) |
| A TPM authorisation value or PIN | TPM2 objects' `userAuth` | The box must boot unattended after a power cut (D-14). Native ZFS encryption with a passphrase is the opt-in for waiting at a prompt |
| Moving a key file into a TPM that appears later | - | `Later`. Restoring a backup onto a fresh install does it |

## /system/secret

Named secrets that settings refer to, such as a container's environment value or a registry password.

**How a field refers to one (A-1489).** A secret field takes `secret-name:<name>` (the CLI's `field=secret-name:N`, the API's `{"secret-name": "N"}`) instead of a value of its own. The configuration and its history hold the name, never a value. At apply the core turns the name into the `value` of the row called N in **the same revision**, so a rollback brings the matching value with it. Changing N's value changes every field that uses it: the commit preview lists them as affected by the secret, and each one's subsystem gets the new value as it would a direct edit. A password's field, which is stored hashed, never takes a name (E-SECRET-6). An inline secret on an object, such as a WireGuard key, is not a row here: it is a stored reference bound to its own field (E-SECRET-1).

**Backend:** the control plane's encrypted secret store. `value` is write-only: reads say only that it is set. `/export` with `show-secrets`, and a backup with secrets, carry it, by design, and nothing else does. Config, history, logs, the audit log, an export without secrets and every API reply hold the name, `(set)` or a reference, never the value.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | Store key | MVP | yes | Fields refer to it; it can't be removed while any does (E-SECRET-2) |
| value | secret, write-only, or auto | required | - | Encrypted at rest | MVP | yes | Config and history hold only the name. `auto` makes 32 random bytes as base64url and shows them once, on the reply to the write |
| usable-by | list of path prefixes | required | - | Control plane | MVP | yes | Fields under these prefixes may use it, such as `/container`; a field elsewhere is refused (E-SECRET-3). No default |
| comment | string | empty | - | Control plane | MVP | yes | |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| is-set | Store | - | MVP | |
| last-changed | Store | - | MVP | When the value was written |
| referenced-by | Control plane | - | MVP | Path, row and field of each user in the running configuration |
| readable | Store | - | MVP | Whether the master key opens it now |
| held-by-history | Control plane | - | MVP | Retained revisions that name an older value, which keeps it from collection |

### Validation

- **E-SECRET-1:** a stored secret's reference is taken only by the field it was written for: the value of that field on that path in the running configuration, a retained revision, or the writer's own candidates. Row copy, re-import of this box's export and undoing an edit stay inside that set. `a stored secret can be reused only by the field it was written for: give the value, or name a /system/secret` (A-1488).
- **E-SECRET-2:** a secret that fields still use is removed, or a field names one that is not there or has no value. `secret {name} is still used by {fields}: change those fields first`
- **E-SECRET-3:** a field is outside the secret's `usable-by`, or `usable-by` is empty. `secret {name} may not be used by fields of {path}: its usable-by does not cover it`
- **E-SECRET-4:** the named secret can't be read now (the master key is locked or the file is damaged), so it can't be used or checked. `secret {name} can't be read now, so it can't be used or checked`
- **E-SECRET-5:** the value fails the referring field's own check, such as a WireGuard key of the wrong length. The message never quotes the value. `secret {name} is not a valid value for {field}: {why}`
- **E-SECRET-6:** a hashed field, a password, is given a name. `a password is stored hashed, and never takes a named secret: give the password itself`
- **E-SECRET-7:** a value the routing daemon's configuration file cannot carry (a double quote, a control character or a line break) is given to a secret field of a routing area (BGP, OSPF, BFD, the daemon), named by one, or written to a named secret that one already uses. It is refused at that write, never at the commit that writes the file. `secret {name} is used by {field}, and its new value can't go there: holds {what}, which the routing daemon's configuration can't carry: choose another value`
- A secret that only old history refers to stays until that history is pruned, so rollback can't end up missing it.
- A secret field that names a secret is checked when the field or the secret changes, so a locked master key does not refuse an unrelated commit.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| rename | common platform feature | Later (A-1548): references are by name, so a rename is a remove and an add. |
| expiry, rotation reminder | common platform feature | Nothing on the box can rotate an outside credential; the owning service's own expiry is where that lives. |
| binary values | common platform feature | base64 at the application, as every consumer here takes text. |

## /system/shell

A root `bash` on the box, for debugging, with `tcpdump`, `ip`, `ss`, `tc`, `ethtool`, `wg`, `conntrack` and `nft` available. `exit` returns to the CLI. `/tool/capture` covers the same captures from the CLI and web UI, without a shell.

**`shell` means root on the box** (A-126). The CLI runs as the logged-in user with no privileges, and the shell's tools need root, so the core starts the shell itself, as root, on a terminal it relays to the CLI over the API socket. That's what lets the session be audited, listed in `/system/user/session` under the CLI session that started it, ended by `kill`, and ended when its owner's session ends, as the relay closes with it. A shell can stop the core, or change the kernel by hand: the kernel's rules stay when the core stops, and a hand-made change shows in `/system/drift`.

**Backend:** `bash` from Alpine `main`, about 1.8 MiB with its dependencies, started by the core on a pseudo-terminal, with `HOME` and `HISTFILE` under `/tmp`, so a secret pasted into a shell doesn't persist (A-139). The root filesystem is read-only, so the shell can't change the OS.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| idle-timeout | duration, or unlimited | 15m | - | `TMOUT` | MVP | yes | The shell's own, apart from the CLI's (A-137) |

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| active-sessions | session table | - | MVP | Who, from where, since when, and the CLI session it belongs to |

| Action | What it does | Tier |
|---|---|---|
| (run) | `/system/shell` opens an interactive shell. It needs a terminal | MVP |
| command | `/system/shell command="nft list ruleset"` runs one command as the shell would, with no terminal, and returns its output and exit status, so `ssh fw '/system/shell command=...'` works from a script. At most 4096 bytes. It runs for 10 minutes at most, in a process group of its own that is killed whole at the limit or when the request ends. Output past 4 MiB is dropped, and the result says `output-truncated` and `dropped-bytes` (A-1002) | MVP |
| record | `record=yes` writes the session's output to the audit store | Later |

- Needs the `shell` permission, which only the `full` group has by default.
- Each session's start, and a one-shot command's text, go in the audit log, synced, before the shell or command starts, with the user, source and CLI session (A-1000). The end follows as an entry of its own: the session's length, or the command's exit status. A start with no end means the core stopped while it ran. Commands typed in an interactive shell aren't recorded.
- **With the audit log unwritable** (full, failing, closed or needing repair) the shell or command **still runs**, so the operator can get in to free the space without the console (A-1003). It is made loud: the alarm `shell-unaudited` names who opened it, when, from which channel, source and CLI session, what it was (the command text) and the write error, and stays raised until the audit log holds the record; the same goes to the system log at once at error level; and a `shell.unaudited` record is held in memory and in `config/state/shell-unaudited.json`, written to the audit log with the shell's details as soon as the log is writable (on the next audit write, shell or subsystem take, or the next start, after a reboot too), when the file is removed and the alarm cleared. If the file can't be saved either, the alarm and log line say a reboot would lose it. Only "cannot write" is excused: an entry the core cannot encode, or any other audit error, still refuses the shell.
- With the core not answering, the CLI's rescue set offers the shell to users the login cache allows, started by the login program directly, as the core can't relay it (A-125). Its line in `rescue.log` is written and synced before it starts (A-1001). If that can't be done it **still starts** (A-1001): the terminal says in capitals that it is not recorded and why, an alert goes to the system log at once, and a record is appended to `rescue-unaudited.jsonl` in the login cache directory. The core writes it to the audit log as a `shell.unaudited` record when it next takes login records. No alarm is raised while the core is down; the audit record is the trace.

## /log

The place to look when something happened: **when did PPPoE drop, and did it come back?** Read-only, searchable, and the first item in the web UI's menu.

**Backend:** `flintwall-logd`, read through the core: every memory and disk action's lines, with a line in two of them given once. Through REST the log is read newest first, a page at a time (`limit`, and `after` with the `next` a page gave; `sort=-time`, the one order it has), back to the oldest line the box holds, and `since` and `until` narrow it; with no `limit` it is a first page of 1,000 that says there is more. The CLI's `print` shows the newest 1,000, oldest of them first. Each line is stored with its fields, not as text alone, so it can be filtered by object, event and topic. With the core stopped, the lines are still being written, and the disk action's files are JSON lines under `/var/log/flintwall` for the console's shell.

### Example

```text
[admin@fw] > /log print where topic=ppp,l2tp
12:01:03 ppp   warn  wan0  session-down  reason="LCP echo timeout" uptime=4d2h11m local=198.51.100.2
12:01:04 ppp   info  wan0  connecting    attempt=1
12:01:06 ppp   info  wan0  session-up    local=198.51.100.2 remote=198.51.100.1 ac=bng-example-01 mtu=1500 down-for=3s
14:22:10 l2tp  warn  lte0  session-down  reason="peer stopped tunnel" uptime=2h3m
14:22:11 l2tp  info  lte0  connecting    attempt=1
14:22:13 l2tp  info  lte0  session-up    local=198.51.100.9 peer=lns-example-01 mtu=1450 down-for=3s

[admin@fw] > /interface/pppoe-client/session print where client=wan0
 STARTED          ENDED            DURATION  DOWN-BEFORE  END-REASON        LOCAL
 03-11 09:50:12   current          1d2h11m   3s                             198.51.100.2
 28-10 08:12:01   03-11 09:50:09   6d1h38m   41s          LCP echo timeout  198.51.100.2
```

### Fields

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| time | Pipeline | time | MVP | |
| topic, severity | Pipeline | topics | MVP | |
| object | Pipeline | - | MVP | The interface, peer or rule concerned |
| event | Pipeline | - | MVP | A stable name, such as `session-down`, `link-down`, `handshake-stale`, `bgp-down`, `trigger-active` |
| message | Pipeline | message | MVP | |
| fields | Pipeline | - | MVP | Whatever the event carries, such as `reason`, `uptime`, `down-for` |
| program | Pipeline | - | MVP | A daemon's syslog tag, `kernel`, or `flintwalld` |
| pid | Pipeline | - | MVP | The process id the sender gave; left out when none |
| uid | Pipeline | - | MVP | The sender's real user number, from the socket's credentials; left out when unknown |
| source | Pipeline | - | MVP | Where it came in: `syslog`, `kernel`, `nflog`, `core` or `logd` |

### Commands

| Command | What it does | Tier |
|---|---|---|
| print [where ...] | Filter by time, topic, severity, object, event, program or text | MVP |
| print follow | Keep printing new lines | MVP |
| export | Save a selection as a file | MVP |

`print` is built at M7, through the view, which takes `topic`, `severity`, `object`, `event`, `program`, `text`, `since`, `until`, `action` and `limit`. logd can already follow, which `print follow` needs, and `export` lands in the SFTP tree's `/logs` (A-129): both wait for the CLI's streaming output and for that tree (A-438).

### Events recorded by default

| Topic | Events |
|---|---|
| ppp, l2tp | `connecting`, `session-up`, `session-down` with reason and duration, `auth-failed`, `no-concentrator`, `mtu-fallback` |
| dhcp-client | `lease-acquired`, `renew-failed`, `rebinding`, `lease-expired`, `lease-nak`, `address-changed`, `prefix-delegated`, `prefix-changed`, `prefix-expired`. See [services.md](services.md) |
| interface | `link-up`, `link-down`, with negotiated speed |
| wireguard | `handshake-ok` after being stale, `handshake-stale`, `endpoint-changed` |
| bgp, ospf | Session and neighbour state changes, with the reason |
| routing | `check-up`, `check-down`, default route changing interface |
| trigger | Activated, cleared, each action's result |
| commit, update, ha, auth | As in their own sections |

### Storing firewall and connection events

Search and grouping need fields rather than text, across days of data, on a small box. Events are stored in time-partitioned compressed files of structured records, with a small per-file index of times, zones, rules and addresses, so a search reads only the files that can match. Nothing here needs a database server. M0 measures this on the reference hardware, and an embedded database is the fallback if it's too slow (T-LOG-2).

### Where it's kept

`retention` and `session-history` are in `/system/logging/settings`. The topics above go to the disk action by default, so they survive a reboot, which an outage may well involve. High-volume topics such as `firewall` go to memory only, unless a rule says otherwise, so they can't push connection events out of the log.

Each object's window has a **Log** tab showing this view, filtered to that object.

## /system/user/preferences

One user's own UI state, such as views, menu state, density and theme. It's stored per user outside the commit model, so changing it has no effect on the firewall. See [06-webui.md](../06-webui.md).

Built at M6 as a personal object (A-183): each user reads and writes only their own row, at `/rest/system/user/preferences`, a write takes effect at once with no candidate, revision or export, and the audit log has each one. The CLI uses `history-size`, `width` and `height`, and `clear-history` clears its history file. `commit-mode` decides whether an interactive CLI session starts in auto-commit (D-05): it changes how a session commits, not what's committed, which still goes through the commit pipeline, so it stays a preference. The web UI's toggle uses it from M8. `color` and `unicode` are stored, and the CLI has no colour or block graphs yet for them to turn on. The web UI's fields are stored for M8. What the web UI saves by itself as the user works is not here but in [`/system/user/ui-state`](#systemuserui-state), so that saving it a hundred times a minute does not fill the audit log or rewrite everyone's preferences.


| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| density | compact, comfortable | compact | - | State dataset | MVP | yes | |
| theme | light, dark, system | system | - | State dataset | MVP | yes | |
| default-view | View name, or last | last | - | State dataset | MVP | yes | A view's name, at most 64 characters; a name no view has opens the last layout, and the web UI says so (A-4360) |
| language | en | en | - | State dataset | MVP | yes | The language of the web UI's own text. Only English is installed: the setting is where a translation is chosen, which the web UI's translation layer reads |
| views | list of named layouts of windows, each with position, size, filters and sort, and the workspace size it was saved at | none | - | State dataset | MVP | yes | One JSON entry a view, written by the web UI: its name, the workspace size, the windows as the layout keeps them (popped out and where included) and its lists' columns; at most 64 of 65,536 characters, names without case, `last` refused (A-4360, A-4361) |
| saved-searches | list of named log and connection searches | none | - | State dataset | MVP | yes | |
| history-size | int, 0-100000 | 1000 | - | State dataset | MVP | yes | CLI history lines kept, with secret values replaced by `(secret)` |
| width, height | int, or auto | auto | - | CLI | MVP | yes | Overrides what the terminal reports, for a serial line that reports nothing |
| color | auto, yes, no | auto | - | CLI | MVP | yes | `auto` is colour when `TERM` has it and `NO_COLOR` is unset |
| unicode | auto, yes, no | auto | - | CLI | MVP | yes | `auto` is block graphs on a UTF-8 terminal, ASCII otherwise |
| commit-mode | staged, auto | staged | - | State dataset | MVP | yes | How the user's interactive sessions start. `auto` commits each change that validates at once, through the normal pipeline, with the command as its message (D-05). `/commit auto=on` and `auto=off` change one session, and a change to this preference doesn't change sessions already open. A script always starts staged, whoever runs it, and turns auto on only with `/commit auto=on` (A-370) |

| Action | What it does | Tier |
|---|---|---|
| export-views, import-views | Copy views between users or boxes | Later |
| clear-history | Clears this user's CLI history | MVP |

### Status (read-only)
Nothing to show: a person's preferences are their own settings, and take effect at once.



## /system/user/ui-state

What the web UI remembers for one user: the layout they left open, expanded menus, pinned and recent windows, the columns and size of each kind of window, choices the windows remember, the dashboard and the named searches of the Firewall and Log windows. A personal object like preferences (each user reads and writes only their own, at `/rest/system/user/ui-state`, with no candidate), but **unaudited** (`unaudited` in the schema): a write is no audit entry, because the web UI saves as the user works. It is one file a user in `ui-state/` of the state dataset, named by the user's row id, so a renamed user keeps it and a new user of an old name starts empty. It is removed with its user, is in no backup and no export, and is not replicated to an HA peer. A user's state is at most 1 MiB (E-UISTATE-1). The core keeps what it is given and reads none of it. The menu state that preferences once held moved here at the first start of this version.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| layout | text, up to 262,144 characters | none | - | State dataset | MVP | yes | The layout last open, in the web UI's own format |
| menu-state | list of expanded paths, up to 256 | Top level | - | State dataset | MVP | yes | Saved automatically. Its empty entry is the top level: the menu is shown while it is there, and collapsed without it (A-4367). An entry `~closed:<group>` is one of the menu's own groups (pinned, recent, tools, settings) closed by the user; a group with none is open (A-4485) |
| favourites | list of windows, up to 64 | none | - | State dataset | MVP | yes | Pinned windows, each a window's kind, path, row and state as a JSON array of at most 256 characters (A-4366) |
| recent | list of windows, up to 32 | none | - | State dataset | MVP | yes | Newest first, one per place, as favourites' entries; an event's details are never recent (A-4366) |
| columns | list of `window=column,column`, up to 256 | none | - | State dataset | MVP | yes | The columns shown in each kind of window |
| dashboard | text, up to 65,536 characters | none | - | State dataset | MVP | yes | The dashboard's widgets and places, in the web UI's own format |
| searches | list of `window:name=search`, up to 128 | none | - | State dataset | MVP | yes | The Firewall and Log windows' named searches (A-4283) |
| window-sizes | list of `kind=WIDTHxHEIGHT`, up to 512 | none | - | State dataset | MVP | yes | The size each kind of window last had, so a new one of that kind opens at it, fitted to the workspace; a generated window's kind is its type and path (`list:/firewall/rule`). Reset window positions clears it; a saved layout or view keeps its own sizes (A-4540) |
| options | list of `choice=value`, up to 128 | none | - | State dataset | MVP | yes | Choices the windows remember for the user, such as the Firewall rules window's Show implicit rows (`rules.implicit=on`) (A-4541), and how each kind of window is shown, as `view.<kind>.<choice>=<json>` (`view.rules.flat=true`, `view.firewall.tab="conn"`), forgotten when a choice goes back to its default (A-4890), and the web UI's display time zone as `time-zone=browser` or `time-zone=<zone name>` (A-5301; no entry is the box's zone) |

## Codes with no section of their own

Codes the checks raise that no object section above describes, in order. Each says what it is about; the object or setting is in the message the operator sees.

| Code | Kind | What it says |
|---|---|---|
| E-BAK-1 | error | Scheduled and on-commit backups are sealed under the backup passphrase, so a passphrase must be set before they can be turned on. |
| E-BAK-2 | error | The setting include-secrets is on but no backup passphrase is set to seal the secrets under. |
| E-BAK-3 | error | A backup target is turned on but no passphrase is set in /system/backup, and backups are sealed under that passphrase. |
| E-BAK-4 | error | A backup target of this type is missing a setting that its type requires. |
| E-BAK-5 | error | An SFTP backup target has neither a key nor a password to log in with. |
| E-BAK-6 | error | An S3 backup target's prefix starts with a slash, which it must not. |
| E-BAK-7 | error | A bucket in the S3 host name needs the endpoint to be a DNS name, not an IP address; with an address, use path-style addressing. |
| E-KEY-1 | error | An RSA key is smaller than the minimum size the SSH service requires, so it would be refused at login. |
| E-KEY-2 | error | verify-required only applies to a security key (an sk- key type), and this key is not one. |
| E-KEY-3 | error | The allowed-from of an SSH key is outside the allowed-address of the user, so the key could never be used from there. |
| E-SSH-1 | error | The SSH service has password-auth=no and pubkey-auth=no, so nobody could log in. |
| E-SSH-2 | error | The setting per-source-netblock-size is outside 1 to 32 bits for IPv4 or 1 to 128 for IPv6. |
| E-SSH-3 | error | A key revocation list is given along with other revoked-keys items, but it must be the only item. |
| E-SSH-4 | error | The setting host-certificate certifies a host key whose type is not in host-key-types. |
| E-SSH-5 | error | The SSH service has password-auth=no but no enabled administrator has a key or a CA, so only the console could log in. |
| E-TRIG-CYCLE | error | A trigger's actions and conditions form a cycle, so it could keep setting itself off. |
| E-TRIG-EMPTY | error | A trigger has no condition or no action; it needs at least one of each. |
| E-TRIG-HTTP | error | A trigger action uses an http:// URL without allow-http=yes, which would send the body and any token unencrypted. |
| E-TRIG-MATCH | error | A trigger condition's match is inconsistent: it needs state or above, state cannot be mixed with above or below, and clear-above needs above. |
| E-TRIG-OBJECT | error | A trigger action's enable or disable object is not one of the paths a trigger may hold. |
| E-TRIG-OPPOSED | error | Two triggers hold the same object in opposite states, so they would fight over it. |
| E-TRIG-ROUTE | error | A trigger condition's dst-address and via-interface are used on something other than /ip/route or /ipv6/route, or a route condition lacks them or names a destination of the other family. |
| E-TRIG-WATCH | error | A trigger condition watches an object or field that does not exist or cannot be watched. |
| E-TRIG-WHEN | error | A trigger action's when is wrong for its kind: enable and disable are while-active, and every other action is on-activate or on-clear. |
| E-USER-1 | error | The user name is the name of a system account, which is reserved and cannot be used for a login user. |
| E-USER-2 | error | A user must name at least one allowed-address prefix, so that a login cannot come from anywhere by default. |
| E-USER-4 | error | The change would leave no enabled user in the full group, so no one could administer the box. |
| W-BAK-1 | warning | Backups are kept only on this box, so a dead disk loses them along with the configuration; add a target. |
| W-SSH-1 | warning | The setting kex-algorithms leaves out every post-quantum hybrid, such as mlkem768x25519-sha256. |
| W-SSH-2 | warning | The setting allowed-from lists a catch-all address, which does nothing beyond what the zone already allows. |
| W-TRIG-OPEN | warning | A trigger can open an object, such as a firewall rule or interface, when its conditions are true. |
| W-USER-1 | warning | The setting allowed-address includes a catch-all address, so this account can log in from anywhere. |
| E-BACKUP-1 | error | A backup file name was refused: it must use letters, digits, dots, dashes and underscores and end in the backup suffix. |
| E-BACKUP-2 | error | A backup was asked for, but no passphrase is set in /system/backup to seal it under. |
| E-BACKUP-4 | error | A backup was not started because the container volumes' estimated size is more than the free space in the backup directory. |
| E-BACKUP-5 | error | A backup push named a backup target that does not exist. |
| E-BACKUP-6 | error | A backup push named a backup target that is turned off; turn it on to push a backup there. |
| E-BACKUP-7 | error | The file named in a backup request is not a backup file on this box. |
| E-BACKUP-8 | error | A backup action's target argument names no backup target on this box. |
| E-BACKUP-9 | error | The setting backup-datasets names container volumes, but this box cannot read or write container volumes, so they cannot be backed up or restored. |
| E-CAPTURE-8 | error | No capture has the name asked for. |
| E-CERT-16 | error | The pkcs12 argument must be the PKCS#12 bundle encoded in base64. |
| E-CERT-17 | error | The PKCS#12 bundle could not be read, for example because it is damaged or its passphrase is wrong. |
| E-CERT-18 | error | The certificate given could not be read as a PEM certificate. |
| E-CERT-19 | error | The private key given could not be read, or its passphrase is wrong. |
| E-CERT-20 | error | The certificates given cannot be put in order into one chain ending at a leaf, so the import was refused. |
| E-CERT-21 | error | An import needs certificate (with private-key if it is to be served), or pkcs12. |
| E-CERT-22 | error | The key-type or key-size asked for a new certificate request is not valid. |
| E-CERT-23 | error | A subject-alt-name given for a new certificate request is not a valid name or address. |
| E-CERT-24 | error | The action import-signed is used on a row that is not a csr row, which is the only kind it applies to. |
| E-CERT-25 | error | The action needs a certificate, but the row has none yet. |
| E-CERT-26 | error | There is no private key on the row to export. |
| E-CERT-27 | error | There is no box certificate authority yet, so nothing can be issued or shown from it. |
| E-CERT-28 | error | The management certificate has not been made yet, so it cannot be used. |
| E-CERT-29 | error | A certificate from this source is renewed by importing a new one, not by the renew action. |
| E-CERT-30 | error | The revoke action applies only to an acme certificate. |
| E-CERT-31 | error | There is no certificate yet, so there is nothing to revoke. |
| E-CERT-32 | error | The certificate is not in the running config, so the action cannot act on it; commit it first. |
| E-CERT-33 | error | The running config has not been applied yet, so the certificate cannot be acted on. |
| E-CERT-34 | error | The ACME account the certificate uses is disabled, so it cannot order or renew. |
| E-CERT-35 | error | The ACME account the certificate uses has not been registered with the CA yet. |
| E-CERT-36 | error | The certificate's acme-dns-update server is disabled or no longer exists, so dns-01 cannot publish the challenge. |
| E-CLOCK-3 | error | The time given to the clock's set action could not be read as a date and time. |
| E-CLOCK-4 | error | This box has no hardware clock, so the hardware clock cannot be read or set. |
| E-HA-54 | error | Flushing the caches empties both connection caches, so a failover now would lose every connection; give confirm=yes to do it anyway. |
| E-HA-55 | error | The replicator is not running, either because high availability is off or because the core is still starting. |
| E-HA-56 | error | Run update-pair on the active box, which updates the standby first, fails over to it and updates itself last. |
| E-HA-57 | error | A high availability request was refused because of an argument or state it names, and the message says which one. |
| E-LOG-7 | error | The requested operation can only be done on one logging action at a time, and more than one was selected. |
| E-LOG-8 | error | The limit of a log read must be a whole number, and the value given is not. |
| E-MASTERKEY-1 | error | A master key request was refused because of an argument it names, and the message says which argument is wrong. |
| E-MASTERKEY-2 | error | A master key request was refused because of the state of the key store, and the message says what state blocks it. |
| E-NOTIFY-4 | error | The test notification names a destination that is not enabled in the running configuration. |
| E-NOTIFY-5 | error | A test notification was asked for but no destination is enabled in the running configuration to send it to. |
| E-SSH-7 | error | A change to the SSH service could not be applied because there is no way to reload sshd. |
| E-TOOL-1 | error | Two tool options that exclude each other were given together, such as src-address and interface for iperf3, or arp-ping and nd-ping. |
| E-TOOL-10 | error | A bandwidth server could not work out which zones the port would be open to because the running configuration is unavailable; give zone, in-interface or source. |
| E-TOOL-2 | error | A tool option was given for a protocol it does not apply to, such as mss or window on UDP, or url without protocol https. |
| E-TOOL-3 | error | A capture's duration is outside 1 second to 1 hour, or its size-limit or filter value is invalid. |
| E-TOOL-4 | error | A tool's host or URL cannot be resolved, or has no address of the requested IP family. |
| E-TOOL-5 | error | A tool was given a service name that does not exist, or a port that something else on the box already uses. |
| E-TOOL-6 | error | A tool's program is not installed on this box. |
| E-TOOL-7 | error | A tool run was refused because a limit was reached: one bandwidth server at a time, four table probes, or the most tool runs allowed; wait for one to finish. |
| E-TOOL-8 | error | A tool run could last longer than an unwatched run may, which is an hour at most; lower tries, interval, timeout or count, or give a count. |
| E-TOOL-9 | error | A bandwidth server was refused because the chosen service has no protocol or port, or the zone is disabled or has no interfaces. |
| E-TRIG-1 | error | A trigger action needs a trigger to be named, and none was given. |
| E-TRIG-2 | error | A trigger action was refused because the trigger engine is not running yet. |
| E-TRIG-3 | error | A trigger action names a trigger that is not loaded. |
| E-TRIG-4 | error | A trigger action names a one-shot action that the trigger does not have. |
| E-UPDATE-1 | error | An update action was refused because this daemon has no fw-update, so it cannot do this. |
| E-UPDATE-10 | error | An update action names a boot environment that does not exist. |
| E-UPDATE-11 | error | A boot environment cannot be removed or reused because it is the running or the default one. |
| E-UPDATE-12 | error | An update self-test or accept was given a wrong confirm: self-test reboots the box and needs confirm=yes, and accept takes only a driver. |
| E-UPDATE-13 | error | An update action's name is not a staged file's name, or the file is not staged. |
| E-UPDATE-14 | error | An update download's version is not a valid version such as 1.1.0. |
| E-UPDATE-15 | error | An update check or download was refused because the channel is none; set it to testing or stable, or stage a file and use file=. |
| E-UPDATE-2 | error | An update file argument is not a valid staged file name, such as one ending in .fwi, or the staged index with its signature. |
| E-UPDATE-3 | error | An update ack argument is not a list of known acknowledgement names such as no-watchdog, or has more than 16. |
| E-UPDATE-4 | error | An update file argument names a file that is not staged or is not a regular file. |
| E-UPDATE-5 | error | An update name argument uses characters other than letters, digits, dots, hyphen and underscore. |
| E-UPDATE-6 | error | An update id argument is not a key id of 16 hex digits. |
| E-UPDATE-7 | error | An update at time is not a valid time or duration, is not in the future, or is more than 30 days away. |
| E-UPDATE-8 | error | An update's check, prepare and at options conflict: check=yes cannot be given with prepare=yes or at, and check=yes needs a staged file. |
| E-UPDATE-9 | error | An update boot environment name is not a valid name such as fw-1.1.0. |
| E-USER-10 | error | The unlock action needs to be told which user to unlock. |
| E-USER-11 | error | The request was refused for an argument or state the message names, such as an SSH key line that cannot be read or an import with no keys. |
| E-WEB-11 | error | The web process is not running, so the action cannot be carried out; enable the web or api service first. |
