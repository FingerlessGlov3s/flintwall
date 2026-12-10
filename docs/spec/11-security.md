# Security

A firewall is the box attackers most want to control, and a public project gets scrutinised. This is the threat model and the design rules that follow from it.

## Threat model

| Threat | Main defence |
|---|---|
| Attacker on the internet, reaching the WAN | Default deny, no services on the WAN by default, small and memory-safe parsers |
| Attacker in a less trusted zone, such as IoT or Guest | Default deny to `self`, management granted per zone, service access lists |
| Bug in the web interface | Web process unprivileged, with no capabilities and `no_new_privs`. It holds the TLS private key, and every password, session cookie, CSRF token and bearer token passes through its memory; it keeps no stored secret of the box. It is held down in itself before it reads a byte from the network: seccomp (no exec, fork or kill, Unix sockets only, and one raw routing-netlink socket to name a link-local client's interface), Landlock (its own directory read-only, no TCP at all) and not dumpable (A-3500, A-3514). A process that cannot be held down does not run, and the `web-sandbox` alarm says so |
| Malicious or buggy addon | Sandboxed process with scoped token. Signature and capability approval. Its reads held to its scopes on every route, and its secrets to those it was issued (A-793 to A-800) |
| Stolen disk or leaked backup | Secrets encrypted at rest, backups encrypted |
| Compromised update channel | Signed images, verified before anything else. Rollback available |
| Admin mistake | Safe mode, confirm, lint, preview, audit log |
| Compromised admin session | TOTP, per-user source limits, session list, audit log sent off-box |

**Out of scope for now:** a physical attacker with time at the console, a compromised build pipeline beyond what reproducible builds can detect, and malicious kernel modules from a hostile root user.

## Attack surface budget

These are budgets: going over needs a written reason.

| Item | Budget |
|---|---|
| Listening on the WAN by default | 0 ports |
| Base image packages | Listed in [08-os-platform.md](08-os-platform.md) |
| Daemons running on a minimal config | Only those the config needs. No DHCP config, no Kea process |
| Setuid binaries | 0 in normal operation, or documented, with pppd reviewed |
| Interpreters | No Python, Perl, or Node. BusyBox `ash` for boot and rescue, and `bash` for an operator's debugging shell, behind the `shell` permission. Nothing Flintwall ships is written in either, beyond early boot |
| Compilers and package tools on the box | None |

## Management plane

- Management is off for every zone unless granted (R-27). The installer grants the chosen port's zone.
- Each service, such as SSH, web or API, binds to explicit zones or aliases.
- Plain HTTP is off, and a redirect is opt-in.
- TLS 1.2+ only. The box has a CA of its own, made at the first boot and shown with its fingerprint, which issues the management certificate for the box's names and addresses, made again when they change (A-322). Its name constraints permit only the box's own names and its management addresses' blocks, so a browser that trusts it trusts nothing else it could sign, and its key never leaves the core: no config, export or backup holds it (A-470). ACME (A-312) and imported certificates replace it where wanted.
- **Certificate keys are secrets.** A key is in the secret store under the master key, never in config, history, logs or replies, and leaves the box only through `export` with a passphrase and `backup-secrets` (A-474). A daemon that needs a key in a file gets it on a tmpfs, readable by its own user only (A-475).
- **No default password.** The installer asks, or sets from an answer file. There's no factory credential.
- CSP blocks everything but same-origin. No external fonts, scripts or trackers, and no telemetry.
- Sessions: secure cookies, CSRF tokens, idle timeout, kill from the session list.

## Auth

- Passwords: Argon2id.
- TOTP optional per user in v1, passkeys later (D-13).
- Per-user allowed source addresses.
- Failed-login lockout per user and source, with an IPv6 source counted by its /64, so a host with a /64 can't try from a fresh address each time (A-142). Lockouts never apply on the local console.
- Groups grant `read` and `write` per path prefix, and these permissions box-wide: `commit`, `rollback`, `safe-mode`, `shell`, `tools`, `capture`, `reboot`, `user-admin`, `backup-secrets` and `login-channels`, as [/system/user/group](settings/system.md#systemusergroup) lists them. `addon` and `update` join them with addons and updates, at M9 and M10. `dns-raw` is the permission to set the resolver's custom text, which is root-level, and a token never holds it (A-2060, A-2080). Writing a secret is a `write` on its path, as secrets are write-only (A-138). A group's path rules hold on every route, not only an object's: export, a revision's diff and the audit log show only the paths it reads, a backup or an export with secrets needs every path, and an action needs the path rule as a GET or a write does (A-794). A commit's, dry run's and rollback's report leaves out the rows of paths it can't read and says how many (A-2894); an actor that may read every path, as a token whose group and scope both read `/` may, gets the report whole, a failed step's reason included, and one that may not is told where that reason is read, in the same words in the revision's history and the audit log's entry for the failure, which hold it from that reader too and keep the full text on the box (A-5736, A-5717). An import or a restore is held to what a direct edit of each row it changes asks: the write rule, a secret reference's binding to its field, immutability; a commit asks the write rule again with the rights its actor has then; and an import's `secrets` block needs `backup-secrets` (A-2890 to A-2893, A-2896).
- **`shell` is root on the box** (A-126). `/system/shell` can stop the core or change the kernel by hand. The kernel's rules stay when the core stops, and a hand-made change shows as drift, so fail closed still holds: that's the shell's limit, not a gap. `--no-firewall` stays out of the shipped build (A-89), and M6 adds no path to it.
- Login doesn't need the core (A-125). The core writes a login cache after each commit that changes users, and sshd's helpers and the console's login program read it.
- API tokens are scoped by path, can expire, and are stored hashed.
- SSH: passwords are allowed by default, so the first login needs no key (D-77). Add a key, then set `password-auth=no`. A warning recommends this until it's done.
- Root has no SSH login on the shipped image. `/system/service/ssh` `root-login=key` lets root in by the keys in `/system/user/root-key`, each from its own `allowed-from`, and never by password, for tests and scripts (A-300). Turning it on needs a confirm, a standing alarm says it's on, and each root login is in the audit log, recorded before the session starts, or refused (A-413).

## Secrets

Policy is in [03-config-and-commit.md](03-config-and-commit.md). Protection at rest (D-14):

| Case | Master key | Protects against |
|---|---|---|
| TPM 2.0 present | Sealed to the TPM, with no boot-path measurements by default, or PCR 7 only, so no update or revert can make secrets unreadable (D-14). A recovery key, shown once at install, recovers it on new hardware (A-500) | Stolen disk |
| No TPM | Root-only key file on a dataset excluded from backups | Leaked backups, config exports, history. **Not** a stolen disk |

When the TPM won't unseal the key, as on new hardware, the box still comes up, with the key locked and an alarm, until `recover` with the recovery key: nothing is decrypted or written meanwhile. See [/system/master-key](settings/system.md#systemmaster-key).

The box must boot unattended after a power cut, which rules out a passphrase by default. Installs that accept waiting at a prompt can opt into native ZFS encryption with a passphrase.

Backup archives are always encrypted under a passphrase supplied at creation. A master key is never in a backup. So on restore to new hardware, the secrets are re-encrypted under the new box's key.

Core dumps are disabled for processes that handle secrets. Secret values are held in memory only as long as needed, and logged never.

## Process hardening

| Process | Protection |
|---|---|
| `flintwalld` | Root, with a reduced capability set, seccomp filter, read-only root |
| `flintwall-web` | Built: its own uid, no capabilities, no supplementary groups, `no_new_privs`, ended with the core. seccomp, Landlock and not dumpable, applied before it reads the network (A-3500, A-3514); it exits with a status the core turns into the `web-sandbox` alarm if they cannot be. No private mount namespace: Landlock's read-only allowlist covers what one would hide |
| Addons | Unprivileged, no capabilities, private mount namespace, seccomp, Landlock |
| `flintwall-logd` | Built: starts as root to bind its sockets, the parent runs as `flintlog` with `CAP_NET_ADMIN` alone, and the worker, which parses every message, with no capabilities, `no_new_privs`, an address space limit, Landlock (its state and log directories, and to read only the zone, resolver, CA and two kernel files) and a system call filter, applied before any thread and any read (A-434, A-3044, A-4160). One it cannot apply ends the worker, said, and the parent starts it again |
| `flintwall-connlog` | Built: `flintconn`, no capabilities, `no_new_privs`, an address space limit and a system call filter with no `open` of any kind, so no Landlock (A-765, A-4160) |
| Daemons | Own users where supported. Chroot or namespace where the daemon supports it |
| pppd | Needs privileges for its kernel access. Runs only with config generated by the core, and is reviewed for its known CVE history |

Go's memory safety covers the code we write. C daemons are the remaining risk, which is why each is chosen for track record, runs only when needed, and is limited to the parts used: Kea with only the hook libraries its config names, for example.

## OS hardening

- Read-only root, verified by signature at update time.
- `kernel.modules_disabled=1` after loading the allowlist and the watchdog driver.
- `module.sig_enforce=1`, as Alpine signs every module including ZFS.
- Sysctls: `kptr_restrict`, `dmesg_restrict`, `unprivileged_bpf_disabled=1`, `unprivileged_userns_clone` restricted where available, `yama.ptrace_scope`, `kexec_load_disabled` after boot.
- BPF JIT hardening.
- `rp_filter` loose by default, because asymmetric routing is normal on a router, and strict per interface where it fits. See [settings/routing.md](settings/routing.md).
- `tcp_syncookies` on. Source routing and redirects off.
- `/tmp`, `/run` as `tmpfs` with `noexec,nosuid,nodev`.
- Secure Boot is treated as a later goal. See [08-os-platform.md](08-os-platform.md).

## Supply chain (open source)

- Signed images and addons. Signing keys are kept offline or in hardware, separate from CI, and rotation is designed in.
- Reproducible image builds from a pinned Alpine package snapshot, so anyone can check a release.
- SBOM per release: all Alpine packages and Go modules with versions.
- `govulncheck` and Alpine's security database checked in CI, nightly, against the latest release.
- Dependencies vendored and reviewed. Few and boring is the goal.
- Security policy: private reporting, a disclosure window, and advisories published with fixed versions.

## Remote alias data

Feeds and databases are untrusted data from the internet. They're fetched and parsed by an unprivileged process, with limits on size, shrinkage and how broad a prefix can be, and the core only reads the checked result. See [04-firewall.md](04-firewall.md).

## Update security

Covered in [09-updates.md](09-updates.md). In short: signature check before parsing anything, version never goes backwards without an explicit request, and a failed boot reverts automatically.

## Privacy

Connection history records who talked to whom, so it has a limited retention by default, can be turned off, and is excluded from support bundles. No telemetry, no phone-home, no account. An update check contacts the configured update server only, can be disabled, and sends no identifying data beyond what any HTTP request does. Updates can be applied offline from a file.

## Container component

Off by default and absent from the base image. If installed, it adds risk the operator has chosen. Containers run with every capability dropped, their own user namespace by default (A-401), a seccomp profile that's always sent, and masked and read-only kernel paths. Their network traffic goes through zones, and each container's host end drops sources that aren't its own (A-404). With `userns=none`, a container's uids are the host's. See [settings/containers.md](settings/containers.md).

## Security review gates

Before 1.0, an independent review should cover: the commit and safe-mode logic, the firewall compiler, the secrets store, the addon sandbox, the update chain and the web front end. Findings go in the public record once fixed.
