# Services settings

Settings for DHCP servers and relays, DNS, router advertisements, NTP, SNMP, LLDP and Wake-on-LAN. The format, columns and tiers are defined in [README.md](README.md).

The reference deployment: 6 DHCP servers, about 75 static leases (some populating aliases), about 65 DNS static records and conditional forwards, GUA and ULA on the same VLAN with RDNSS, and SNMPv3 from a single source. Everything it needs is `MVP`.

## Evidence

Checked on 2026-11-04. Package placement comes from pkgs.alpinelinux.org, branches v3.23 and v3.24. Versions and build flags come from the Alpine `3.24-stable` APKBUILDs.

| Purpose | Alpine package | Repo | Version | Primary source read |
|---|---|---|---|---|
| DHCP server, both families | `kea-dhcp4`, `kea-dhcp6`, `kea-common` and the hooks in 08-os-platform | main | 3.0.3 | Kea Administrator Reference Manual for 3.0.3, and `kea-dhcp4 -t` and `kea-dhcp6 -t` on the shipped binaries for every config the compiler writes (A-301) |
| DNS | `unbound` | main | 1.25.2 | unbound.conf(5), unbound-control(8), latest upstream docs |
| Router advertisements | `radvd` | main | 2.21 | radvd.conf(5), radvd(8), 2.21 |
| NTP | `chrony-nts` | main | 4.8 | chrony.conf(5), chronyc(1), upstream 4.8 docs, read 2026-11-06 for the M7 audit, and the shipped binary measured on 2026-11-06 |
| SNMP | `net-snmp` | main | 5.9.5.2 | snmpd.conf(5), upstream master |
| DHCPv4 and DHCPv6 client | `dhcpcd` | main | 10.5.2 | dhcpcd.conf(5), dhcpcd-run-hooks(8), dhcpcd-definitions.conf, upstream master |
| LLDP daemon, not used | `lldpd` | community | not checked | none; a small Go implementation is used instead |

**The Alpine `chrony` package has no NTS.** Its APKBUILD builds `chrony` with `--disable-nts --disable-sechash` and ships NTS in the `chrony-nts` subpackage, which provides `chrony`. Flintwall installs `chrony-nts`.

Documentation versions differ from packaged versions for unbound and net-snmp (latest or master docs). chrony's were brought to 4.8 for M7. Option names here must be re-checked against the shipped man pages when the image is built.

Kea's behaviour that the manual leaves open was measured on 3.0.3 in the lab, as the decisions record: it takes a hook script, a log file, a socket and its leases only in directories its environment names; its syslog output looks the host's name up in DNS as it starts; its expressions have no comparison but equality.

## Shared rules

- **References expand at commit.** A setting that names a firewall zone or a DHCP network expands to prefixes when the configuration is rendered, and again whenever the zone's or network's addresses change. The daemons see only prefixes.
- **Nothing is derived.** Creating a VLAN, a zone or a DHCP network never grants access to DNS, NTP or SNMP. An entry must name it.
- **Secrets are write-only.** The API returns `is-set` for every secret. See [system.md](system.md).
- **Absent interfaces are normal.** Configuration referring to a missing interface stays valid. The object reports a waiting state and starts when the interface appears.
- **Events.** The event names in this file go on the addon event bus that routing.md refers to. The bus itself is not specified in this folder, so these names are what these features require from it.
- **Script hooks are replaced by events.** No object here takes a user script.

## Whole features left out

These are also listed against the object they would touch.

| Feature | Decision | Reason |
|---|---|---|
| Captive portal | Omit | Needs an HTTP interception and session layer that nothing else here uses. A custom DHCP option can point clients at an external portal. |
| Hotspot | Omit | Depends on captive portal, per-user accounting and dynamic queues. |
| RADIUS server | Omit | An appliance firewall should not host the identity store. RADIUS client login is `Later` in [system.md](system.md). |
| UPnP, NAT-PMP and PCP | Addon | Lets LAN hosts open ports without a commit, so it's an addon with limits, built at M9 (A-113). See [07-addons.md](../07-addons.md). |
| HTTP, SOCKS and DNS-over-HTTP proxy | Omit | Not firewall functions, and they add an internet-facing parser to the appliance. |

## Lease events and DNS registration

This section is normative for `/ip/dhcp-server`, `/ipv6/dhcp-server`, their `/network` and `/lease` rows, and `/ip/dns`. The DHCP side, Kea's hook and the events, is built (A-301, A-305), and so is registering names in unbound (A-484 to A-489).

### Flow

```text
kea-dhcp4, kea-dhcp6
  run_script hook -> <run>/lease-hook4, lease-hook6 (sets the socket and family)
  -> /usr/libexec/flintwall/flintwall-kea-hook
  -> unix socket /run/flintwall/kea-hook.sock (root and Kea's user only)
  -> control plane lease table
       -> /ip/dhcp-server/active, /ipv6/dhcp-server/active, the lease histories (status)
       -> dynamic /firewall/alias-list entries
       -> routes to delegated prefixes
       -> events on the bus: dhcp.lease.bound, renewed, changed, removed, dhcp.address.registered
            -> unbound local_data through unbound-control (the DNS side)
```

- The hook is a small static Go binary, run by Kea as Kea's user. It sends one message with the hook point and Kea's environment, and exits 0, so Kea is never held up. Kea runs it without waiting (`sync: false`).
- Kea gives a hook script only its own environment, so a wrapper script in Kea's run directory says where the socket is and which family it's for.
- If the socket is down, the hook logs and exits 0. **The lease store is the truth:** the core reads every lease with `lease4-get-all` and `lease6-get-all` when it starts, after each commit and every 15 seconds, so a lost event is made good, and a lease that ended while the core was down is removed then.
- The table, each lease's first-bound time and a delegation's router are kept on the state dataset, so a restart of the core keeps them.
- **The lease store is readable and writable by the control plane** (A-393): leases are read and added through `lease_cmds` (`lease4-add`, `lease6-add`), which is how a standby that takes over at M12 writes its peer's leases into Kea before it serves.

### Events

| Kea hook point | Meaning | Event raised |
|---|---|---|
| `leases4_committed`, `leases6_committed` | A lease handed out or renewed in a request's reply | `dhcp.lease.bound` for a new lease, `dhcp.lease.renewed` for one the client had, `dhcp.lease.changed` when its host name changed |
| `lease4_renew`, `lease6_renew`, `lease6_rebind` | A renewal | `dhcp.lease.renewed` |
| `lease4_release`, `lease6_release` | The client gave it back | `dhcp.lease.removed`, reason `released` |
| `lease4_decline`, `lease6_decline` | The client found the address in use | `dhcp.lease.removed`, reason `declined` |
| `lease4_expire`, `lease6_expire` | Reclaimed after it ran out | `dhcp.lease.removed`, reason `expired` |
| `addr6_register` | A host registered an address it made itself (RFC 9686) | `dhcp.address.registered` |
| none: the store no longer has it | A lease removed by hand, or lost while the core was away | `dhcp.lease.removed`, reason `removed` or `expired` |

Each event's detail is the lease as JSON: family, address or prefix, type (address, prefix or registered), MAC, client id, DUID and IAID, host name as the client sent it, server, lifetimes, interface, relay and, for a prefix, the router. Handling is idempotent, as a resync can repeat what an event already said.

**AAAA records for hosts on SLAAC** (A-305) come from two sources, both feeding the DNS side through the bus: RFC 9686 registrations, which Kea takes when `/ipv6/dhcp-server` `address-registration` is on, sending option 148 so hosts know to, and for a host with a static IPv4 lease, the global addresses the neighbour table shows for its MAC. Only addresses a host has kept for an hour or more are registered, with a cap per host. The neighbour-table half, the hour and the cap are the DNS side's, with its registration: `/ip/dns` `neighbour-aaaa`, `neighbour-aaaa-hold` and `neighbour-aaaa-max` (A-486).

### Hostname selection and sanitising

**Source, first match wins:** a static lease's `host-name` (for a DHCPv6 lease or a registered address with no static DHCPv6 lease, the host's static IPv4 lease's), then the host name the client sent (option 12, or DHCPv6's client FQDN), then, for a DHCPv6 lease or a registered address, the label the host's other lease was given by its own network's rules, then a name generated from the MAC if the network sets `generate-names`. Otherwise the lease is not registered. A host is one MAC, or the MAC in a DUID-LL or DUID-LLT. A host's static IPv4 lease with `dns-register=no` keeps its DHCPv6 leases and registrations out too, unless a static DHCPv6 lease of its own says otherwise (A-485).

A `host-name` on a static lease is validated at commit and rejected if invalid. Names supplied by clients are sanitised in this order:

1. Keep the text before the first dot. A client never chooses its own domain.
2. Lowercase ASCII `A-Z`.
3. Replace every character outside `a-z`, `0-9` and `-` with `-`. Names are not converted to punycode.
4. Collapse runs of `-` into one.
5. Trim `-` from both ends.
6. Truncate to 63 characters, then trim a trailing `-` again.
7. Reject the name if it is empty, all digits, or one of `localhost`, `wpad`, `isatap` or the system identity.
8. Reject the name if the resulting FQDN is over 253 characters.

A rejected name leaves the lease working, unregistered, with `dns-state=invalid-name`.

| Client sends | Registered label |
|---|---|
| `Living Room TV` | `living-room-tv` |
| `Guest's_Phone.local` | `guest-s-phone` |
| `--printer--` | `printer` |
| `Büro-PC` | `b-ro-pc` |
| `***` | rejected |
| `12345` | rejected |
| `WPAD` | rejected |

### Zones and records

- **The domain is per network.** The zone is the `domain` of the `/ip/dhcp-server/network` containing the lease address, and for IPv6 the first `domain-search` of the server. There is no global domain and no fallback. A network with no domain registers nothing.
- **Forward zone:** `local-zone: "<domain>." <dns-zone-type>`. The default `static` stops unknown internal names leaking upstream.
- **Reverse zone:** `local-zone: "<reverse>." <type>`, emitted on octet boundaries. A prefix of /24 or longer uses its /24 zone. Between /17 and /23, one /24 zone is emitted per covered /24. /16 uses its /16 zone. For IPv6, the /64's nibble zone. In private and reserved space (RFC 1918, RFC 6598, ULA, link-local and the documentation ranges: unbound's own local zones, and fc00::/8, which the config adds) the type is `static`, so the box answers what it holds and NXDOMAIN for the rest, and private addresses never reach a public resolver. A zone an `/ip/dns/forward` row covers, or forwards under, is `transparent`, so what the box doesn't hold goes to that row's servers. Public space is `transparent` (A-530).
- **A and AAAA records:** `<label>.<domain>. <ttl> IN A <address>`, and `AAAA` for DHCPv6 address leases and registrations.
- **PTR record:** `<reversed-address>.in-addr.arpa.` or `ip6.arpa.` `<ttl> IN PTR <label>.<domain>.`, unless the network sets `dns-ptr=no`.
- **TTL** is the lease's valid lifetime, as the event gives it. An `infinite` lease uses 86400 seconds. `dns-ttl-max` can cap it.
- **AAAA records** for SLAAC hosts are MVP by A-305: RFC 9686 registrations through Kea, which arrive as `dhcp.address.registered`, and, for a host with a static IPv4 lease, the global addresses the neighbour table shows for its MAC, kept an hour or more, with a cap per host.

### Applying records

Built (A-484). The registrar is a function of the effective config, the lease table, the neighbour table and the time, so a lost event or a restart changes nothing: the events only say that it's time to run it. What M7 measured for it (A-252):

- `fast_reload` drops records added at runtime: a `local_datas` record was gone after one, on 1.25.2. Every other change to `/ip/dns` is a `fast_reload`, so a lease record added only with `local_datas` would vanish at the next commit. Lease zones and records go in a file the config includes, `leases.conf` in the DNS directory, which the registrar rewrites and `fast_reload` re-reads, keeping the cache and the answers going. The config's own text never changes with a lease, so a lease is not a config change.
- The registrar runs after each change to the lease table, every two seconds for what time changes (an address reaching its hold time, a lease running out), and with each commit. It rewrites the file and reloads only when the records change, so a pass with nothing new disturbs nothing, and tries again after a write or reload that failed. `reregister` runs it now and reloads whether or not the file looks changed.
- `local_data` creates a transparent zone if no covering zone exists, so zones are always emitted in the config first, which the static records already do.
- The control socket is a unix socket in the DNS directory, with `control-use-cert: no`, so it needs no certificates.

### Removal

A `dhcp.lease.removed` event removes the records and the dynamic alias entries. As a backstop, the lease table's resync removes what the store no longer has.

### Conflicts

| Case | Result | `dns-state` |
|---|---|---|
| A `/ip/dns/static` record exists at the same FQDN, of any type | Static wins, lease name not registered | `conflict-static` |
| A `/ip/dns/static` A record has the same FQDN and the same address | No lease record needed, resolves correctly | `shadowed` |
| A static record is committed over a live lease name | Commit warning, then static wins and the lease record is removed | `conflict-static` |
| A static PTR exists for the lease address | Static PTR wins, the A record is still registered | `registered-no-ptr` |
| A static lease `host-name` and a dynamic lease claim one FQDN | Static lease wins, and the dynamic record is removed if already present | `conflict-lease` |
| Two dynamic leases claim one FQDN | First bound keeps it, and on removal the next claimant is promoted | `conflict-lease` |
| Same label on networks with different domains | No conflict | `registered` |
| Two networks share a domain | One zone, and the rules above apply across both | as above |

Each conflict logs under topic `dns` and raises `dns.lease-name.conflict`. A client can therefore never take over a name that was configured statically.

### Aliases

The lease table adds a bound lease's address to every alias named by its server's `aliases` and its static lease's `aliases`. Entries are dynamic, owned by `dhcp-lease:<family>:<server>`, and shown read-only in `/firewall/alias-list`. They time out at lease expiry plus an eighth of its lifetime, and are removed when the lease ends. With `alias-mode=always`, a static lease's address stays in its aliases while the lease is unbound, so a rule keeps matching a host that is switched off.

## /ip/dhcp-client

DHCPv4 client on one interface, and a supported way to run a WAN. dhcpcd holds the lease and reports through the hook, and the control plane puts the address and routes in the kernel and consumes the options. Every lease change is logged, including a lease lost because it couldn't renew.

**Backend:** dhcpcd 10.5.2, one instance per interface and family, `dhcpcd -4 -B -f <file> <interface>`, so a change to one client restarts only that one, and its DHCPv6 instance on the same interface isn't touched. Its file always has `noconfigure`, `noipv4ll`, `nogateway`, `script` set to the hook, `logfile` in the run directory, the hook's environment through `env`, and an empty `vendorclassid` unless `vendor-class` is set (A-225).

**Who puts what in the kernel (A-225).** With `noconfigure`, dhcpcd configures nothing and hands every option to the hook, with `if_configured=false`. The lease becomes rows of the dynamic layer, which the address and route subsystems apply like any other, shown as dynamic with this client named as their owner: the address with the lease's lifetimes, so the kernel drops it when the lease ends even with the core away, and refreshed on each renewal; the default route; and the classless routes. Measured on 6.18.60: renewals work with the address the control plane added, and dhcpcd takes the address being deleted as the lease being lost, so a change replaces it in place. **Stopping never releases** a lease, not on a change, a restart, an update or a reboot. Only the `release` action does.

**What's sent by default, measured from a capture:** with nothing set, dhcpcd 10.5.2 sends no client identifier and no host name, but a vendor class of `dhcpcd-10.5.2:Linux-<kernel version>:<machine>:<cpu vendor>`, which tells the ISP the kernel's exact version. An empty `vendorclassid` sends none, so Flintwall always writes one. An empty `hostname` sends the system's name, so Flintwall writes `hostname` only with a value.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | required | interface | `dhcpcd -4 ... <interface>` | MVP | restart | Any interface, including a PPP session's. Restarts only this client |
| disabled | yes, no | no | disabled | instance stopped, with no release | MVP | flap | The address and routes go, and the lease is kept, for `last-lease` |
| comment | string | empty | comment | control plane only | MVP | yes | |
| add-default-route | yes, no, special-classless | yes | add-default-route | dynamic `/ip/route` or `/ipv6/route` row from `new_routers` | MVP | yes | `special-classless` installs the classless default only |
| default-route-distance | int, 1-255 | 1 | default-route-distance | the route row's `distance` | MVP | yes | As on `/ip/route` or `/ipv6/route` |
| default-route-table | `/routing/table` name, or main, local or default | main | default-route-tables | the route row's `routing-table` | MVP | yes | |
| default-route-pref-src | IPv4 address | none | pref-src | the route row's `pref-src` | MVP | yes | Same as the PPP clients |
| use-peer-dns | yes, no | no | use-peer-dns | `/ip/dns/dynamic-server` rows | MVP | yes | The lease's option 6 servers become dynamic forwarders, after `/ip/dns servers`, while the lease lasts (A-480). Option 6 is always asked for, `option domain_name_servers`, so `primary-dns` and `secondary-dns` show what came either way, as PPP's `usepeerdns` is always on (A-481). dhcpcd asks for only 1, 3 and 28 by default, measured. `reject-options` stops it being asked for |
| use-peer-ntp | yes, no | no | use-peer-ntp | `/system/ntp/client/server` dynamic rows | MVP | yes | The lease's option 42 servers become NTP sources, after configured ones, while the lease lasts (A-480). Option 42 is always asked for and shown, as option 6 is (A-481) |
| use-peer-routes | yes, no | yes | - | `option classless_static_routes`, and the routes installed | MVP | restart | Option 121. With routes from it, option 3 is ignored, as RFC 3442 says. A server on the WAN is not trusted with the box's own prefixes, so a route is installed only if it is an IPv4 prefix of length 1 to 32 with an IPv4 next hop that is a host's address (not loopback, multicast, link-local, unspecified, broadcast or the box's own) on the lease's link or one of its routers, and its destination is not in 0/8, 127/8, 169.254/16 or 224/3, and is not a prefix the box has, or part of one (a route that holds one, such as a /16 over a /24, is fine, as the more specific prefix still wins). A route shorter than /8 counts as a default, and is taken only where `add-default-route` is not `no`. At most 32 routes are taken, which is every route 255 bytes of option can hold. What is left out is in `refused` (A-1160). The leased address itself must be a host's address with a prefix length of 1 to 32, or the lease is ignored and `last-failure-reason` says so. The same checks hold for the DNS and NTP servers: at most 8 of each, none that is loopback, multicast, link-local, unspecified, IPv4-mapped or the box's own address. The limits are constants, not settings (A-1160, DHCP-LIMITS-1) |
| client-id | `duid`, `mac`, `none`, or hex such as `01:00:11:22:33:44:55` | mac | client-id | `clientid` with no value for `mac`, `duid` for `duid`, `clientid <hex>`, or neither for `none` | MVP | restart | `mac` is RFC 2132 type 1 with the interface's address, which ISPs that care mostly want. `duid` is RFC 4361's IAID and DUID. Measured from a capture: dhcpcd sends none at all unless told |
| host-name | string | empty | host-name | `hostname <name>` | MVP | restart | Empty sends no option 12, so the box's name stays off the WAN, as for LLDP (D-42) |
| vendor-class | string | none | - | `vendorclassid <value>`, or an empty one | MVP | restart | Option 60. None sends nothing, rather than dhcpcd's own string |
| user-class | string | none | - | `userclass` | MVP | restart | Option 77 |
| accept-servers | list of IPv4 addresses or prefixes | empty | - | `whitelist` | MVP | restart | Only these servers' offers are taken. A rogue server on the WAN is ignored |
| reject-servers | list of IPv4 addresses or prefixes | empty | - | `blacklist` | MVP | restart | |
| anonymous | yes, no | no | - | `anonymous` | MVP | restart | RFC 7844's profile: what identifies the box is left out |
| last-lease | yes, no | no | - | `lastlease` | MVP | restart | After a reboot with no server answering, a lease still within its time is used |
| request-time | int, seconds, 0 is forever | 180 | - | `request_time` | MVP | restart | How long to ask before giving up a round |
| reboot-timeout | int, seconds | 5 | - | `reboot` | MVP | restart | How long to try the old lease after a restart before asking anew |
| nodelay | yes, no | yes | - | `nodelay` | MVP | restart | No random wait before the first request, as a WAN wants its lease now |
| timeout | int, seconds, 0 is forever | 0 | - | `timeout` | MVP | restart | A WAN keeps looking for a lease until it gets one |
| vlan-priority | int, 0-7, or none | none | - | `tc` on the parent's egress, as DHCP leaves on `AF_PACKET` | Later | yes | Not a dhcpcd knob, so not A-303's: it needs `tc` on the parent, the same path as PPPoE's, which is a design of its own |
| use-peer-mtu | yes, no | no | - | `option interface_mtu`, and the interface's `mtu` put over its row's by the dynamic layer | MVP | restart | Option 26 is taken only inside what the kernel will take for the interface (the driver's maximum, a VLAN's parent's MTU, at least 576, and at least 1280 unless the interface's own IP settings turn IPv6 off, as the kernel takes IPv6 away from an interface under that; a bond is held to what its members take); a value outside is left out and listed as refused. A VLAN on the interface follows it down, as the kernel lowers it too, and is raised again when the lease ends. If the kernel refuses a value all the same, the interface keeps its MTU and an alarm names it: a value from the network never fails a commit. It sets the MTU only on an interface with a row of its own, such as `/interface/ethernet` or `/interface/vlan`, and status says so where there's none (A-303) |
| auth-protocol | none, delayed, delayedrealm | none | - | `authprotocol` | MVP | restart | RFC 3118's delayed authentication. With one set, dhcpcd takes no unauthenticated offer unless `allow-reconfigure` is on (A-303). dhcpcd's `token` protocol is omitted: with it, measured, dhcpcd 10.5.2 sent no option 90 at all |
| auth-realm | string | empty | - | `authtoken`'s realm | MVP | restart | For `delayedrealm` |
| auth-secret-id | int, 0-4294967295 | 0 | - | `authtoken`'s id | MVP | restart | |
| auth-secret | string; secret | none | - | `authtoken`'s key, written into dhcpcd's file at apply, which only root reads | MVP | restart | Write-only. The plan and status carry only its reference |
| vendor-specific | list of code,hex | empty | - | `vendor` | MVP | restart | Option 43, sub-options as code and two or more hex bytes: dhcpcd reads a single byte as text, measured |
| fqdn | none, ptr, both, no | no | - | `fqdn` | MVP | restart | Option 81, with `host-name` |
| use-broadcast | yes, no | no | use-broadcast | `broadcast` | MVP | restart | The broadcast flag in the client's messages |
| allow-reconfigure | yes, no | no | allow-reconfigure | `noauthrequired` | MVP | restart | Allows unauthenticated FORCERENEW, so it stays off by default |
| request-address | IPv4 address | none | - | `request` | MVP | restart | Option 50 |
| lease-time-request | int, seconds, 0-4294967295 | none | - | `leasetime` | MVP | restart | Option 51. The server decides |
| request-options | list of dhcpcd option names | none | - | `option` | MVP | restart | Added to option 55 |
| require-options | list of dhcpcd option names | none | - | `require` | MVP | restart | An offer without them isn't taken |
| reject-options | list of dhcpcd option names | none | - | `nooption` | MVP | restart | Dropped from what the server sends before anything uses it |
| default-route-check | `/routing/check` name | none | check-gateway | the default route row's `check` | MVP | yes | The default route stays only while the check is up, with the probes defined in routing.md. The check is held to the same rules as a route's: one whose path goes by this default is refused (E-CHECK-SELF), and one bound to the interface with no `gateway` warns, as a far target can't answer it once the default is out (W-CHECK-BOUND). With `gateway=dhcp` and `source-interface` set to this interface, the check's private path follows this lease's router as it changes, which is what a far target needs (A-1749) |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| status | hook `$reason`, and the control plane's timers | status | MVP | `bound`, `renewing`, `rebinding`, `searching`, `stopped`, `disabled`, `waiting-for-interface` |
| address | hook `new_ip_address`, `new_subnet_cidr` | address | MVP | With its prefix length |
| netmask | hook `new_subnet_mask` | netmask | MVP | |
| gateway | hook `new_routers` | gateway | MVP | |
| dhcp-server | hook `new_dhcp_server_identifier` | dhcp-server | MVP | |
| expires-after | the lease's end, counting down | expires-after | MVP | |
| lease-acquired, lease-time | hook `new_dhcp_lease_time`, control plane | - | MVP | When the lease began, and its length |
| renew-at, rebind-at | hook `new_dhcp_renewal_time`, `new_dhcp_rebinding_time`, or half and seven eighths of the lease | - | MVP | |
| last-renew, renew-failures | control plane | - | MVP | A renewal time that passes with no `RENEW` counts as failed, as dhcpcd has no event for it. Measured in T-DHCP-3 |
| primary-dns, secondary-dns | hook `new_domain_name_servers` | primary-dns, secondary-dns | MVP | |
| primary-ntp, secondary-ntp | hook `new_ntp_servers` | primary-ntp, secondary-ntp | MVP | |
| last-failure-reason | dhcpcd's log, and the control plane's timers | - | MVP | Such as `no answer to renew or rebind`, `NAK from 198.51.100.2`, `no offer` |
| refused | the control plane | - | MVP | What the lease offered that was not used, or installed otherwise than sent, one line each with why (A-1160). A lease over a network on another port goes on with `noprefixroute`, with a host route to its server through its own port in `main` so a renewal leaves by that port (A-3339): an option 121 route that would take over a prefix the box has or whose next hop is not a host on the lease's link, a default route while `add-default-route` is `no`, a DNS or NTP server that is loopback, multicast, link-local, unspecified, IPv4-mapped or the box's own address, an entry that is not a route, and anything past 32 routes or 8 servers |
| options | the lease as the server sent it, from dhcpcd's lease file, decoded with the hook's values | - | MVP | Every option received: code, name, raw hex and the decoded value. Options 121, 212 (6rd) and the rest are shown whatever the client does with them (Q5 option 1) |
| client-id-sent | the instance's file | - | MVP | What `client-id` came to |

### Actions
| Action | What it does | Tier |
|---|---|---|
| renew | `dhcpcd -4 -N <interface>` with a lease: RENEWING now (RFC 2131 4.4.5), a REQUEST unicast to the lease's server with ciaddr the lease address; no answer by T2 is a rebind, as at the renewal time. `dhcpcd -4 -n` (start over) with no lease, where `-N` does nothing. Refused when the client isn't running, as dhcpcd would start one of its own. `-n` is not a renewal: it reboots the interface, and on a real line its REQUEST had no ciaddr, requested address or server id, which the server NAKed (A-5380) | MVP |
| release | `dhcpcd -4 -k <interface>`: releases the lease, then asks for a new one | MVP |

### Validation
- Error: two clients on one interface (E-DHCP-32).
- Error: `client-id` that isn't `duid`, `mac`, `none` or hex bytes separated by colons (E-DHCP-2).
- Error: an address in both `accept-servers` and `reject-servers` (E-DHCP-33).
- Warning: `/ip/address` has a static IPv4 address on the interface (W-DHCP-11). Both stay, and the kernel uses both.
- Warning: `add-default-route` puts a default in a table where another default exists at the same distance (W-DHCP-2).
- Warning: the interface does not exist. The entry stays and reports `waiting-for-interface` (W-DHCP-12).
- Warning: `anonymous=yes` with `host-name`, `vendor-class` or `user-class` set, which it leaves out (W-DHCP-13).
- Error: `auth-protocol` with no `auth-secret` (E-DHCP-34).
- Error: `vendor-class`, `user-class` or `auth-realm` holding `@@secret(`, the mark where the box fills in a secret (E-DHCP-29). Free text is never a reference.
- Warning: `fqdn` with no `host-name` (W-DHCP-14).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| send-options | common platform property, and the audit | dhcpcd 10.5.2 has no keyword that sends an arbitrary option: its file takes `vendorclassid`, `userclass`, `vendor`, `vsio` and `mudurl`, and `define` only teaches it to read one. Each of those it can send is a setting here or Later |
| dscp | common platform property | DHCP leaves by `AF_PACKET` before the address exists, so there's no IP socket to mark. `vlan-priority` is the knob that reaches it |
| metric | dhcpcd `metric` | Routes are the control plane's, with `distance` |
| lastleaseextend | dhcpcd | Keeps using an address after the lease no longer covers it |
| script | common platform property | Replaced by the event model |
| IPv4 link-local fallback | dhcpcd default | A firewall WAN must not auto-assign 169.254.0.0/16, so `noipv4ll` is fixed |

### Lease events

These go to the `dhcp-client` log topic, the event bus, and the client's Log tab. The same table holds for both families, and DHCPv6's own are below it.

| Event | Severity | When | Fields |
|---|---|---|---|
| `lease-acquired` | info | A lease was issued | address, gateway, server, lease-time, down-for |
| `lease-renewed` | debug | A normal renewal, kept out of the default view | address, lease-time |
| `renew-failed` | warn | No answer at the renewal time | address, expires-after, failures |
| `rebinding` | warn | Asking any server, as the original didn't answer | address, expires-after |
| `lease-expired` | error | **The lease ran out because it couldn't renew.** The address and routes are gone | address, held-for, reason |
| `lease-nak` | warn | The server refused the lease | server (dhcpcd gives the hook no NAK's server id, so it is the refused lease's server; `unknown` when there is none), message (A-5380) |
| `address-changed` | warn | A new lease has a different address | old, new |
| `lease-released` | info | Released by the `release` action | address |
| `searching` | info | Looking for a lease, and repeats at most once a minute | attempt |
| `prefix-delegated` | info | DHCPv6: a prefix was delegated | prefix, pool, server, valid-lifetime |
| `prefix-renewed` | debug | DHCPv6: a normal renewal | prefix, valid-lifetime |
| `prefix-changed` | warn | DHCPv6: a new prefix replaced the old, which the pool deprecates (A-104) | old, new, pool |
| `prefix-expired` | error | DHCPv6: the delegation ran out | prefix, held-for |
| `lease-kept` | warn | DHCPv6: dhcpcd let a lease go with its lifetimes still running, as it does when a PPP session's interface goes on a reconnect. It stays in use until it ends or the server says otherwise, so a reconnect doesn't renumber the LAN (RFC 9096), and dhcpcd is started again on the new interface with no release | prefix, address, expires-after |
| `no-prefix-available` | warn | DHCPv6: the server answered with a status code, such as NoPrefixAvail | code, message |
| `pool-subnet-waiting:<pool>` | alarm | DHCPv6: a delegation smaller than a piece the pool's users need, as RFC 7084 WPD-3 asks, or an auto `subnet-id` another network has. Raised as an alarm while it lasts, rather than logged once | the pool, its prefix, and what waits |

```text
03:14:02 dhcp-client warn  ether0 renew-failed   address=198.51.100.20 expires-after=30m failures=1
03:29:02 dhcp-client warn  ether0 rebinding      address=198.51.100.20 expires-after=15m
03:44:02 dhcp-client error ether0 lease-expired  address=198.51.100.20 held-for=23h reason="no answer to renew or rebind"
03:44:02 dhcp-client info  ether0 searching      attempt=1
03:46:18 dhcp-client info  ether0 lease-acquired address=198.51.100.47 gateway=198.51.100.1 server=198.51.100.2 lease-time=1d down-for=2m16s
03:46:18 dhcp-client warn  ether0 address-changed old=198.51.100.20 new=198.51.100.47
```

**When a lease expires,** the address and routes are removed, routes through the interface show as inactive, and the client keeps looking for a new lease forever. Masquerade follows the new address. A link that comes back triggers an immediate request. A [trigger](triggers.md) can watch `status` to react.

## /ip/dhcp-client/lease-history

One row per lease, as PPP clients have [session history](interfaces-vpn-ppp.md). Status only. Kept on the state dataset, across restarts, reboots and updates, under the same limit of 1000 per client.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| interface | the client | - | MVP | Which client it was |
| acquired, ended | control plane | - | MVP | Empty `ended` means this is the current lease |
| duration | computed | - | MVP | Includes renewals |
| down-before | computed | - | MVP | How long it had no lease before this one |
| end-reason | hook `$reason`, and the control plane | - | MVP | `expired, couldn't renew`, `refused`, `link down`, `released`, `address changed`, `disabled` |
| address, gateway, server | hook | - | MVP | So a change of address is visible |
| lease-time, renewals | hook, control plane | - | MVP | |


## /ip/dhcp-server

A DHCPv4 service on one interface. The reference deployment runs six.

**Backend:** one `kea-dhcp4` 3.0.3 for every server (A-301), with a generated config in `/run/flintwall/kea`, checked with `kea-dhcp4 -t` and applied by `config-reload` over its unix control socket, which also gives leases, statistics and the config it really runs. A server is one Kea subnet per network it serves, in a shared network named after it when there are several. Kea runs as its own user, in its own process group, with only `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW`; a restart of the core takes it over by its pid file, and it's started again at once if it stops. With no server enabled, it doesn't run. Leases are in `/var/lib/kea`, on the state dataset, so they survive restarts and reboots.

**Which networks a server serves:** each `/ip/dhcp-server/network` its pool's ranges, its interface's addresses (when it has no `relay`) or its relays' addresses fall in. A network served by nobody is a warning. Static leases are Kea reservations in the network their address is in, `reservations-in-subnet` always on, and `reservations-out-of-pool` on wherever no fixed address falls in a pool.

**Fixed, not settings:** `store-extended-info` is on, so a relay's option 82 and Kea's classes are in each lease; `host-reservation-identifiers` is `hw-address`, `client-id`, `circuit-id`; `ip-reservations-unique` is on; global reservations are off.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, up to 63 bytes | required | name | control plane, and the shared network's name | MVP | yes | |
| interface | interface name | required | interface | `interfaces-config` `interfaces`, the subnet's `interface` | MVP | yes | Only one directly connected server per interface. A missing interface leaves the server waiting, and Kea serves the rest |
| address-pool | `/ip/pool` name, or static-only | static-only | address-pool | the subnets' `pools` | MVP | yes | |
| relay | list of IPv4 address, up to 16 | none | relay | `relay` `ip-addresses` | MVP | yes | The relays' giaddr. Empty is clients on the interface |
| authoritative | yes, no | yes | authoritative | `authoritative` | MVP | yes | |
| aliases | list of alias names, up to 32 | none | aliases | control plane, see Lease events | MVP | yes | Each bound lease joins these lists |
| lease-time | duration, 10s-49710d6h28m14s, or unlimited | 30m | lease-time | `valid-lifetime` | MVP | yes | Clients keep their leases over a reload |
| min-lease-time | duration, 10s-49710d6h28m14s, or unlimited, or none | none | - | `min-valid-lifetime` | MVP | yes | What a client may ask for with option 51 |
| max-lease-time | duration, 10s-49710d6h28m14s, or unlimited, or none | none | - | `max-valid-lifetime` | MVP | yes | |
| renew-time | duration, 1s-49710d6h28m14s, or auto | auto | - | `renew-timer`, or `calculate-tee-times` | MVP | yes | Option 58 |
| rebind-time | duration, 1s-49710d6h28m14s, or auto | auto | - | `rebind-timer`, or `calculate-tee-times` | MVP | yes | Option 59 |
| t1-percent | int, 1-10000, hundredths of a percent | 5000 | - | `t1-percent` | MVP | yes | |
| t2-percent | int, 1-10000, hundredths of a percent | 8750 | - | `t2-percent` | MVP | yes | |
| offer-lifetime | duration, 1s-1h, or none | none | - | `offer-lifetime` | MVP | yes | |
| unknown-client-policy | allow, parking, deny | allow | - | allow: plain pools; parking: a generated class with `not member('KNOWN')` and parking-lease-time; deny: pools limited to `KNOWN` | MVP | yes | KNOWN is a client with a static lease |
| parking-lease-time | duration, 10s-1d | 5m | - | that class's `valid-lifetime` | MVP | yes | Only with unknown-client-policy=parking |
| allowed-classes | list of class names, up to 32 | none | - | the subnets' `client-classes` | MVP | yes | |
| match-client-id | yes, no | yes | dynamic-lease-identifiers | `match-client-id` | MVP | yes | No means MAC only |
| bootp-support | none, static, dynamic | static | bootp-support | none: BOOTP dropped by a `DROP` test; static: the `bootp` hook, pools limited to `not member('BOOTP')`; dynamic: the hook, pools open | MVP | yes | Kea answers no BOOTP without the hook. A dynamic BOOTP lease never ends |
| allocator | iterative, random, flq | iterative | sequential-ip | `allocator` | MVP | yes | |
| cache-threshold | int, 0-99, percent | 0 | - | `cache-threshold` | MVP | yes | Lease caching (Kea's lease reuse) |
| cache-max-age | duration, 1s-1d, or unlimited | unlimited | - | `cache-max-age` | MVP | yes | |
| lease-max | int, 1-16777216, or unlimited | unlimited | - | `limits` hook `address-limit` in each subnet's user context | MVP | yes | |
| rogue-detection | yes, no | yes | - | the other-server probe and the snooper's alarm `dhcp-server-other:<interface>` | MVP | yes | A-534. `no`: no probe and no alarm on this server's interface, for a lab network that runs its own DHCP server; status still lists the servers seen |
| leases-per-client | int | none | - | none: Kea has no per-client lease limit | Later | yes | A-534 asks for it per network. Kea gives a DHCPv4 client one lease per client identifier in a subnet, so it can only matter for a host using several identifiers, and Kea can't count them as one. Enforcing it in the core would mean taking back leases Kea has given, which the client keeps using until it renews. `lease-max` per network is the pool guard. Owner, 2026-11-07: Later, and when built its default is 1, which is what Kea already gives a client with one identifier |
| conflict-detection | yes, no | yes | conflict-detection | `ping_check` hook, `enable-ping-check` in the subnets' user context | MVP | yes | ICMP, IPv4 only |
| ping-count | int, 1-10 | 1 | - | `min-ping-requests` | MVP | yes | |
| ping-timeout | int, 1-10000, ms | 100 | - | `reply-timeout` | MVP | yes | |
| ping-skip-recent | duration, 0s-1d | 60s | - | `ping-cltt-secs` | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | control plane, from what compile made of the row and whether Kea runs | - | MVP | running, waiting-for-interface, waiting-for-network, failed or disabled, with why |
| networks | compile | - | MVP | Each network's prefix and Kea subnet id |
| active-leases | the bound address leases of the server's subnets in the lease table (not Kea's `assigned-addresses`, which went negative) | - | MVP | |
| pool-total, pool-used, pool-free | pool-total: Kea `total-addresses`; pool-used: the lease-table count, as active-leases; pool-free is the difference, never below 0 | - | MVP | |
| declined-addresses | Kea `declined-addresses` | - | MVP | |
| reclaimed-leases | Kea `reclaimed-leases` | - | MVP | |
| allocation-failures | Kea `subnet[id].v4-allocation-fail` | - | MVP | Rising raises `dhcp-server-allocation-failed:4/<name>` for ten minutes, as a full pool is otherwise silent |
| lease-max-reached | the lease-table count against lease-max | - | MVP | |
| packets-received, packets-sent | Kea `pkt4-received`, `pkt4-sent` | - | MVP | Box-wide: Kea counts packets per server process |
| discovers, offers, requests, acks, naks, releases, declines, informs | Kea `pkt4-*-received` and `pkt4-*-sent` | - | MVP | Box-wide |
| dropped | Kea `pkt4-receive-drop` | - | MVP | |
| last-event | lease table | - | MVP | |
| other-servers | the snooper and the probe | - | MVP | Another server seen answering on the interface raises `dhcp-server-other:<interface>`. See Other servers |

### Actions
| Action | What it does | Tier |
|---|---|---|
| probe | Sends a DISCOVER from `02:66:77:00:00:01`, with the broadcast flag, which this box's Kea is told to drop, and lists what other servers answered | MVP |
| reclaim | Kea `leases-reclaim` | MVP |

**Other servers.** A packet socket with a filter for UDP port 67 sees every DHCPv4 packet the box gets. A reply to a client, port 68, on an interface a server here serves, from an address that isn't one of the box's own (the address the frame came from, not the server identifier the sender wrote), is another server, and raises an alarm naming its address and MAC, and the server identifier too when it names another address (A-4141), which stays two hours after it was last seen. As other servers often answer by unicast, each served interface is also probed when it's first served and every `other-server-probe`. The same socket gives a lease's `class-id`, `user-class` and `requested-options`, from the client's last request, which Kea's lease store doesn't keep.

### Validation
- Error: two direct (no `relay`) servers on one interface (E-DHCP-1), or a server on an interface a `/ip/dhcp-relay` relays (E-DHCP-2).
- Error: two enabled servers serve one `/ip/dhcp-server/network` (E-DHCP-27): Kea takes a network from one server only. A network is served by the server whose pool, interface addresses or relays it holds; a static lease's address does not add one.
- Error: `address-pool` names no `/ip/pool` (E-DHCP-3), `allowed-classes` names no class (E-DHCP-4), `aliases` names no alias (E-DHCP-20).
- Error: `min-lease-time` longer than `lease-time` or `max-lease-time` shorter (E-DHCP-10); `renew-time` not before `rebind-time`, `rebind-time` not before the lease ends, `t1-percent` not below `t2-percent` (E-DHCP-11).
- Error: `parking-lease-time` without `unknown-client-policy=parking`, or the ping settings with `conflict-detection=no` (E-DHCP-5).
- Warning: no `/ip/dhcp-server/network` covers the pool, the interface's addresses or the relays (W-DHCP-1). Clients would receive nothing.
- Notice: dynamic BOOTP on a relayed server (N-DHCP-1).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| lease-script | common platform property | Replaced by the event model in Lease events |
| add-dns-entries, add-dns-entries-suffix | common platform property | Registration and the domain are per network |
| delay-threshold | common platform property | Kea's expressions have no seconds-elapsed field and no comparison, measured with `kea-dhcp4 -t` on 3.0.3 |
| bootp-lease-time | common platform property | Kea's BOOTP hook makes dynamic BOOTP leases infinite |
| server-address | common platform property | `/ip/dhcp-server/network` `server-identifier` |
| client-mac-limit | common platform property | Kea's limits hook counts per class and subnet, not per client |
| always-broadcast | common platform property | Kea follows the client's broadcast flag, with no setting to override it |
| reply-delay | dnsmasq | Kea has no delay |
| rapid-commit | DHCPv4 rapid commit, RFC 4039 | Kea's DHCPv4 server doesn't do it |
| use-radius, use-framed-as-classless | RADIUS-backed DHCP | RADIUS is not part of this design |
| use-reconfigure | FORCERENEW | Kea doesn't send it |
| support-broadband-tr101 | ISP broadband feature | Only meaningful with RADIUS |
| insert-queue-before, parent-queue, allow-dual-stack-queue | per-lease dynamic queues | Dynamic queues do not exist here, see `rate-limit` on the lease |
| add-arp | common platform property | `Later`: a static neighbour per bound lease is the control plane's, not Kea's |
| log-dhcp | per server | `/ip/dhcp-server/settings` `log-dhcp`: Kea's loggers are per process |
| PXE boot menu, TFTP server | dnsmasq `--pxe-service`, `--enable-tftp` | Boot options and classes for each architecture are supported, but serving boot files is outside a firewall's job |
| Kea's DDNS (`kea-dhcp-ddns`, `ddns-*`) | Kea | Names go into unbound through the control plane, as unbound takes no RFC 2136 updates |
| Lease query, bulk lease query | Kea hooks | Carrier features |
| Kea's HA hook | Kea | `Later`: M12 replicates leases through the control plane instead (A-393) |
| Kea's config backend, MySQL and PostgreSQL | Kea | One box, one config: the memfile lease store and a generated file |
| `kea-ctrl-agent`, HTTP control sockets | Kea | A unix socket readable by the core alone, with no listener on the network |
| `dhcp4o6` | Kea | DHCPv4 over DHCPv6 is a carrier transition feature |
| flex-id, host cache, perfmon hooks | Kea | `Later` for flex-id with remote-id reservations; the others are carrier or debugging features |

## /ip/dhcp-server/network

Options handed out for one IPv4 prefix, and the domain and registration policy for that prefix's lease names.

**Backend:** one Kea `subnet4`, with a subnet id from the identity allocator, kept for the row's life so its leases stay its own. Options are always sent explicitly from the settings below. `self` is the box's address on the server's interface in the network, from the config, or what the kernel has there.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | IPv4 prefix | required | address | `subnet` | MVP | yes | |
| gateway | list of IPv4 address, or self, up to 8 | `self`, the box's address | gateway | `routers`, option 3 | MVP | yes | Empty sends none |
| netmask | int, 0-32, or auto | auto | netmask | `subnet-mask`, option 1 | MVP | yes | auto is the prefix's own |
| dns-server | list of IPv4 address, or self, up to 8 | `self`, the box's address | dns-server | `domain-name-servers`, option 6 | MVP | yes | |
| dns-none | yes, no | no | dns-none | no option 6 | MVP | yes | |
| ntp-server | list of IPv4 address, or self, up to 8 | none | ntp-server | `ntp-servers`, option 42 | MVP | yes | |
| domain | DNS name | none | domain | `domain-name`, option 15 | MVP | yes | Also the zone for this network's lease names. Unset is the interface's `domain` from `/ip/settings/interface` (A-535) |
| domain-search | list of DNS names, up to 32 | none | - | `domain-search`, option 119 | MVP | yes | Unset is the interface's `domain`, alone, from `/ip/settings/interface` (A-535) |
| routes | list of prefix and gateway pairs, up to 64 | none | classless routes | `classless-static-route`, option 121 | MVP | yes | RFC 3442 |
| routes-legacy | yes, no | no | - | option 249, defined as binary, with option 121's encoding | MVP | yes | For clients using the older private option number |
| mtu | int, 68-65535, or none | none | - | `interface-mtu`, option 26 | MVP | yes | |
| wins-server | list of IPv4 address, up to 8 | none | wins-server | `netbios-name-servers`, option 44 | MVP | yes | |
| server-identifier | IPv4 address, or auto | auto | server-address | `dhcp-server-identifier`, option 54 | MVP | yes | auto is Kea's choice: the address the reply leaves from, and with a high-availability virtual address in the network, that address, so a renewal reaches whichever box is active (A-2617) |
| ipv6-only-preferred | duration, 5m-49710d6h28m14s, or none | none | ipv6-only-preferred | `v6-only-preferred`, option 108 | MVP | yes | RFC 8925 |
| captive-portal-url | string, up to 255 bytes | none | - | `v4-captive-portal`, option 114 | MVP | yes | RFC 8910, an outside portal. The option's length is one byte. String options (this, `tftp-server-name`, option 67) are written to Kea as hex, so a comma stays in the value |
| next-server | IPv4 address, or none | none | next-server | `next-server` (siaddr) | MVP | yes | |
| boot-file-name | string, up to 128 bytes | none | boot-file-name | `boot-file-name` (file) | MVP | yes | |
| boot-file-option | yes, no | no | - | `boot-file-name`, option 67 | MVP | yes | |
| boot-server-name | string, up to 64 bytes | none | - | `server-hostname` (sname) | MVP | yes | |
| tftp-server-name | string, up to 255 bytes | none | - | `tftp-server-name`, option 66 | MVP | yes | |
| dhcp-options | list of option names, up to 64 | none | dhcp-option | `option-data` | MVP | yes | |
| lease-max | int, 1-16777216, or unlimited | the server's | - | `limits` hook `address-limit` in the subnet's user context | MVP | yes | A-534. The most leases this network holds at once, so a guest or DMZ network can't run its pool dry. Unset is the server's `lease-max`; `none` is no limit here whatever the server says |
| dns-register | none, static-only, all | all | - | the lease names the registrar writes | MVP | yes | A-533. `static-only` suits guest networks. `none` registers nothing for the network, not even the box, and declares no zone; leases are handed out whatever it says. A static lease's `dns-register` can only narrow it. DHCPv6 has its own on `/ipv6/dhcp-server`, and the neighbour-table method on `/ipv6/nd` |
| dns-zone-type | static, transparent | static | - | unbound `local-zone` type | MVP | yes | Of the domain's zone. Changed by fast_reload with nothing dropped, so live. Two networks with one domain share the zone, and the lower prefix's type is used |
| dns-ptr | yes, no | yes | - | `local-data-ptr` | MVP | yes | |
| dns-ttl-max | duration or unlimited | unlimited | - | the TTL of each record | MVP | yes | Caps TTL = lease time |
| ignore-client-names | yes, no | no | - | the name source | MVP | yes | |
| generate-names | yes, no | no | - | the name source | MVP | yes | The label is `host-` and the MAC without colons |
| register-self | yes, no | yes | - | one A record, from the identity name | MVP | yes | The box's own name on this network, at its address on it |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| server | compile | - | MVP | Which server serves this prefix |
| subnet-id | identity allocator | - | MVP | |
| pool-total, pool-used, pool-free | pool-total: Kea `subnet[id].total-addresses`; pool-used: the lease-table count; pool-free: the difference, never below 0 | - | MVP | |
| active-leases | the bound address leases in its subnet in the lease table | - | MVP | |
| declined-addresses | Kea `subnet[id].declined-addresses` | - | MVP | |
| registered-names | DNS registrar | - | MVP | Names from this network's leases now, and the box's own |
| name-conflicts | DNS registrar | - | MVP | Leases whose name was refused or lost |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reregister | Rebuilds this network's lease records in unbound | MVP |

### Validation
- Error: overlapping network prefixes (E-DHCP-6).
- Error: `gateway` is outside `address`, unless a route in `routes` reaches it (E-DHCP-7).
- Error: `captive-portal-url` isn't https (E-DHCP-8). `dhcp-options` names no option (E-DHCP-9). `dns-server` with `dns-none`, or `boot-file-option` with no `boot-file-name` (E-DHCP-5).
- Warning: `routes` is set and contains no default route while `gateway` is set (W-DHCP-2). RFC 3442 tells clients to ignore the router option when classless routes are present.
- Notice: `netmask` isn't the prefix's own (N-DHCP-2).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Wireless controller address | common platform property | A custom option covers it |
| dhcp-option-set | common platform property | `dhcp-options` takes a list |
| ntp-none | the old catalogue | An empty `ntp-server` sends none |
| Global domain | dnsmasq `--domain` | Deliberately not used. Option 15 is set per network |

## /ip/dhcp-server/lease

Static leases. The reference deployment has about 75. Leases from pools are under `/ip/dhcp-server/active`.

**Backend:** one Kea reservation per row, in the subnet of the network its address is in, or the server's first with no address. A reservation matches one identifier. Its classes, options, boot fields and host name are the reservation's; its lease time is a generated class's. `block-access` is a `DROP` test on its identifier, so nothing answers it.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| server | server name | required | server | which subnet the reservation goes in | MVP | yes | |
| mac-address | MAC | none | mac-address | `hw-address` | MVP | yes | One of mac-address, client-id and agent-circuit-id |
| client-id | string, hex bytes | none | client-id | `client-id` | MVP | yes | Option 61, type byte first |
| agent-circuit-id | string, text or 0x hex | none | agent-circuit-id | `circuit-id` | MVP | yes | Option 82's first sub-option, from a relay |
| address | IPv4 address | none | address | `ip-address` | MVP | yes | Unset gives a pool address with the rest of this lease's settings |
| host-name | DNS name | none | host-name | `hostname` | MVP | yes | Validated, not sanitised |
| aliases | list of alias names, up to 32 | none | aliases | control plane | MVP | yes | |
| alias-mode | bound, always | bound | - | control plane | MVP | yes | |
| block-access | yes, no | no | block-access | `DROP` class test | MVP | yes | Denies DHCP only, and only on this lease's `server` (its interface and relays): the same client on another server is answered |
| lease-time | duration, 10s-49710d6h28m14s, or unlimited, or server | server | lease-time | a generated class's `valid-lifetime` | MVP | yes | |
| classes | list of class names, up to 16 | none | - | `client-classes` | MVP | yes | |
| dhcp-options | list of option names, up to 64 | none | dhcp-option | `option-data` | MVP | yes | |
| routes | list of prefix and gateway pairs, up to 64 | none | - | `classless-static-route` | MVP | yes | |
| next-server | IPv4 address, or none | none | - | `next-server` | MVP | yes | |
| boot-file-name | string, up to 128 bytes | none | - | `boot-file-name` | MVP | yes | |
| boot-server-name | string, up to 64 bytes | none | - | `server-hostname` | MVP | yes | |
| dns-register | yes, no | yes | - | the lease names the registrar writes | MVP | yes | |
| agent-remote-id | string | none | agent-remote-id | Kea's flex-id | Later | yes | Kea reserves by circuit id, not remote id, without flex-id |
| rate-limit | rx/tx rates | none | rate-limit | control plane: HTB leaf or nftables limit on the lease address | Later | yes | A-303. Depends on `/queue/htb` |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| status | lease table | status | MVP | bound, offered, waiting, blocked, declined, expired, `registered` (an address a host registered), `released`, or `unknown` for a state number this build does not know |
| dynamic | lease table | dynamic | MVP | No for a static lease |
| active-address | Kea lease | active-address | MVP | |
| active-mac-address | Kea lease `hw-address` | active-mac-address | MVP | |
| active-client-id | Kea lease `client-id` | active-client-id | MVP | |
| active-server | the lease's subnet | active-server | MVP | |
| host-name | Kea lease `hostname` | host-name | MVP | Raw, unsanitised, and escaped on display |
| class-id | the snooper, option 60 | class-id | MVP | |
| user-class | the snooper, option 77 | - | MVP | |
| requested-options | the snooper, option 55 | - | MVP | |
| classes | Kea lease user context, `ISC` `client-classes` | - | MVP | |
| expires-after | Kea `cltt` and `valid-lft` | expires-after | MVP | |
| lease-time | Kea `valid-lft` | - | MVP | |
| last-seen | Kea `cltt` | last-seen | MVP | |
| age | lease table | age | MVP | |
| active-aliases | alias manager | - | MVP | |
| interface | the hook's `QUERY4_IFACE_NAME`, or the snooper | - | MVP | |
| relay-address | the hook's `QUERY4_GIADDR` | - | MVP | |
| active-agent-circuit-id | Kea extended info, relay agent information | active-agent-circuit-id | MVP | |
| active-agent-remote-id | Kea extended info | active-agent-remote-id | MVP | |
| dns-name | DNS registrar | - | MVP | The fully qualified name its records have, or empty |
| dns-state | DNS registrar | - | MVP | registered, registered-no-ptr, shadowed, conflict-static, conflict-lease, invalid-name, no-name, no-domain or off; for a DHCPv6 lease or registration also `mac-mismatch` (it came from another MAC than the host it claims) or `mac-unknown` (its link-layer source isn't known), A-531. Every lease is `off` with `/ip/dns disabled=yes` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| import | Loads leases from the text of a file into the candidate. See below | MVP |
| export | Writes static leases in csv, cli or Kea's format | MVP |

**Import.** `/ip/dhcp-server/lease import data=<the file's text, up to 4 MiB> format=<csv,cli,dhcp-host,ethers,kea> server=<name> candidate=<id> [on-duplicate=<error,skip>] [on-error=<stop,skip>]`. There is no `file` argument: nothing on the box could put a file in a folder for it to read (the upload folder takes addon and container packages only), so it could only fail (A-3001).

- `csv`: header row, with columns from `mac-address,address,server,host-name,client-id,aliases,block-access,lease-time,comment,disabled`. `aliases` is separated by `;`.
- `cli`: Flintwall CLI `add mac-address=... address=...` statements.
- `dhcp-host`: `dhcp-host=` lines, as other DHCP servers write them.
- `ethers`: `/etc/ethers` lines.
- `kea`: a JSON list of Kea reservations, or an object with one.

Import never writes the running configuration. It fills the candidate, reports errors per line, and goes through the normal commit preview and diff. A file with any line error imports nothing unless `on-error=skip` is given. `on-duplicate=replace` is `Later`.

### Validation
- Error: not exactly one of `mac-address`, `client-id` and `agent-circuit-id` (E-DHCP-12).
- Error: `server` names no server (E-DHCP-13), or `address` is in no network it serves (E-DHCP-14), or is one of the box's own addresses (E-DHCP-30).
- Error: two enabled static leases on one server with the same identifier or address (E-DHCP-15).
- Error: `alias-mode=always` with no address (E-DHCP-5).
- Warning: two static leases on one server share a `host-name` (W-DHCP-3), or `alias-mode=always` while `disabled=yes` (W-DHCP-4).
- Notice: the address is inside the pool (N-DHCP-3). Kea skips reserved addresses, but the pool appears larger than it is.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| use-src-mac | common platform property | Kea takes the MAC from chaddr |
| queue-type, parent-queue, insert-queue-before, allow-dual-stack-queue | per-lease dynamic queues | Dynamic queues do not exist here |
| dhcp-option-set | common platform property | `dhcp-options` takes a list |
| always-broadcast | common platform property | Kea follows the client's flag |
| check-status, send-reconfigure | common platform commands | Kea sends no FORCERENEW |
| Several identifiers for one lease | Kea reservations | Kea matches a reservation by one |
| import `file` argument | reading a file from an upload folder | Nothing on the box puts a lease file in a folder: the upload folder takes addon and container packages only. `import data=` takes the text, up to 4 MiB (A-3001) |

## /ip/dhcp-server/active

Every lease `kea-dhcp4` holds now, static and dynamic. A read-only view: the lease table, kept by Kea's events and its `lease4-get-all`.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| address | Kea lease | address | MVP | The row's id |
| status, dynamic, active-address, active-mac-address, active-client-id, active-server, host-name, class-id, user-class, requested-options, classes, expires-after, lease-time, last-seen, age, active-aliases, interface, relay-address, active-agent-circuit-id, active-agent-remote-id, dns-name, dns-state | as on `/ip/dhcp-server/lease` | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| make-static | Copies a lease into a static lease in a candidate, by MAC or client id | MVP |
| remove | Deletes a lease from Kea with `lease4-del`, so its address is free | MVP |

## /ip/dhcp-server/lease-history

One row per binding, from the lease events: who had which address from when to when. Kept on the state dataset, the newest 10,000 rows. `?at=<time>` lists who had an address then.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| address, mac-address, client-id, host-name, server, start, end, end-reason, renewals | lease table | - | MVP | end-reason is released, expired, declined, removed or reassigned |

## /ip/dhcp-server/option

A named custom DHCPv4 option, referenced by networks, static leases and classes.

**Backend:** `option-data` where it's named. A code Kea defines, such as 66, takes Kea's definition (`type=auto`) and its value in Kea's text form. Any other gets an `option-def` from `type`, named `fw-o-<name>`. Option 43 sub-options are defined in `vendor-encapsulated-options-space`, with option 43 itself beside them, and option 125's in `vendor-<id>`, with `vivso-suboptions`. One with `vendor-class` goes in a generated class matched on option 60, so only that vendor's clients get it.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, up to 63 bytes | required | name | control plane | MVP | yes | |
| code | int, 1-254 | required | code | `code` | MVP | yes | |
| type | auto, string, binary, empty, boolean, fqdn, ipv4-address, ipv6-address, ipv6-prefix, uint8, uint16, uint32, int8, int16, int32, tuple | auto | - | `option-def` `type`, and `csv-format` off for binary | MVP | yes | |
| array | yes, no | no | - | `option-def` `array` | MVP | yes | |
| value | string, up to 4096 bytes | none | value | `data` | MVP | yes | |
| space | dhcp4, vendor-encapsulated, vivso | dhcp4 | vendor-class | `space` | MVP | yes | |
| vendor-id | int, 1-4294967295, or none | none | - | `vendor-<id>` space, `vivso-suboptions` | MVP | yes | |
| vendor-class | string, up to 255 bytes | none | - | a class matched on option 60 | MVP | yes | |
| force | yes, no | no | force | `always-send` | MVP | yes | |
| never-send | yes, no | no | - | `never-send` | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| raw-value | control plane encoder | raw-value | MVP | Empty for a Kea-defined type |
| kea-name | Kea's option table, or the generated name | - | MVP | |
| used-by | control plane | - | MVP | |

### Validation
- Error: a code the server sets from other settings or the protocol, such as 51, 53 or 82 (E-DHCP-16).
- Error: `type` other than `auto` for a code Kea defines, or `auto` for one it doesn't (E-DHCP-17).
- Error: `value` doesn't parse as `type` (E-DHCP-18), or `vendor-id` missing for `vivso` (E-DHCP-19).
- Error: `force` and `never-send` together (E-DHCP-5).
- Warning: `code` is what a network setting sends, so this one wins where both are set (W-DHCP-6), or option 43 sub-options with no `vendor-class` (W-DHCP-5).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Option sets | common platform object | A list on the network or lease does the same job |
| encapsulate, record-types | Kea `option-def` | `Later`: options of nested spaces or record types |

## /ip/dhcp-server/class

A set of clients, by what they send or where they are.

**Backend:** a Kea client class, `fw-c-<name>`, with a `test` built from the match settings, strings compared as hex so nothing can break out of the expression. Its options, boot fields and lifetimes are the class's own; its limits are the `limits` hook's, in its user context; `drop` makes it part of Kea's `DROP` class. Servers' `allowed-classes`, pools' `classes` and static leases' `classes` name it.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, up to 63 bytes | required | - | `name` | MVP | yes | |
| match | all, any | all | - | `and` or `or` of the tests | MVP | yes | |
| vendor-class | string, up to 255 bytes | none | - | `substring(option[60].hex,0,n)` | MVP | yes | Starts with |
| user-class | string, up to 255 bytes | none | - | `option[77].hex`, with or without RFC 3004's length | MVP | yes | |
| mac-prefix | list of MAC prefixes, up to 32 | none | - | `substring(pkt4.mac,0,n)` | MVP | yes | |
| client-arch | list of int, 0-65535, up to 16 | none | - | `option[93]` | MVP | yes | PXE and UEFI HTTP boot |
| interface | interface name | none | - | `pkt.iface` | MVP | yes | |
| circuit-id | string, text or 0x hex | none | agent-circuit-id | `relay4[1].hex` | MVP | yes | |
| remote-id | string, text or 0x hex | none | agent-remote-id | `relay4[2].hex` | MVP | yes | |
| relay-address | list of IPv4 address, up to 16 | none | - | `pkt4.giaddr` | MVP | yes | |
| expression | string, up to 1024 bytes | none | - | `test`, and-ed with the rest | MVP | yes | Checked by Kea's own parser at commit |
| dhcp-options | list of option names, up to 64 | none | - | `option-data` | MVP | yes | |
| lease-time | duration, 10s-49710d6h28m14s, or unlimited, or server | server | - | `valid-lifetime` | MVP | yes | |
| min-lease-time | duration, 10s-49710d6h28m14s, or unlimited, or server | server | - | `min-valid-lifetime` | MVP | yes | |
| max-lease-time | duration, 10s-49710d6h28m14s, or unlimited, or server | server | - | `max-valid-lifetime` | MVP | yes | |
| offer-lifetime | duration, 1s-1h, or server | server | - | `offer-lifetime` | MVP | yes | |
| next-server | IPv4 address, or none | none | - | `next-server` | MVP | yes | |
| boot-file-name | string, up to 128 bytes | none | - | `boot-file-name` | MVP | yes | UEFI against BIOS boot files is the common use |
| boot-server-name | string, up to 64 bytes | none | - | `server-hostname` | MVP | yes | |
| drop | yes, no | no | - | Kea's `DROP` class | MVP | yes | |
| packet-rate-limit | int, 1-1000000, or unlimited | unlimited | - | `limits` hook `rate-limit` | MVP | yes | Packets a second, all members together |
| lease-limit | int, 1-16777216, or unlimited | unlimited | - | `limits` hook `address-limit` | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| used-by | control plane | - | MVP | |
| active-leases | Kea leases' classes | - | MVP | |
| kea-test | compile | - | MVP | |

### Validation
- Error: no match setting at all (E-DHCP-21), or `expression` over more than one line (E-DHCP-22).
- Error: `dhcp-options` names no option (E-DHCP-9), and the lease time order rules (E-DHCP-10).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| only-in-additional-list, template-test | Kea classes | `Later`: classes evaluated late, or spawning a class per value |
| Classes defined by a hook | Kea `class_cmds` | Classes are config here, applied by reload |

## /ip/dhcp-server/settings

What every DHCPv4 server shares: `kea-dhcp4`'s own settings.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| decline-probation | duration, 0s-365d | 24h | - | `decline-probation-period` | MVP | yes | |
| reclaim-interval | duration, 1s-1d, or none | 10s | - | `expired-leases-processing` `reclaim-timer-wait-time` | MVP | yes | |
| max-reclaim-leases | int, 0-1000000 | 100 | - | `max-reclaim-leases` | MVP | yes | |
| max-reclaim-time | int, 0-100000, ms | 250 | - | `max-reclaim-time` | MVP | yes | |
| unwarned-reclaim-cycles | int, 0-1000 | 5 | - | `unwarned-reclaim-cycles` | MVP | yes | |
| hold-reclaimed-time | duration, 1s-365d, or none | 1h | - | `hold-reclaimed-time` | MVP | yes | |
| flush-reclaimed-interval | duration, 1s-1d, or none | 25s | - | `flush-reclaimed-timer-wait-time` | MVP | yes | |
| lfc-interval | duration, 1s-7d, or none | 1h | - | `lease-database` `lfc-interval` | MVP | yes | `kea-lfc` compacts the memfile |
| lease-checks | none, warn, fix, fix-del, del | warn | - | `sanity-checks` `lease-checks` | MVP | yes | |
| multi-threading | yes, no | yes | - | `multi-threading` `enable-multi-threading` | MVP | yes | |
| thread-pool-size | int, 1-256, or auto | auto | - | `thread-pool-size` | MVP | yes | |
| packet-queue-size | int, 1-65535 | 64 | - | `packet-queue-size` | MVP | yes | |
| parked-packet-limit | int, 0-65535 | 256 | - | `parked-packet-limit` | MVP | yes | |
| socket-type | raw, udp | raw | - | `interfaces-config` `dhcp-socket-type` | MVP | yes | |
| outbound-interface | same-as-inbound, use-routing | same-as-inbound | - | `outbound-interface` | MVP | yes | |
| echo-client-id | yes, no | yes | - | `echo-client-id` | MVP | yes | |
| statistic-sample-count | int, 0-1000 | 20 | - | `statistic-default-sample-count` | MVP | yes | |
| statistic-sample-age | duration, 0s-1d | 0s | - | `statistic-default-sample-age` | MVP | yes | |
| log-level | error, warn, info, debug | warn | - | `loggers` `severity` | MVP | yes | To Kea's own file in its run directory, which status reads |
| log-dhcp | yes, no | no | log-dhcp | `kea-dhcp4.packets`, `.leases`, `.options` and `.alloc-engine` at info | MVP | yes | |
| forensic-log | yes, no | no | - | `legal_log` hook, one file a day | MVP | yes | |
| forensic-log-days | int, 1-3650 | 90 | - | control plane, removing older files | MVP | yes | |
| forensic-request-format | string, up to 1024 bytes | none | - | `request-parser-format` | MVP | yes | |
| forensic-response-format | string, up to 1024 bytes | none | - | `response-parser-format` | MVP | yes | |
| lenient-option-parsing | yes, no | no | - | `compatibility` `lenient-option-parsing` | MVP | yes | |
| ignore-server-identifier | yes, no | no | - | `ignore-dhcp-server-identifier` | MVP | yes | |
| ignore-link-selection | yes, no | no | - | `ignore-rai-link-selection` | MVP | yes | |
| exclude-first-last-24 | yes, no | no | - | `exclude-first-last-24` | MVP | yes | |
| other-server-probe | duration, 1m-7d, or none | 1h | - | control plane | MVP | yes | See Other servers |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | the process and status-get | - | MVP | running, stopped, starting or failed |
| pid | Kea's pid file, checked against the process | - | MVP | |
| uptime | status-get | - | MVP | |
| reloads | status-get `reload` | - | MVP | Seconds since the last reload |
| sockets | status-get | - | MVP | |
| multi-threading, thread-pool-size, packet-queue-size | status-get | - | MVP | |
| config-hash | `config-hash-get` | - | MVP | A hash that isn't what the core recorded after its last reload is drift, and reloaded |
| version | `kea-dhcp4 -v` | - | MVP | |
| last-error | control plane | - | MVP | |
| lease-file | control plane | - | MVP | |
| config-file | the generated file | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| restart | Stops `kea-dhcp4` and starts it again | MVP |
| reclaim | Kea `leases-reclaim` | MVP |
| reset-statistics | Kea `statistic-reset-all` | MVP |

### Validation
- Error: the thread settings with `multi-threading=no`, or the forensic settings with `forensic-log=no` (E-DHCP-5).
- Warning: `lease-checks=del` (W-DHCP-9).

## /ip/pool

A named set of IPv4 ranges for DHCP.

**Backend:** each range is a Kea `pools` entry in the subnet of the network it's in. A pool with `classes`, or a server limiting unknown or BOOTP clients, gets a generated class in `client-classes`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, up to 63 bytes | required | name | control plane | MVP | yes | |
| ranges | list of address ranges or prefixes, up to 64 | required | ranges | `pools` `pool` | MVP | yes | |
| classes | list of class names, up to 16 | none | - | `pools` `client-classes` | MVP | yes | |
| next-pool | pool name or none | none | next-pool | another pool's ranges after this one's | Later | yes | Kea's iterative allocator takes pools in order, so this is a union in order |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| total | computed | total | MVP | |
| used | lease table | used | MVP | |
| available | computed | available | MVP | |
| declined | lease table | - | MVP | |

### Validation
- Error: ranges overlap within a pool or between pools (E-DHCP-23).
- Error: a range lies outside every `/ip/dhcp-server/network`, or runs past one (E-DHCP-24).
- Warning: a range includes the network address, the broadcast address or one of the box's addresses (W-DHCP-7), which a DHCPv6 server's `address-range` is held to as well, against the host parts of the interface's addresses.
- Warning: `gateway=self` on a network that is served only through a relay and that none of the interface's addresses is in (W-DHCP-10): `self` is the box's address on the interface, which is not in the network, so no router is sent for it (A-3952), and the clients get none from it. Name the relay's address as the gateway.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Pools for PPP servers | common platform use | No PPP server role in the agreed path tree |

## /ip/dhcp-relay

A DHCPv4 relay agent on one interface (A-304), for a network whose addresses come from a server elsewhere.

**Backend:** in the core. A UDP socket on port 67 bound to the interface takes clients' broadcasts; a second, on giaddr, takes servers' replies. Each request gets giaddr, one more hop, and this relay's option 82, last, and goes to every server; a request that already has a giaddr is dropped and counted unless `allow-downstream-relays` is set. Each reply from a listed server, which must have come in on the interface the kernel's route to that server leaves by, read from the datagram's `IP_PKTINFO` (anywhere else it is counted in `dropped-wrong-interface` and raised as `dhcp-relay-refused-reply:4/<name>`, A-825), with this relay's giaddr and circuit id, has option 82 taken off and goes to the client: to ciaddr, by broadcast when the client asked or a NAK, or otherwise as a frame to its MAC from a packet socket, as RFC 2131 asks for a client with no address yet. That frame's source is the interface's own IPv4 address: with none, as with giaddr set by hand on an unnumbered interface, the reply is dropped, counted in `dropped-no-address`, logged and raised as the alarm `dhcp-relay-no-address:4/<name>` (A-804). A message whose handling fails inside the relay is dropped and counted in `dropped-fault`, with its stack logged and the alarm `dhcp-relay-fault:4/<name>`, rather than stopping the core. The firewall's implicit rows let both sides through.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, up to 63 bytes | required | name | control plane | MVP | yes | |
| interface | interface name | required | interface | the client side's socket | MVP | yes | |
| servers | list of IPv4 address, up to 8 | required | dhcp-server | where each request goes | MVP | yes | |
| giaddr | IPv4 address, or auto | auto | local-address | giaddr | MVP | yes | |
| max-hops | int, 1-16 | 4 | - | the hops field | MVP | yes | |
| allow-downstream-relays | yes, no | no | - | whether a request that already has a giaddr is relayed | MVP | yes | A-1227. A client on the segment can put any address in giaddr and the server answers it, so by default such a request is dropped. Set it on a segment with relays below this one |
| add-agent-info | yes, no | yes | add-relay-info | option 82 | MVP | yes | |
| circuit-id | string, text or 0x hex, or interface, none | interface | relay-info-circuit-id | sub-option 1 | MVP | yes | |
| remote-id | string, text or 0x hex, or none | none | relay-info-remote-id | sub-option 2 | MVP | yes | |
| agent-info-policy | replace, keep, drop | replace | relay-info-policy | | MVP | yes | |
| link-selection | yes, no | no | - | sub-option 5 (RFC 3527), and giaddr toward the first server | MVP | yes | |
| server-id-override | yes, no | no | - | sub-option 11 (RFC 5107) | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | the relay | - | MVP | running, waiting-for-interface, waiting-for-address, disabled, `failed` with the reason, or `invalid-agent-id` with the value |
| listening-on | the relay's sockets | - | MVP | |
| requests, replies | counters | - | MVP | |
| dropped-hops, dropped-malformed, dropped-unknown-server, dropped-send, dropped-agent-info | counters | - | MVP | Nothing is dropped without a count |
| dropped-downstream-relay | counter | - | MVP | Requests dropped for carrying a giaddr while allow-downstream-relays is off |
| dropped-no-address, dropped-fault | counters | - | MVP | Each raises an alarm for ten minutes (A-804) |
| dropped-wrong-interface | counter | - | MVP | A reply from a server's address that came in on an interface other than the one the route to the server leaves by. Raises the alarm `dhcp-relay-refused-reply:4/<name>` for ten minutes (A-825) |
| last-request, last-reply | the relay | - | MVP | |
| giaddr | the relay | - | MVP | |

### Validation
- Error: two relays on one interface (E-RELAY-1), a server that's the relay's own giaddr (E-RELAY-3), or one that isn't unicast (E-RELAY-6).
- Error: the option 82 settings with `add-agent-info=no` (E-DHCP-5).
- Error: a DHCP server answering directly on the same interface (E-DHCP-2, on the server).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| vrf | common platform property | `Later`, with VRF |
| Relaying to a server by broadcast on another interface | common relay feature | A relay sends to named servers |

## /ip/dns

The resolver.

**Backend:** unbound 1.25.2, run by the core's `dns` subsystem when the daemon has `--dns-dir`, from a config the core writes whole and checks with `unbound-checkconf` before a commit applies it (A-252). unbound runs as `unbound`, daemonized, so a restart of the core leaves it answering, and chrooted into that directory (A-252): the config, the trust anchor, the TLS bundle and the control socket are all inside it, so a compromised unbound sees nothing else. `unbound-control` talks to it over that unix socket, which needs no certificates. Measured: `/proc/<pid>/root` is the directory, and forwarding, DNSSEC, DoT upstream, `fast_reload` and a restart all work chrooted. A change is applied with `fast_reload`, which reads the new config in a thread of its own and swaps it in: answers carry on and the cache stays, measured, so these settings are `yes`. What `fast_reload` can't change needs a restart, shown as `restart`: unbound refuses `fast_reload` when `interface` changes, measured on 1.25.2, and `reload_keep_cache` didn't bind a new address either, so listening, the port, source addresses, the user and the TLS bundle restart it, and the cache empties. If unbound refuses `fast_reload` for anything else, the core restarts it instead and says so in `last-reload`.

**Everything is in the config file.** `fast_reload` drops what `unbound-control` added at runtime, measured: a `local_datas` record and a `forward_add` zone were gone after one. So records, forwards and exceptions are never added live on their own: each is written to the config and applied with `fast_reload`, and nothing is lost to the next reload. Lease names, when the DHCP server is built, go the same way (see [Applying records](#applying-records)).

**Waiting.** With `mode=forward` and no servers, as on a fresh box with no row, unbound isn't started, and `state` says it's waiting, rather than recursing from the root on its own. A server a WAN client learned, with `use-dynamic-servers=yes`, ends the wait, and the wait comes back when the last lease or session ends.

**Dynamic servers (A-480).** A DHCPv4, DHCPv6, PPPoE or L2TP client with `use-peer-dns` publishes the servers it learned as dynamic rows of [`/ip/dns/dynamic-server`](#ipdnsdynamic-server), named for the client, while its lease or session lasts. They're written to the root `forward-zone` after `servers`, each address once, and applied with `fast_reload`, so a lease gained or lost keeps the cache. unbound doesn't ask its forwarders in the order written: it picks among those whose round-trip time is near the best, so "first" means listed first, not asked first. A PPP client with `use-peer-dns=exclusively` leaves `servers` out while it's up. With `use-tls=yes` a learned server has no TLS name, so it isn't used, and its row says why.

**The trust anchor and the TLS bundle.** At each apply the core copies the root's key from `/usr/share/dnssec-root/trusted-key.key`, which is on the read-only root, to `trust/root.key` in the chroot if it isn't there, owned by `unbound`, which then keeps it current by RFC 5011, so it isn't overwritten. The TLS bundle `tls-cert-bundle` names is copied to `tls/ca.crt` in the chroot at each apply, and a different source restarts unbound, which reads it at start (A-252).

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| disabled | yes, no | no | - | service state | MVP | restart | A-530. `no` turns the DNS server off for a network with its own: unbound stops, nothing listens, no lease names (every lease `off`), and the box is only a client, its own lookups in resolv.conf going to the configured and learned servers over plain DNS, following them as they change |
| mode | forward, recursive | forward | - | forward: `forward-zone` for `.`; recursive: no root forward zone | MVP | yes | Recursion vs forwarding |
| servers | list of `address[@port][#tls-name]` | empty | servers | `forward-addr` in `forward-zone` name `.` | MVP | yes | IPv4 and IPv6 alike, stored in one spelling (D-76). With `use-tls` and no port, 853 |
| use-dynamic-servers | yes, no | yes | - | `/ip/dns/dynamic-server` rows added to the root `forward-addr` list, after `servers` | MVP | yes | What the DHCP, DHCPv6, PPPoE and L2TP clients with `use-peer-dns` learned (A-480). Nothing is learned unless a client asks, as `use-peer-dns` is `no` by default. Measured on both families: a lease's server answered through the box while the lease lasted and not after it ended, and with `no` it never did (T-DNS-9) |
| use-tls | yes, no | no | - | `forward-tls-upstream` for `.` | MVP | yes | DNS over TLS upstream. Measured: answers came over port 853 and nothing went to 53, on both families, and a server whose certificate didn't name the `#tls-name` got no answer through (T-DNS-7) |
| tls-cert-bundle | string: `system`, or a file's path | system | - | `tls-cert-bundle` | MVP | restart | `system` is the daemon's `--dns-cert-bundle`, `/etc/ssl/certs/ca-certificates.crt` |
| trusted-certs | list of certificate names | empty | - | `tls-cert-bundle`, a file the core writes: the bundle, then the trusted rows | MVP | restart | For an upstream whose certificate a private CA signed Only an enabled row marked `trusted` counts: a disabled one, or one that isn't trusted, gives no CA, and a connection that depended on it fails. |
| tls-use-sni | yes, no | yes | - | `tls-use-sni` | Later | restart | |
| tcp-upstream | yes, no | no | - | `tcp-upstream` | MVP | yes | MVP with `use-tcp` on a forward, as the audit found |
| dnssec | yes, no | yes | - | `module-config: "validator iterator"` and `auto-trust-anchor-file` | MVP | restart | The root key is kept in the DNS directory, not on the read-only root. The module list is read only as unbound starts: `fast_reload` kept the modules it had when `dns64` was added and taken out, measured, so a change of it is a restart |
| dnssec-insecure-domains | list of `domain[,expiry]`, expiry a date or a time in UTC | empty | - | `domain-insecure` | MVP | yes | A negative trust anchor, for a signed zone that's broken upstream. One whose expiry has passed is left out of the config, and the next pass applies that with no commit. Measured: a tampered zone under a trust anchor answered with the exception in force, not validated, and failed with it expired. A trust anchor for the domain itself wins over it, as unbound's docs say and as measured, so that's W-DNS-8 |
| trust-anchors | list of DS or DNSKEY records | empty | - | `trust-anchor` | MVP | yes | For a privately signed zone. Was `Later` as private trust anchors, and T-DNS-6 needs one to prove validation with no internet (A-252) |
| ede | yes, no | yes | - | `ede` | MVP | yes | RFC 8914 extended errors. Measured: a bogus answer's SERVFAIL said `6 (DNSSEC Bogus)` to dig |
| dnssec-permissive | yes, no | no | - | `val-permissive-mode` | Later | yes | |
| dnssec-log-level | int, 0-2 | 0 | - | `val-log-level` | Later | yes | |
| cache-size | size | 4194304 | cache-size | `msg-cache-size` | MVP | yes | 4 MiB |
| rrset-cache-size | size | 8388608 | cache-size | `rrset-cache-size` | MVP | yes | 8 MiB, a Flintwall default. Unbound's default is 4m. Keep it about twice the message cache |
| key-cache-size | size | 4194304 | - | `key-cache-size` | MVP | yes | Memory for DNSSEC keys. A change empties the cache |
| neg-cache-size | size | 1048576 | - | `neg-cache-size` | MVP | yes | Memory for proofs of non-existence, which `aggressive-nsec` answers from. A change empties the cache |
| cache-min-ttl | duration, 0s-1d | 0s | - | `cache-min-ttl` | MVP | yes | Above 0 breaks low-TTL records |
| cache-max-ttl | duration, 1s-365d | 1d | cache-max-ttl | `cache-max-ttl` | MVP | yes | |
| cache-max-negative-ttl | duration, 1s-365d | 1h | - | `cache-max-negative-ttl` | MVP | yes | |
| prefetch | yes, no | no | - | `prefetch` | MVP | yes | |
| prefetch-key | yes, no | no | - | `prefetch-key` | MVP | yes | Fetches a zone's DNSSEC keys again before they expire |
| serve-expired | yes, no | no | - | `serve-expired` | MVP | yes | RFC 8767, so a WAN failover doesn't break every cached name. Off by default |
| serve-expired-client-timeout | duration, 0s-1m | 1800ms | - | `serve-expired-client-timeout`, in milliseconds | MVP | yes | What a client waits for a fresh answer before an expired one |
| serve-expired-ttl | duration, 0s-365d | 1d | - | `serve-expired-ttl` | MVP | yes | With `serve-expired`: how long past expiry a record may be answered from. `0s` has no limit. W-DNS-17 when set with `serve-expired` off |
| minimal-responses | yes, no | yes | - | `minimal-responses` | MVP | yes | |
| qname-minimisation | yes, no | yes | - | `qname-minimisation` | MVP | yes | |
| qname-minimisation-strict | yes, no | no | - | `qname-minimisation-strict` | MVP | yes | No fall back to the full name when a server errors on a short one |
| ratelimit | int, 0-2147483647 | 0 | - | `ratelimit` | MVP | yes | Queries a second upstream for one zone, 0 is off. Marked experimental upstream |
| ratelimit-size | size | 4194304 | - | `ratelimit-size` | MVP | yes | Counters for `ratelimit` |
| ratelimit-for-domain | list of `name queries-a-second` | empty | - | `ratelimit-for-domain` | MVP | yes | A limit for one zone, over `ratelimit`; `0` is none for that zone. Marked experimental upstream |
| ratelimit-below-domain | list of `name queries-a-second` | empty | - | `ratelimit-below-domain` | MVP | yes | A limit for each name below a zone. Marked experimental upstream |
| ip-ratelimit | int, 0-2147483647 | 0 | - | `ip-ratelimit` | MVP | yes | Per client. Excess is dropped without reply. Marked experimental upstream |
| ip-ratelimit-size | size | 4194304 | - | `ip-ratelimit-size` | MVP | yes | Counters for `ip-ratelimit` |
| ip-ratelimit-factor | int, 0-2147483647 | 10 | - | `ip-ratelimit-factor` | MVP | yes | A client may exceed `ip-ratelimit` by this factor while the request list is over half full before it is limited; `0` limits at `ip-ratelimit` always |
| edns-buffer-size | int, 512-65535 | 1232 | - | `edns-buffer-size` | MVP | yes | |
| max-udp-packet-size | int, 512-65535 | 1232 | max-udp-packet-size | `max-udp-size` | MVP | yes | |
| listen-address | list of IP addresses, or `<interface>` or `<interface>@<pool>` (A-107) | empty | - | `interface:` | MVP | restart | Empty means loopback only. Clients are never served until an address is named. An interface's name is given to unbound as it is, which takes its addresses when it starts. `<interface>@<pool>` waits for `/ipv6/pool` and is refused until then (E-DNS-4) |
| port | int, 1-65535 | 53 | - | `port` | MVP | restart | |
| do-ip4 | yes, no | yes | - | `do-ip4` | MVP | restart | E-DNS-25 when this and `do-ip6` are both off |
| do-ip6 | yes, no | yes | - | `do-ip6` | MVP | restart | E-DNS-25. Off with `do-ip4` on is an IPv4-only resolver; read back on both families |
| do-udp | yes, no | yes | - | `do-udp` | MVP | restart | E-DNS-27 when this and `do-tcp` are both off |
| do-tcp | yes, no | yes | - | `do-tcp` | MVP | restart | E-DNS-26 with `dot-server` or `doh-server` on, as both run over TCP; E-DNS-27 |
| outgoing-address | list of IP addresses, or `<interface>` or `<interface>@<pool>` (A-107) | any | - | `outgoing-interface` | MVP | restart | Source address for upstream queries. An interface stands for the addresses `/ip/address` gives it, as unbound takes only addresses here |
| num-threads | int, 1-64 | 1 | - | `num-threads` | MVP | restart | Left at 1: enough for a home or small office. Each thread has its own request list and sockets, so memory and open files grow with it (W-DNS-16). Not sized from the cores: a change of hardware must not change what the box does |
| max-concurrent-queries | int, 1-1048576 | 2048 | max-concurrent-queries | `num-queries-per-thread` | MVP | restart | Per thread, so memory grows with `num-threads` too |
| outgoing-range | int, 16-65536 | 4096 | - | `outgoing-range` | MVP | restart | Sockets per thread open to ask upstream; each is an open file |
| neighbour-aaaa | yes, no | yes | - | the registrar's neighbour-table method | MVP | yes | A-305's second half: for a host with a static IPv4 lease, the global IPv6 addresses (unicast, not link-local) the neighbour table shows for its MAC, under the host's name (A-486) |
| neighbour-aaaa-hold | duration, 1s-30d | 1h | - | the registrar | MVP | yes | How long an address has been in use before it's registered. In use is REACHABLE, or confirmed by the kernel within this time (A-532); an address is named only while in use, and one out of use for longer than this starts again. `/ipv6/nd` `dns-register` switches the method per interface (A-533) |
| neighbour-aaaa-max | int, 1-64 | 4 | - | the registrar | MVP | yes | The most addresses registered for one host, the longest-held first. One a lease or a registration already names doesn't count |
| hide-identity | yes, no | yes | - | `hide-identity` | MVP | yes | Flintwall default. Unbound's default is no |
| hide-version | yes, no | yes | - | `hide-version` | MVP | yes | Flintwall default. Unbound's default is no |
| harden-glue | yes, no | yes | - | `harden-glue` | MVP | yes | Written as set; unbound\'s own default when not |
| harden-dnssec-stripped | yes, no | yes | - | `harden-dnssec-stripped` | MVP | yes | Written as set; unbound\'s own default when not |
| harden-below-nxdomain | yes, no | yes | - | `harden-below-nxdomain` | MVP | yes | Written as set; unbound\'s own default when not |
| harden-referral-path | yes, no | no | - | `harden-referral-path` | MVP | yes | Written as set; unbound\'s own default when not |
| harden-algo-downgrade | yes, no | no | - | `harden-algo-downgrade` | MVP | yes | Written as set; unbound\'s own default when not |
| use-caps-for-id | yes, no | no | - | `use-caps-for-id` | MVP | yes | Written as set; unbound\'s own default when not |
| aggressive-nsec | yes, no | yes | - | `aggressive-nsec` | MVP | yes | Written as set; unbound\'s own default when not |
| deny-any | yes, no | no | - | `deny-any` | MVP | yes | Written as set; unbound\'s own default when not |
| unwanted-reply-threshold | int, 0 is off | 0 | - | `unwanted-reply-threshold` | MVP | yes | Written as set; unbound\'s own default when not |
| rebind-protection | yes, no | yes | - | `private-address` | MVP | yes | A-940. Strips private addresses from an upstream's answer, on both families: the built-in list is 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, ::/128, ::1/128, `::ffff:0:0/96` (IPv4 mapped; unbound matches an AAAA against IPv6 ranges only), fc00::/7 and fe80::/10. The documentation ranges aren't in it (A-941). With `dns64-prefix` set, or a NAT64 prefix advertised with `/ipv6/nd` `pref64` (any of its lengths, RFC 6052), each IPv4 range stripped is stripped under that prefix too (`64:ff9b::a00:0/104` for 10.0.0.0/8), in the main resolver and in every view, as an address there is a way to that IPv4 host through the NAT64 gateway; a public IPv4 address under the prefix passes, and unbound's own synthesised answers are made after the list is applied (A-3000). On by default. Records the box serves itself (`/ip/dns/static`, leases, blocklist answers) are never stripped, as unbound only checks what an upstream returned |
| rebind-extra-prefixes | list of prefixes, either family | empty | - | `private-address`, after the built-in list | MVP | yes | A-941. A network the site keeps inside that is on a public or documentation range. Adds to the built-in list and can't remove from it: an internal name that must answer with a private address is a `rebind-allow-domains` entry |
| rebind-protect-own-networks | yes, no | yes | - | `private-address`, one per enabled `/ip/address` prefix | MVP | yes | A-1356. The box's own networks join the strip list, masked and once each, so a site numbered from a public or documentation block is protected without listing it in `rebind-extra-prefixes`. Rendered from the effective config, so an address a DHCP or PPP client bound counts once bound, a disabled row and a pool piece not yet given don't, and an address change reloads unbound with `fast_reload`. Names under `rebind-allow-domains` and forwards with `allow-private` are still exempt (W-DNS-15 says when that lets an own network through). Does nothing with `rebind-protection` off. The views' unbounds take it too |
| rebind-allow-domains | list of domains | empty | - | `private-domain` | MVP | yes | Each name and everything under it may answer with private addresses. The root and wildcards are refused by the type. Each `/ip/dns/forward` row with `allow-private=yes` is excepted automatically, and is written once if also listed here. With `dnssec` on, a signed zone whose answer holds a private address is SERVFAIL unless excepted, as unbound's validator marks it bogus (A-940) |
| log-queries | yes, no | no | - | `log-queries` | MVP | yes | To syslog, for topic `dns` |
| log-replies | yes, no | no | - | `log-replies` | MVP | yes | Every answer to syslog, with the client, the name and the time taken |
| log-servfail | yes, no | no | - | `log-servfail` | MVP | yes | |
| log-local-actions | yes, no | no | - | `log-local-actions` | MVP | yes | Every answer from the box's own records, blocklists and local zones to syslog |
| verbosity | int, 0-2 | 1 | - | `verbosity` | MVP | yes | Capped at 2: unbound's higher levels log every query and flood the log |
| extended-statistics | yes, no | yes | - | `extended-statistics` | MVP | yes | Flintwall default, needed for the rcode, type and transport status fields |
| rpz | list of feeds | empty | - | `rpz:` clause | Omitted | - | Replaced by [`/ip/dns/blocklist`](#ipdnsblocklist), by A-310, with feeds in hosts, domain-list and RPZ formats |
| blocklist-allow | list of DNS names | empty | - | an `rpz:` zone of `rpz-passthru` records, first of the RPZ zones | MVP | yes | Each name and everything under it is never blocked. unbound applies RPZ zones in config order and the first match decides, measured: an allowed name answered while its neighbour stayed blocked (T-DNS-12) |
| dns64-prefix | IPv6 prefix of length 96 | none | - | `dns64-prefix`, `dns64` in `module-config` | MVP | restart | Empty is off. With it, `dns64` is put ahead of the validator in `module-config`, and a name with only an A record gets a synthesised AAAA under the prefix. Read back on both transports. A client that checks DNSSEC itself fails on a synthesised answer. A restart, as the module list is read only at start |
| dot-server | yes, no | no | - | `interface: <address>@<dot-port>` for each encrypted listen address and loopback, `tls-port`, `tls-service-pem`, `tls-service-key` | MVP | restart | DNS over TLS to clients, by A-309, under `/ip/dns/access` as plain DNS is. unbound reads the key only at start, so it's in the start part of the config. Measured on both families with kdig checking the certificate (T-DNS-10) |
| dot-port | int, 1-65535 | 853 | - | `tls-port` and the `@port` of each DoT interface | MVP | restart | |
| doh-server | yes, no | no | - | `interface: <address>@<doh-port>`, `https-port`, with the TLS service key | MVP | restart | DNS over HTTPS, RFC 8484, by A-309. Alpine's build has nghttp2. Measured on both families with kdig's POST and curl's GET (T-DNS-10) |
| doh-port | int, 1-65535 | 443 | - | `https-port` and the `@port` of each DoH interface | MVP | restart | |
| doh-endpoint | path | /dns-query | - | `http-endpoint` | MVP | restart | |
| doh-max-streams | int, 1-65536 | 100 | - | `http-max-streams` | MVP | restart | HTTP/2 streams at once on one connection |
| doh-query-buffer-size | size | 4194304 | - | `http-query-buffer-size` | MVP | restart | Over every connection |
| doh-response-buffer-size | size | 4194304 | - | `http-response-buffer-size` | MVP | restart | Over every connection |
| encrypted-listen-address | list of IP addresses, or `<interface>` or `<interface>@<pool>` (A-107) | empty | - | the addresses DoT and DoH `interface:` lines name | MVP | restart | Empty is `listen-address`. Loopback always has them, so the box can test itself |
| service-certificate | `management`, or a `/system/certificate` name | management | - | `tls-service-pem` and `tls-service-key`, copied into the chroot with the key readable by unbound alone | MVP | restart | `management` is the box CA's certificate for the box's own names. A row's certificate can be imported from a PEM file, issued by the box CA, or come from ACME. A new certificate, as at a renewal, restarts unbound, which reads it only at start, measured. While it has no certificate and key yet, plain DNS goes on and status says why |
| doh-upstream | list of `https://` URLs | empty | use-doh-server | a forwarder on loopback, `flintwalld doh-forwarder`, which the root `forward-zone` sends to, with `do-not-query-localhost: no` | MVP | yes | DoH upstream, by A-309. Asked in order, each for `doh-upstream-timeout`. Its certificate is checked against `tls-cert-bundle` and `trusted-certs`, as DoT upstream's is. With it, `servers` and learned servers aren't used (W-DNS-10). The forwarder runs as unbound's user in a session of its own, so a restart of the core leaves it answering, measured (T-DNS-11) |
| doh-upstream-addresses | list of `name=address` | empty | - | the addresses the forwarder dials for a URL's host | MVP | yes | The forwarder can't ask unbound, which is asking it, so a URL's host is an address or has one here (E-DNS-17) |
| doh-upstream-method | post, get | post | - | RFC 8484's POST, or GET with `?dns=` | MVP | yes | Both measured against unbound's own DoH (T-DNS-11) |
| doh-upstream-timeout | duration, 100ms-1m | 5s | - | per upstream, before the next is asked | MVP | yes | No answer from any is SERVFAIL to unbound |
| doh-upstream-max-queries | int, 1-65536 | 256 | - | the forwarder's cap on queries being answered at once | MVP | yes | Past it a query gets SERVFAIL at once (A-1091). Each query is a goroutine and an HTTPS request that can wait the whole timeout |
| doh-upstream-backoff | duration, 1s-1h | 30s | - | how long an upstream that failed three queries in a row is left alone | MVP | yes | Others are asked meanwhile; when all are down all are still tried, so one that returns is used at once (A-1091) |
| doh-forwarder-port | int, 1-65535 | 5300 | - | the forwarder's port on 127.0.0.1, and the root's `forward-addr` | MVP | restart | Restarts the forwarder alone |
| custom-server | multi-line text | empty | - | lines written as they are at the end of the `server:` clause | MVP | yes | Unsupported escape hatch (W-DNS-18): can undo any setting, the hardening defaults included. Needs the `dns-raw` permission. A clause header (E-DNS-29) and the directives in the list below (E-DNS-28) are refused. Checked by `unbound-checkconf` at commit, run as the resolver's account |
| custom-toplevel | multi-line text | empty | - | written as it is after the rest of the config | MVP | yes | Unsupported escape hatch (W-DNS-18), for whole clauses such as `stub-zone:`. Needs the `dns-raw` permission. The directives in the list below are refused (E-DNS-28). Checked by `unbound-checkconf` at commit, run as the resolver's account |

**Custom config.** `custom-server` is written inside `server:`, at its end and ahead of `remote-control:`, so its lines can't land in another clause; `custom-toplevel` is written last, after the forward zones and the lease records, so its text starts clauses of its own. Both are written as they are with no file between, as `include:` would only move the text. Neither is supported: a commit with either set warns (W-DNS-18) that it can undo the hardening defaults, and `unbound-checkconf` at commit is the only check of what they mean.

**Who may set them, and what they may hold.** Setting either field needs the `dns-raw` permission, which means root on the box: the text steers a daemon that starts as root, and a path rule on `/ip/dns` is not enough. It is a permission of its own, not `shell`, so a group can be given the resolver's text without a shell, and a token never holds it. The check is made when a candidate is staged and again at commit, against the running config, so an import or a restored candidate meets it too; a rollback to an earlier revision, and the box's own commits, do not. These directives are refused in either field for everyone, the permission included, because Flintwall sets what they would change, or they read or run something outside the resolver: `include`, `include-toplevel`, `username`, `chroot`, `directory`, `pidfile`, `logfile`, `python-script`, `dynlib-file`, `control-interface` and `module-config` (E-DNS-28). A line is read the way unbound reads it, word by word, so a directive after another on the same line is found too. Only a comment that begins its line is skipped. A clause header inside `custom-server` is refused (E-DNS-29): whole clauses go in `custom-toplevel`. `unbound-checkconf` runs as the resolver's account, so what the text asks it to read is limited to what that account can read, and its output is shown only to an actor holding `dns-raw`: any other sees that the check refused and nothing of what it printed.

**Easy to add next.** Blocklists (A-310) are an `rpz:` clause or local zones of the block types `/ip/dns/static` already writes. Lease names add to the same config (see [Applying records](#applying-records)), and dynamic servers to the root `forward-zone`.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | `unbound-control status` | - | MVP | running, stopped, disabled, or waiting with why. `not run` with why when the core has no directory for unbound (`--dns-dir`), as a test core may not: `/ip/dns` then has no effect, and says so (A-776) |
| pid | `unbound-control status` | - | MVP | |
| version | `unbound-control status` | - | MVP | |
| uptime | `time.up` | - | MVP | |
| last-reload | control plane | - | MVP | start, fast_reload or restart, and when. A refused fast_reload says what unbound said |
| dynamic-servers | `/ip/dns/dynamic-server` rows, against the running config | dynamic-servers | MVP | Each server, the client that learned it, and whether it's used now or why not |
| blocked | `num.rpz.action.*` | - | MVP | Answers the blocklists and the allowlist decided, by action. unbound counts RPZ by action and not by zone, measured on 1.25.2, so per-feed hits are in the log, with `log=yes` naming the feed, and each feed's status counts its names |
| queries-total | `total.num.queries` | - | MVP | Read with `stats_noreset`. `stats` resets counters and is never used |
| queries-per-second | delta of `total.num.queries` | - | MVP | Between two reads |
| cache-hits | `total.num.cachehits` | - | MVP | |
| cache-misses | `total.num.cachemiss` | - | MVP | |
| cache-hit-ratio | computed | - | MVP | |
| prefetches | `total.num.prefetch` | - | MVP | Cheap, so MVP |
| expired | `total.num.expired` | - | MVP | Answers from expired records, with `serve-expired` |
| cache-used | `mem.cache.message`, `mem.cache.rrset` | cache-used | MVP | |
| cache-entries | `msg.cache.count`, `rrset.cache.count` | - | MVP | |
| recursion-time | `total.recursion.time.median` | - | MVP | |
| requests-current | `total.requestlist.current.all` | - | MVP | |
| requests-exceeded | `total.requestlist.exceeded` | - | MVP | Queries dropped as the request list was full: the resolver being silent |
| requests-overwritten | `total.requestlist.overwritten` | - | MVP | |
| rcode-counts | `num.answer.rcode.*` | - | MVP | Needs `extended-statistics` |
| query-type-counts | `num.query.type.*` | - | MVP | Needs `extended-statistics` |
| queries-tcp, queries-tls, queries-https, queries-ipv6, queries-tcp-out, queries-udp-out, queries-edns, queries-edns-do | `num.query.tcp`, `.tls`, `.https`, `.ipv6`, `.tcpout`, `.udpout`, `.edns.present`, `.edns.DO` | - | MVP | Whether clients use IPv6, TCP, DoT or DoH at all, and how unbound asks upstream. `num.query.tls.resume` is Later |
| dnssec-secure | `num.answer.secure` | - | MVP | |
| dnssec-bogus | `num.answer.bogus` | - | MVP | |
| ratelimited | `num.query.ratelimited`, `num.queries_ip_ratelimited` | - | MVP | |
| upstreams | `dump_infra` | - | MVP | Each server unbound has asked, by zone: round-trip time, timeout, timeouts by type, EDNS, and lameness. The fields aren't documented, so a line that doesn't parse is shown as unbound wrote it |
| insecure-domains | `list_insecure` | - | MVP | Each with its expiry |
| missing-listen-addresses | the kernel's addresses | - | MVP | Literal `listen-address` or `encrypted-listen-address` entries the box does not hold: no interface has them, or duplicate address detection has not finished or failed. With `ip-freebind` unbound starts anyway and nothing answers there, so the alarm `dns-listen-address-missing` says so (A-3953) |
| encrypted-listeners | `ss -ltnp`, unbound's own sockets on `dot-port` and `doh-port` | - | MVP | What the kernel says unbound has open for DoT and DoH, not what the config asked for |
| service-certificate-fingerprint | the certificate written for unbound | - | MVP | SHA-256 of the leaf, as `/system/certificate` and OpenSSL give it, or why there's none yet |
| doh-forwarder | its pid file and `/proc` | - | MVP | Running with its pid and the last thing it logged, stopped, or not running though `doh-upstream` is set |
| unwanted | `unwanted.queries`, `unwanted.replies` | - | Later | |
| unsupported-config | control plane | - | Later | With `custom-server` and `custom-toplevel` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| flush-cache | `unbound-control flush_zone .` | MVP |
| flush-name | `unbound-control flush <name>` | MVP |
| flush-zone | `unbound-control flush_zone <zone>` | MVP |
| flush-bogus | `unbound-control flush_bogus`, after a DNSSEC problem is fixed | MVP |
| flush-negative | `unbound-control flush_negative`, after an NXDOMAIN problem is fixed | MVP |
| lookup-path | `unbound-control lookup <name>`, showing the name servers that would be used | Later |

Lookups against any server are in `/tool/dns-lookup`, see [system.md](system.md).

### Validation
- **E-DNS-2:** `use-tls=yes` with a server that has no `#tls-name`.
- **E-DNS-3:** `cache-min-ttl` above `cache-max-ttl`.
- **E-DNS-4:** an `<interface>@<pool>` listen or source address, which waits for `/ipv6/pool`.
- Error: `unbound-checkconf` rejects the generated config, at the commit's check, with what it said.
- **W-DNS-1:** `use-tls=no` while `dnssec=no`, as answers are neither private nor authenticated.
- **W-DNS-2:** `ratelimit` or `ip-ratelimit` is set. Upstream marks both experimental.
- **W-DNS-3:** `listen-address` is set and `/ip/dns/access` has no allow entries, so clients are refused.
- **W-DNS-8:** a `dnssec-insecure-domains` entry for a domain with a trust anchor of its own, which wins.
- **E-DNS-16:** `dot-server` or `doh-server` with a `service-certificate` that's missing, disabled, a trusted CA, or has no key.
- **E-DNS-17:** a `doh-upstream` URL whose host is a name with no address in `doh-upstream-addresses`.
- **E-DNS-18:** two of `port`, `dot-port`, `doh-port` and, with `doh-upstream`, `doh-forwarder-port` are the same.
- **W-DNS-10:** `doh-upstream` with `servers`, which then aren't used.
- **W-DNS-11:** `dot-server` or `doh-server` with no listen address, so only loopback has them.
- **W-DNS-19:** A-3953. A literal `listen-address` or `encrypted-listen-address` is no address of an enabled `/ip/address` row. `{address} is not an address of any /ip/address row here: the resolver starts anyway and answers on it only once the box holds it (an address from DHCP, a router advertisement or a pool counts when it arrives). Check it for a typing error`
- **W-DNS-14:** `rebind-allow-domains` or `rebind-extra-prefixes` is set and `rebind-protection` is off, so it does nothing.
- **E-DNS-25:** `do-ip4` and `do-ip6` are both off. `do-ip4 and do-ip6 are both off, so unbound would neither answer nor ask over any address: leave one on`
- **E-DNS-26:** `do-tcp` is off with `dot-server` or `doh-server` on, which run over TCP. `{field} is on, and DNS over TLS and HTTPS run over TCP: turn do-tcp on, or {field} off`
- **E-DNS-27:** `do-udp` and `do-tcp` are both off. `do-udp and do-tcp are both off, so unbound would neither answer nor ask: leave one on`
- **W-DNS-16:** `num-threads` above 1. `num-threads is {n}: each thread has its own request list of max-concurrent-queries and its own outgoing-range sockets, so memory and open files are about {n} times a single thread's. One thread serves a home or small office`
- **W-DNS-17:** `serve-expired-ttl` is set and `serve-expired` is off. `serve-expired-ttl is set and serve-expired is off, so it does nothing`
- **E-DNS-28:** `custom-server` or `custom-toplevel` holds one of `include`, `include-toplevel`, `username`, `chroot`, `directory`, `pidfile`, `logfile`, `python-script`, `dynlib-file`, `control-interface`, `module-config`. `{field} line {n}: {word} reaches outside the resolver (files, the account it runs as, where it is confined, or code to load), and Flintwall sets those itself: remove it`
- **E-DNS-29:** `custom-server` holds a clause header. `{field} line {n}: {word} starts a clause, and this text is inside the server clause: put whole clauses in custom-toplevel`
- **W-DNS-18:** `custom-server` or `custom-toplevel` is set. `custom-server and custom-toplevel are written into unbound's config as they are, unsupported: they can undo the hardening defaults and any other setting here, and only unbound's own config check looks at them`
- **W-DNS-15:** A-1356. `rebind-protect-own-networks` is on, the box has an enabled address outside the built-in list (a public or documentation block), and a name is exempt from rebinding protection by `rebind-allow-domains` or a forward with `allow-private`: names under it can answer with an address on that network, which every other name is stripped of.
- No error for `mode=forward` with no servers: the singleton is checked on a fresh box too, so it waits instead (A-252).
- Warning, not built: `dnssec=yes` and the clock has never synchronised, as validation fails on a wrong clock. Waits for `/system/ntp`.
- Error, not built: `listen-address` on no interface. An interface's name is valid before it exists, as everywhere else (A-31's waiting state), and an address unbound can't bind fails the start with unbound's own message.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| allow-remote-requests | common platform property | Replaced by `/ip/dns/access`, so access cannot be a single global switch |
| Extra lifetime on aliases filled from DNS answers | Common platform feature | Tied to filling aliases from answers. unbound's `ipset` module fills ipset, not nftables sets, and Alpine's build lacks `--enable-ipset` anyway |
| query-server-timeout, query-total-timeout | common platform properties | No direct unbound equivalent |
| max-concurrent-tcp-sessions | common platform property | Reachable through `custom-server` |
| mdns-repeat-ifaces | common platform property | mDNS repeating is not part of unbound |
| vrf | common platform property | No VRF path in the agreed tree |
| dnscrypt | unbound | Not built into the Alpine package, as its APKBUILD shows |
| client subnet | unbound's `subnetcache` module | Built in Alpine's package. It sends part of each client's address upstream, a privacy leak, so it stays out of `module-config` |
| cachedb | unbound's Redis cache | Built in Alpine's package. No Redis on the box |
| unblock-lan-zones, insecure-lan-zones | unbound | Global switches that upstream advises against for a network resolver. `/ip/dns/forward` handles each reverse zone precisely |
| interface-automatic | unbound | Marked experimental, and it listens on every current and future interface, which contradicts explicit binding |
| http-notls-downstream | unbound | DoH without TLS, for a proxy in front. There's no proxy on the box, and plain HTTP to clients would undo what DoH is for |
| tls-ciphers, tls-ciphersuites, tls-protocols, pad-responses, pad-queries, tls-session-ticket-keys | unbound | Later, as the audit found: the defaults are right (TLS 1.2 and 1.3, RFC 7830 padding on). Reachable through `custom-server` when that's built |
| DoH upstream per forward zone | common platform feature | A forward zone takes DoT. The forwarder serves the root only; a per-zone one would be another forwarder port, Later |
| All other unbound options | unbound.conf(5) | Reachable through the custom escape hatch, unsupported, `Later` |
| Web and SOCKS proxy | common platform features | Whole feature omitted |

## /ip/dns/static

Local DNS records. The reference deployment has about 65 of these and conditional forwards.

**Backend:** `local-data:` and `local-data-ptr:` lines in the config's `server:` clause, after every `local-zone:`, applied with `fast_reload` (A-252). A block type is a `local-zone:` of unbound's matching type. A record's name under no local zone gets a transparent one from unbound, so other names there still resolve upstream.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | DNS name | required | name | owner of `local-data` | MVP | yes | Stored in lower case with no trailing dot |
| type | A, AAAA, CNAME, PTR, TXT, MX, SRV, NS, HTTPS, SVCB, CAA, SSHFP, TLSA, NAPTR, nxdomain, nodata, null, refuse | A | type | RR type, or `local-zone` type `always_nxdomain`, `always_nodata`, `always_null`, `always_refuse` | MVP | yes | The four block types answer for the name and everything under it, as unbound's local zones do, so they need `match-subdomain=yes` (E-DNS-14). Measured: `nxdomain` on ads.example.com made x.ads.example.com NXDOMAIN, which the upstream answered without it |
| address | IP address, by type | required for A, AAAA | address | RDATA | MVP | yes | |
| address-alias | `dynamic-ipv6-host` alias name | none | - | one AAAA `local-data` line for each address it holds, and one `local-data-ptr` each with `add-ptr` | MVP | yes | For an AAAA record in place of `address` (both is E-DNS-34; a name that is no such alias is E-DNS-35). Each of the alias's host parts on each global prefix `/ip/address` gives the alias's interface, a prefix delegated to a pool included, so a prefix change moves the answer at the next reconcile with no commit (A-107). Unique local prefixes follow the alias's `include-ula`. The interface's addresses are read as the kernel has them, through the one function the firewall's `dynamic-ipv6-host` alias reads them by, so an address a router advertisement gave the interface (SLAAC) is answered too, a deprecated one follows the alias's `include-deprecated`, and an IPv4 or link-local address is not (A-3733). The record is rewritten at the next reconcile after the address appears, not at the moment it does. While the alias holds no address the record is dormant: it answers nothing and makes no local zone, and its status shows no lines |
| cname | DNS name | required for CNAME | cname | RDATA | MVP | yes | |
| ptrdname | DNS name | required for PTR | - | RDATA | MVP | yes | |
| text | string | required for TXT | text | RDATA | MVP | yes | Split into 255-byte strings. No single quote or line break (E-DNS-15) |
| mx-preference | int, 0-65535 | 0 | mx-preference | RDATA | MVP | yes | |
| mx-exchange | DNS name | required for MX | mx-exchange | RDATA | MVP | yes | |
| srv-priority | int, 0-65535 | 0 | srv-priority | RDATA | MVP | yes | |
| srv-weight | int, 0-65535 | 0 | srv-weight | RDATA | MVP | yes | |
| srv-port | int, 0-65535 | 0 | srv-port | RDATA | MVP | yes | |
| srv-target | DNS name | required for SRV | srv-target | RDATA | MVP | yes | |
| ns | DNS name | required for NS | ns | RDATA | MVP | yes | Was `Later`, and costs one line |
| data | string | required for HTTPS, SVCB, CAA, SSHFP, TLSA, NAPTR | - | RDATA in zone file form | MVP | yes | The record types clients ask for now, and those common internally, as the audit found. `unbound-checkconf` reads the data at the commit's check, rather than a parser of our own |
| add-ptr | yes, no | no | - | `local-data-ptr` from the record's address and name | MVP | yes | A and AAAA only. Measured on IPv6: the reverse name answered with the record's name |
| ttl | duration | 1d | ttl | TTL in the RR | MVP | yes | |
| match-subdomain | yes, no | no | match-subdomain | `local-zone: "<name>." redirect` with data at the apex | MVP | yes | Every name below `name` returns this record |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | line omitted | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| effective | `list_local_data` or `list_local_zones` | - | MVP | unbound answers it now |
| shadows-leases | DNS registrar | - | MVP | Lease names this record hides or refuses, as name and address |
| reason | control plane | - | MVP | Why a record that should answer does not: an `address-alias` record whose alias is missing, disabled or holds no address (no prefix delegated or no router advertisement yet), so the name is asked upstream |
| covering-zone | `list_local_zones` | - | MVP | The most specific local zone that holds it, and its type |
| lines | control plane | - | MVP | What it is in unbound's config |

### Actions
| Action | What it does | Tier |
|---|---|---|
| import | Loads records from CSV, a header of field names and a row each as `export` writes it, into a candidate, through the same checks as any edit. CLI statements go through the CLI's own import | MVP |
| export | Writes records as CSV | MVP |

### Validation
- **E-DNS-5:** a type's data is missing, or an A or AAAA address of the other family.
- **E-DNS-6:** `add-ptr=yes` on a type other than A or AAAA.
- **E-DNS-7:** `type=PTR` where `name` is not under `in-addr.arpa` or `ip6.arpa`.
- **E-DNS-10:** a CNAME shares a name with any other record.
- **E-DNS-14:** a block type without `match-subdomain=yes`.
- **E-DNS-15:** `text` or `data` with a single quote or a line break.
- **E-DNS-34:** `address-alias` on a record that isn't AAAA, or together with `address`. `address-alias is for an AAAA record: ...`
- **E-DNS-35:** `address-alias` names no `dynamic-ipv6-host` alias. `there's no dynamic-ipv6-host alias called {alias}: the record has no addresses to answer with`
- Error: `name` or an RDATA name is not a valid DNS name, by its type.
- **W-DNS-4:** a record name is inside a `/ip/dns/forward` zone. The local data answers first.
- Error, not built: two records with `add-ptr=yes` for the same address. unbound answers both, which `unbound-checkconf` allows.
- Warning, not built: a record replaces a live lease name, with lease registration.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| regexp | common platform property | Not mappable. unbound local zones match names and subtrees, not regular expressions. `match-subdomain` covers the common use. |
| forward-to | common platform property | Replaced by `/ip/dns/forward`, a separate object |
| alias-list | common platform property | Unbound does not populate firewall sets from answers. Static addresses can be added to `/firewall/alias-list` directly. |
| A block type for the name alone | Common practice | unbound's `always_*` local zones cover the subtree, and there's no record for NXDOMAIN, so a block of one name and not its children has no backend |

## /ip/dns/forward

Conditional forwarding per domain, including reverse zones.

**Backend:** one `forward-zone:` clause per entry, with `domain-insecure` and `private-domain` in `server:`, applied with `fast_reload` (A-252). `forward_add` isn't used: `fast_reload` drops a zone added that way, measured.

**Built-in zones.** unbound serves the private and documentation reverse zones, `home.arpa.`, `test.`, `onion.`, `invalid.` and `localhost.` as its own local zones, read from `list_local_zones` on 1.25.2 with an empty config, so a forward under one would never be asked. A forward for one of those zones gets `local-zone: "<zone>." nodefault`, and one for a zone under it `local-zone: "<zone>." transparent`, which lets resolution reach the forward for that subtree alone. Measured: `host.corp.test` was NXDOMAIN, and with a forward of `corp.test` the server named for it answered. The global `unblock-lan-zones` isn't used.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| zone | DNS name, or an IP prefix on an octet or nibble boundary | required | name | `forward-zone` `name:` | MVP | yes | A prefix converts to `in-addr.arpa` or `ip6.arpa`, for example 192.0.2.0/24 becomes `2.0.192.in-addr.arpa.` |
| servers | list of `address[@port][#tls-name]` | required | dns-servers | `forward-addr` | MVP | yes | |
| dnssec | yes, no | no | - | no: `domain-insecure: <zone>` | MVP | yes | Forwards usually point at unsigned internal zones, which would otherwise validate as bogus. Set yes for a signed zone |
| use-tls | yes, no | no | - | `forward-tls-upstream` | MVP | yes | |
| use-tcp | yes, no | no | - | `forward-tcp-upstream` | MVP | yes | For an internal server that only answers TCP, as the audit found |
| forward-first | yes, no | no | - | `forward-first` | MVP | yes | On SERVFAIL, fall back to less specific resolution |
| no-cache | yes, no | no | - | `forward-no-cache` | MVP | yes | Useful when the upstream's data changes often |
| allow-private | yes, no | yes | - | `private-domain: <zone>` | MVP | yes | Exempts the zone from rebind protection (`rebind-protection` on /ip/dns), so its answers may hold private addresses |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | clause omitted | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| active | `unbound-control list_forwards` | - | MVP | |
| effective-zone | control plane | - | MVP | The canonical zone, after prefix conversion |
| nodefault-emitted | control plane | - | MVP | True when it overrides a built-in local zone |

### Actions
| Action | What it does | Tier |
|---|---|---|
| test | Asks each server for the zone's NS, over TLS where the forward uses it, and says what each answered and how long it took | MVP |
| flush | `unbound-control flush_zone <zone>` | MVP |

### Validation
- **E-DNS-11:** two enabled entries for one zone, a prefix counted as its reverse zone.
- **E-DNS-8:** a prefix that is not on an octet boundary for IPv4, or on a nibble boundary for IPv6.
- **E-DNS-2:** `use-tls=yes` with a server that has no `#tls-name`.
- Error, not built: a server address belongs to this router and to the port unbound listens on, a forwarding loop.
- Warning, not built: `dnssec=yes` on a private reverse zone, and the zone equals a DHCP network's `domain`, which waits for the DHCP server, and an upstream reached by an interface with no route.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| doh-servers | common platform property | DoH upstream is `/ip/dns doh-upstream`, by A-309, through the Go forwarder, which a forward of its own would reach the same way when built |
| forward-host | unbound | Needs a resolvable name before DNS is up. Addresses avoid the circular dependency. Reachable through `custom-toplevel`. |
| stub-zone | unbound | Forwarding covers the requirement. Reachable through `custom-toplevel`. |

## /ip/dns/blocklist

Feeds of names the resolver answers for itself, by A-310: ads, trackers and malware, in the formats they're published in.

**Backend:** each feed is fetched by the core like an alias feed: the last good list is kept on disk beside unbound's directory, named by the row's id so a rename keeps it, and survives failures, restarts and reboots; a row that is removed, or whose `url` or `format` changes, keeps its list until the commit is final (the list is set aside, and a row that goes back to that source takes it back with no fetch), so a confirm that lapses brings the blocklist back as it was (A-3954); a failure raises `dns-blocklist-failed:<name>` and retries after a minute; a list that's empty, mostly junk, over `max-entries` or shrunk past `max-shrink` is refused the same way. A list taken is written as an RPZ zone file in unbound's chroot, one `rpz:` clause per feed with `zonefile:`, in name order after the allowlist's zone, with `respip` added to `module-config`, and applied with `fast_reload`, which reads the zone files again, measured: a new serial was listed by `list_auth_zones` and its names answered. Only QNAME triggers are taken from an RPZ feed: IP, NSDNAME and client triggers are skipped and counted. The download streams through the parser into a new list file and is cut at 256 MiB, so the feed is never held whole; a line over 16 KiB is skipped and counted. RPZ data is checked as data (A-1161): `A` must be an IPv4 address, `AAAA` an IPv6 address, `CNAME` one name (or `.` or `*.`, the block actions) and `TXT` up to 255 characters of letters, digits and `. _ : / = + @ , -`, written in quotes; anything else is skipped and counted in `skipped-lines`. With `action` set to `nxdomain`, `nodata` or `null` the feed's own `CNAME rpz-passthru.` lines are left out of the zone and counted in `skipped-lines` too (A-3955); `as-feed` keeps them as the feed's passthru. The same checks run again as the zone file is written, so text from the list file that is not a name or a record never reaches it, and what that drops is `zone-dropped-lines`. A feed with no list yet blocks nothing. Per-zone lists, for one firewall zone's clients only, come later with views.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | one DNS label | required | - | the RPZ zone `<name>.rpz.flintwall.` and `rpz-log-name` | MVP | yes | |
| url | `https://` or `http://` URL | required | - | fetched by the core | MVP | yes | |
| format | hosts, domains, rpz | hosts | - | how the list is read | MVP | yes | hosts: an address and names per line, the machine's own names skipped. domains: a name per line, with `||` and `^` allowed around it. rpz: an RPZ zone file |
| action | nxdomain, nodata, null, as-feed | nxdomain | - | `CNAME .`, `CNAME *.`, or `A 0.0.0.0` and `AAAA ::` for each name | MVP | yes | `as-feed` keeps an RPZ feed's own records, such as its passthru (E-DNS-20). Measured on both families: NXDOMAIN, and 0.0.0.0 and :: for null |
| include-subdomains | yes, no | yes | - | a `*.` record beside each name | MVP | yes | Measured: a name under a listed one was blocked too |
| refresh-interval | duration, 5m-30d | 1d | - | when the core fetches it next | MVP | yes | With If-None-Match and If-Modified-Since, so an unchanged feed costs nothing |
| max-entries | int, 1-5000000 | 1000000 | - | refusal | MVP | yes | The feed is read as a stream and reading stops once it holds more names than this, so a feed bigger than the limit is refused without being read to the end, and only a hash of each name is kept in memory to drop repeats (A-1161) |
| max-shrink | int, 0-100 | 50 | - | refusal | MVP | yes | Percent. Measured: a list of 1 against 4 was refused with the alarm, and the 4 kept blocking, through a restart of the core |
| allow-http | yes, no | no | - | plain HTTP allowed, and redirects to it | MVP | yes | E-DNS-19 |
| url-auth | secret | none | - | `Authorization` header | MVP | yes | Write-only, as an alias feed's, and not sent on a redirect to another host |
| log | yes, no | no | - | `rpz-log` | MVP | yes | Each hit logged by unbound, naming the feed, the client and the name, to the Log under `dns` |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | control plane | - | MVP | ok, waiting for its first fetch, or failed with the last good list in use and why |
| entries | the list taken | - | MVP | Names in it: the feed's count |
| loaded-serial | `list_auth_zones` | - | MVP | The zone's serial unbound has loaded, and the one written when they differ |
| last-fetch, last-success, next-fetch, last-error | control plane | - | MVP | |
| skipped-lines | the list taken | - | MVP | Lines with no usable name, the feed's own passthru lines left out of a blocking action's zone (A-3955), in an RPZ feed also lines whose record is not valid (A, AAAA, CNAME and TXT data are checked as records), and lines over 16 KiB (A-1161) |
| zone-dropped-lines | the zone file written | - | MVP | Lines of the list left out of the zone file unbound reads, because a name or record failed the check made again as the file was written. Also logged as a warning when above 0 (A-1161) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| fetch-now | Fetches the feed now | MVP |

### Validation
- **E-DNS-19:** a feed over `http://` without `allow-http`.
- **E-DNS-20:** `action=as-feed` on a feed that isn't `format=rpz`.
- **E-DNS-21:** two enabled feeds with one URL.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Per-feed hit counters | Common platform feature | unbound counts RPZ hits by action, not by zone, measured with `num.rpz.action.*` on 1.25.2. Hits by feed are in the log with `log=yes` |
| rpz-signal-nxdomain-ra, rpz-cname-override, tags | unbound `rpz:` | Specialist. Tags wait for per-zone lists with views |
| A zone transfer as the feed | unbound `rpz:` `primary` | Feeds here are fetched over HTTP, which keeps one fetching path with its checks. Later if wanted |

## /ip/dns/dynamic-server

The DNS servers WAN clients learned (A-480). A view: its rows are published by the clients, never written, and named for the client that learned them, such as `/ip/dhcp-client wan0` or `pppoe-client:ppp0`. A row goes when its lease expires or is lost, or its session's IPCP goes down, and the root forward follows with `fast_reload`.

**Backend:** dynamic rows of the layer that also carries a lease's address and routes, read by the `dns` subsystem into the root `forward-zone`'s `forward-addr` lines, after `/ip/dns servers`.

### Settings
Set by the client that learned the server, never by hand.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | IP address | required | - | `forward-addr` | MVP | yes | DHCPv4 option 6, DHCPv6 option 23, or IPCP's `DNS1` and `DNS2`. A link-local address is left out, as `forward-addr` can't carry a zone |
| interface | interface name | required | - | control plane only | MVP | yes | The WAN it was learned on |
| exclusive | yes, no | no | - | leaves `/ip/dns servers` out of the root forward | MVP | yes | From a PPP client with `use-peer-dns=exclusively` |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| owner | the dynamic layer | - | MVP | The client that learned it |
| in-use | the rendered config | - | MVP | In the root forward now |
| reason | control plane | - | MVP | Why not: `use-dynamic-servers=no`, `mode=recursive`, or `use-tls=yes`, as a learned server has no TLS name |

### Validation
- **W-DNS-9:** `use-tls=yes` and `use-dynamic-servers=yes` while a WAN client has `use-peer-dns` on: learned servers have no TLS name, so they aren't used.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Servers from router advertisements (RDNSS, RFC 8106) | Common platform feature | Later, not built: the kernel owns RAs on a WAN (A-226) and passes RDNSS up as netlink ND user options, which nothing reads yet. DHCPv6 option 23 is how a WAN client learns IPv6 servers now |

## /ip/dns/access

Who may query the resolver. Each entry is explicit and names its zone or prefix. Nothing is derived from the firewall, from DHCP, or from interface creation.

**Backend:** `access-control: <prefix> <action>`. unbound uses the most specific match regardless of order, and refuses anything unmatched. `access-control: 127.0.0.0/8 allow` and `::1/128 allow` are fixed so the router can use its own resolver. Measured on both families: a /32 and a /128 entry refusing one address inside an allowed prefix got REFUSED, and the prefix's other address its answer.

A zone expands to the prefixes `/ip/address` gives its interfaces, when the config is rendered. An address the config doesn't hold, such as one from a DHCP client, isn't known there, so a zone of DHCP-addressed interfaces needs a prefix entry until the DHCP clients publish theirs. `interface-action` is not used. The prefix form works with relayed clients only if the relayed prefix is named, which keeps access explicit.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| src-type | zone, network, prefix | required | - | control plane expansion | MVP | yes | |
| zone | firewall zone name | none | - | connected prefixes of the zone's interfaces | MVP | yes | Adding an interface to this zone grants access, and the commit preview says so |
| network | `/ip/dhcp-server/network` row | none | - | that network's prefix | MVP | yes | An IPv4 prefix: the DHCP server has no IPv6 network rows, so an IPv6 client network is named by `prefix` or `zone`. Deleting the network is refused while an entry names it. The entry is judged by no firewall rule (`firewall-state` says so) |
| prefix | IPv4 or IPv6 prefix | none | - | that prefix | MVP | yes | |
| action | allow, refuse, deny, allow-snoop | required | - | `allow`, `refuse`, `deny`, `allow_snoop` | MVP | yes | Most specific prefix wins |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | line omitted | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| expanded-prefixes | control plane | - | MVP | Exactly what was rendered |
| firewall-state | commit checker | - | MVP | consistent, firewall-blocks, access-refuses, or not judged for a prefix entry |

### Actions
| Action | What it does | Tier |
|---|---|---|
| check | Shows the entry an address meets and its action | MVP |

### Validation
Evaluated against the firewall on every commit that touches either side. The firewall is read as its rules from the entry's zone to `self` that accept port 53, the `dns` service, or any port. A rule matching more than that, such as on an address, isn't judged, so these warn only where the answer is plain.

- **W-DNS-7:** a firewall rule accepts DNS to the router from a zone, and an access entry refuses it. Queries would get REFUSED.
- **W-DNS-6:** an access entry allows a zone, and no firewall rule accepts DNS to the router from it. Queries would time out.
- **W-DNS-5:** `action=allow` on `0.0.0.0/0` or `::/0`, which is an open resolver if the firewall permits it.
- **E-DNS-12:** two entries expand to the same prefix with different actions.
- **E-DNS-13:** `zone` names no firewall zone.
- **E-DNS-9:** the field `src-type` names is missing, or another is set.
- Warning, not built: `allow-snoop`, and a DHCP network's `dns-server` or `/ipv6/nd` `dns` pointing at this router with no allow entry, which wait for those objects.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| allow_setrd, allow_cookie, deny_non_local, refuse_non_local | unbound `access-control` | Specialist actions. Reachable through `custom-server`. |
| access-control-view, access-control-tag | unbound | unbound's views can't forward or send from their own address, so a zone's own resolver is [/ip/dns/view](#ipdnsview), a second unbound. Tags are reachable through `custom-toplevel` and `custom-server` |
| interface-action, interface-view, interface-tag | unbound | The prefix form is used so every grant is visible and expanded in one way |

## /ip/dns/view

A resolver of its own for one firewall zone's clients (A-331, A-716). It answers on the zone's interfaces in place of the main resolver, forwards only to its own `servers` and the ones published into it, and sends only from `outgoing-interface`'s addresses. For a VPN-only network, that's the provider's in-tunnel resolvers over the tunnel, so the zone's names never leave by the WAN (T-LEAK-3). With no server, or no address on the outgoing interface, it doesn't run, and the zone's lookups fail rather than going anywhere else.

```
/ip/dns/view add name=vpn zone=VPNCLIENTS outgoing-interface=wg-vpn
/addon/vpn-manager/tunnel set vpn1 resolver-view=vpn
```

**Backend:** a second unbound for each view, as unbound 1.25.2's `view:` clause can't carry a `forward-zone` or an `outgoing-interface`: its grammar (`util/configparser.y`) takes `name`, `local-zone`, `local-data`, `local-data-ptr`, `view-first`, `response-ip` and `response-ip-data` alone, and a `forward-zone:` written after a `view:` ends the view and becomes a global forward (A-716). Each view's unbound is chrooted in a directory of its own with its own control socket, and has:

- `interface:` for each address `/ip/address` gives the zone's interfaces, configured or published, on `/ip/dns port`, and `access-control:` allowing those addresses' prefixes, refusing everything else.
- `outgoing-interface:` for each address the outgoing interface has, configured or published, such as the addresses `vpn-manager` puts on its tunnel. A family with no address there has no way out, so its upstreams aren't asked. The box's routing sends what leaves from a tunnel's address out of the tunnel, and with the tunnel down its table's blackhole fails the lookup.
- `forward-zone: "."` with `servers`, then the published `/ip/dns/view-server` rows while `use-published` is on.
- `/ip/dns/static`'s records with `local-records`, DNSSEC with the root's key copied in, and `/ip/dns`'s cache, TTL, EDNS and logging settings.

The main resolver leaves the zone: a `listen-address` that is one of the zone's interfaces or one of their addresses is left out of its `interface:` lines, and the zone's prefixes are `refuse` in its `access-control:`. A change to what a view listens on or sends from restarts its unbound alone; a change of servers is `fast_reload`. `(unverified)` that two unbound processes each bind their own addresses on port 53 with nothing between them: first run by T-DNSVIEW-1.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, `[a-z0-9-]`, 1-32 chars | required | - | its unbound's directory | MVP | restart | |
| zone | firewall zone name | required | - | `interface:` and `access-control:` | MVP | restart | The main resolver leaves it |
| outgoing-interface | interface name | required | - | `outgoing-interface:` with its addresses | MVP | restart | A tunnel's published addresses count |
| servers | list of address[@port][#tls-name], up to 32 | empty | - | `forward-addr` | MVP | yes | Asked before the published ones |
| use-published | yes, no | yes | - | `forward-addr` for each `/ip/dns/view-server` row | MVP | yes | |
| use-tls | yes, no | no | - | `forward-tls-upstream` | MVP | yes | Published servers have no TLS name, so they aren't used with it |
| tcp-upstream | yes, no | no | - | `tcp-upstream` | MVP | yes | |
| dnssec | yes, no | yes | - | `module-config` with `validator` | MVP | yes | |
| local-records | yes, no | yes | - | `/ip/dns/static`'s lines | MVP | yes | |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | no unbound for it | MVP | restart | The main resolver answers the zone again |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | `unbound-control status` | - | MVP | running, stopped, or waiting with why |
| pid | `unbound-control status` | - | MVP | |
| listen | the rendered config | - | MVP | |
| outgoing | the rendered config | - | MVP | |
| servers | the rendered config | - | MVP | Each saying whether it's the view's own or published |
| refused-servers | the rendered config | - | MVP | |
| ipv6 | control plane | - | MVP | A-332: the zone has IPv6 and the outgoing interface has none, now |

### Actions
| Action | What it does | Tier |
|---|---|---|
| flush-cache | `flush_zone .` on the view's unbound | MVP |

### Validation
- **E-DNS-22:** `zone` names no firewall zone.
- **E-DNS-23:** two views for one zone.
- **E-DNS-24:** `outgoing-interface` is one of the view's own zone's interfaces.
- **E-DNS-2:** `use-tls=yes` and one of `servers` has no `#tls-name`.
- **W-DNS-12:** an `/ip/dns/access` entry names a view's zone: the main resolver refuses that zone whatever it says.
- **W-DNS-13:** A-332. A view's zone gets IPv6, an IPv6 address or one from a pool on its interfaces, and the outgoing interface has no IPv6 address in the config. Unless what publishes its addresses gives it one, the zone's IPv6 has no way out but the blackhole. The warning names the zone, and the view's `ipv6` status says what's true now. While it lasts the view's unbound has `do-ip6: no`, which also stops it listening on the zone's IPv6 addresses, so a client with only the zone's IPv6 resolver address has none (measured on the lab, 2026-11-08; A-734).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `/ip/dns/forward` in a view | Common platform feature | Later: a view forwards everything to its own servers, so an internal zone's forward isn't asked from it. Its servers would be reached from the tunnel's address |
| Lease names and blocklists in a view | Common platform feature | Later: the lease records and RPZ feeds are written into the main resolver's chroot alone. Per-zone blocklists come with this |
| Views by client prefix rather than zone | unbound `access-control-view` | A zone is what the firewall and the routing already treat as one network, so the resolver follows it |
| A view's own cache sizes | unbound | Taken from `/ip/dns`, as the views are small |

## /ip/dns/view-server

Upstreams for a [resolver view](#ipdnsview), after its own servers, while its `use-published` is on. Usually published by an addon granted the view: `vpn-manager` publishes each tunnel's in-tunnel resolvers into the view its `resolver-view` names, and withdraws them when the server changes or the grant ends. An operator can write one too.

**Backend:** `forward-addr` lines in the view's `forward-zone: "."`, applied with `fast_reload`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| view | `/ip/dns/view` reference | required | - | which view's unbound | MVP | yes | An addon's grant scopes it to the view it was given |
| address | address[@port][#tls-name] | required | - | `forward-addr` | MVP | yes | |
| description | string, up to 256 | empty | - | control plane only | MVP | yes | Such as the tunnel it's the resolver of |

### Status (read-only)
Nothing to show: a row of a view's servers, which the view and the resolver show.


## /ipv6/nd

Router advertisement settings for one interface.

**Backend:** one `interface` block per entry in one generated `radvd.conf`, checked with `radvd --configtest` before commit, and one radvd process supervised by the core. `IgnoreIfMissing` is fixed on, so a missing interface is not an error. Changes take effect by SIGHUP: radvd rereads its config and goes on, and measured on radvd 2.21 a reload sends no zero-lifetime RA for what didn't change, and a host's default route, prefixes and DNS server stay (A-220, T-RA-2). So every setting here is live.

**Restarts.** radvd's defaults make shutdown visible to hosts: `RemoveAdvOnExit`, `RemoveRoute`, `FlushRDNSS` and `FlushDNSSL` are all on. A plain restart would tell hosts to drop their default route, routes and DNS servers. Flintwall writes these off unless `remove-adv-on-exit`, `route-remove-on-exit`, `dns-flush-on-exit` or `dnssl-flush-on-exit` say otherwise, and sends a deliberate zero-lifetime RA only when an entry is removed or disabled: its block stays for the longest `deprecate-for` of its prefixes with a router lifetime of 0, its prefixes at a preferred lifetime of 0, and its DNS servers, search list and routes at a lifetime of 0, and then goes (A-221).

**What's advertised.** Each `/ipv6/nd/prefix` row on the interface, and each IPv6 `/ip/address` on it whose `advertise` is `yes`, or `auto` on a /64, with that row's defaults: on-link, autonomous on a /64, a valid lifetime of 1 day and a preferred one of 4 hours. A prefix row for the same prefix decides its options. An address or prefix taken from an `/ipv6/pool` follows the pool with no commit (A-105).

**A prefix from a delegation.** Its lifetimes are never more than what's left of the delegation, as RFC 9096 L-15 requires, and at most 2700 s preferred and 5400 s valid, as L-16 asks: the lesser of that, what's left, and the row's own. While what's left is above the cap the cap is written. Once it's below, what's left is written with `DecrementLifetimes`, so radvd counts it down to the delegation's end, and a renewal that brings it back above the cap is written again. The same cap applies to a DNS server, a route and the route for the pool taken from a delegation, rounded down to 5 minutes, as radvd can't count those down (A-222). A delegation that can't be used, as while its WAN has no default route or its lease is rebinding, is advertised with a preferred lifetime of 0. A prefix the pool replaced is advertised beside the new one with a preferred lifetime of 0, until its valid lifetime ends (A-104).

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | required | interface | `interface` block | MVP | yes | |
| advertise | yes, no | yes | - | `AdvSendAdvert` | MVP | yes | |
| disabled | yes, no | no | disabled | a zero-lifetime RA, then the block omitted | MVP | flap | See Restarts above |
| comment | string | empty | comment | control plane only | MVP | yes | |
| managed-address-configuration | yes, no | no | managed-address-configuration | `AdvManagedFlag` | MVP | yes | The M flag |
| other-configuration | yes, no | no | other-configuration | `AdvOtherConfigFlag` | MVP | yes | The O flag |
| reachable-time | int, 0-3600000, milliseconds, 0 unspecified | 0 | reachable-time | `AdvReachableTime` | MVP | yes | |
| retransmit-interval | int, 0-4294967295, milliseconds, 0 unspecified | 0 | retransmit-interval | `AdvRetransTimer` | MVP | yes | |
| hop-limit | int, 0-255, 0 unspecified | 64 | hop-limit | `AdvCurHopLimit` | MVP | yes | |
| ra-lifetime | int, 0-65535, seconds: 0, or ra-interval max and above, at most 9000 (E-ND-3) | 3 x ra-interval max | ra-lifetime | `AdvDefaultLifetime` | MVP | yes | The router lifetime while this box advertises itself as a default router. 0 means never |
| default-router | auto, always, never | auto | - | `AdvDefaultLifetime`, 0 or `ra-lifetime` | MVP | yes | `auto` advertises `ra-lifetime` only while the table this LAN's traffic uses has an IPv6 default route in the kernel, and 0 at once when it goes, as RFC 7084 G-4 and G-5 ask: hosts then use IPv4 rather than wait on IPv6. A LAN whose every prefix is a ULA counts only behind an `nptv6` row that translates it (ULA-5). The table is the first enabled rule that sends all of the LAN's traffic somewhere, by its interface or its source prefixes alone, or main. Only a unicast default with a next hop that's up counts, so a table's terminal blackhole doesn't. A ULA pool's route still goes out at 0, so LANs still reach each other (A-307) |
| ra-preference | low, medium, high | medium | ra-preference | `AdvDefaultPreference` | MVP | yes | |
| ra-interval | min-max seconds; min 3 or more and at most 0.75 x max; max 4-1800 | 198-600 | ra-interval | `MinRtrAdvInterval`, `MaxRtrAdvInterval` | MVP | yes | radvd's min default is 0.33 x max |
| ra-delay | int, 1-65535, seconds | 3 | ra-delay | `MinDelayBetweenRAs` | MVP | yes | The least time between multicast RAs. Measured on radvd 2.21: a solicitation inside it isn't answered at all, one after it is answered at once, and an unsolicited RA waits for it (A-220) |
| mtu | int, 0-65535, 0 unspecified | 0 | mtu | `AdvLinkMTU` | MVP | yes | 1280 or more when set |
| advertise-mac-address | yes, no | yes | advertise-mac-address | `AdvSourceLLAddress` | MVP | yes | |
| advertise-dns | yes, no | yes | advertise-dns | emits or omits `RDNSS` | MVP | yes | |
| dns | list of IPv6 addresses, or `<interface>` or `<interface>@<pool>` (A-107) | empty | dns | `RDNSS <addr> ... { }` | MVP | yes | RDNSS. Up to 127. `<interface>` is that interface's one global IPv6 address, and `<interface>@<pool>` its one address from that pool, each followed with no commit, and left out while there's none. The reference deployment uses the ULA address |
| dns-lifetime | seconds, unlimited, or 0 | 3 x ra-interval max | - | `AdvRDNSSLifetime` | MVP | yes | RFC 8106 says at least 3 x the maximum interval by default. Capped for an address from a delegation |
| dns-register | none, static-only, all | all | - | the registrar's neighbour-table method (A-305) | MVP | yes | A-533. Whether addresses hosts made for themselves on this interface are named from the neighbour table. The method names only hosts with a static IPv4 lease, so `static-only` is `all`. `none` names nothing seen on the interface, whether the row advertises or not |
| dns-flush-on-exit | yes, no | no | - | `FlushRDNSS` | MVP | yes | When radvd stops, its last RA sends the DNS servers at 0. radvd sends a last RA only with `remove-adv-on-exit` on, measured, so it does nothing without (W-ND-8) |
| dnssl | list of DNS names | empty | - | `DNSSL <suffix> ... { }` | MVP | yes | Each entry is a DNS name of labels of 1 to 63 letters, digits and dashes (the same type as `domain`), as an entry is written into the radvd file; anything else is refused at commit. Encoded length limit is 2040 bytes. Empty is the interface's `domain` from `/ip/settings/interface`, when it has one (A-535) |
| dnssl-lifetime | seconds, unlimited, or 0 | 3 x ra-interval max | - | `AdvDNSSLLifetime` | MVP | yes | |
| dnssl-flush-on-exit | yes, no | no | - | `FlushDNSSL` | MVP | yes | The same for the search list, and with the same need |
| route | list of IPv6 prefixes, or `/ipv6/pool` names (A-107) | empty | - | `route <prefix> { }` | MVP | yes | Route Information Option, RFC 4191. A pool's name is its whole prefix, followed with no commit |
| route-lifetime | seconds, unlimited, or 0 | 3 x ra-interval max | - | `AdvRouteLifetime` | MVP | yes | For every route of this entry. Capped for a delegated pool's |
| route-preference | low, medium, high | medium | - | `AdvRoutePreference` | MVP | yes | |
| advertise-pool-route | yes, no | yes | - | a `route` for each pool a prefix here comes from, static or delegated | MVP | yes | RFC 7084 L-3: hosts learn the whole delegation is reached through this router, whatever the WAN's state. A ULA pool's route lets LANs reach each other's ULAs (A-223) |
| route-remove-on-exit | yes, no | no | - | `RemoveRoute` | MVP | yes | The same for every route of this entry, and with the same need |
| remove-adv-on-exit | yes, no | no | - | `RemoveAdvOnExit` | MVP | yes | Flintwall default, radvd's is on. See Restarts above |
| unicast-only | yes, no | no | - | `UnicastOnly` | MVP | yes | No unsolicited RAs: each solicitation is answered by unicast, for links with no multicast |
| unrestricted-unicast | yes, no | no | - | `UnrestrictedUnicast` | MVP | yes | With `clients`, still answer solicitations from hosts not in the list. A warning without `clients` (W-ND-7) |
| ra-solicited-unicast | yes, no | yes | - | `AdvRASolicitedUnicast` | MVP | yes | Answer a solicitation by unicast, as RFC 7772 recommends |
| advertise-interval | yes, no | no | - | `AdvIntervalOpt` | MVP | yes | The Advertisement Interval option, with `ra-interval`'s max |
| clients | list of IPv6 addresses, `!` to exclude | empty | - | `clients { }` | MVP | yes | RAs go only to these, by unicast, and other hosts' solicitations are refused. `!` before one never advertises to it |
| ra-src-address | list of IPv6 addresses | empty | - | `AdvRASrcAddress { }` | MVP | yes | radvd sends from the first of these the interface has. Link-local only (E-ND-9), as hosts drop an RA from anything else (RFC 4861 6.1.2), so the A-107 forms, which name global addresses, aren't taken (A-223) |
| pref64 | IPv6 prefix of /32, /40, /48, /56, /64 or /96 | none | pref64 | `nat64prefix <prefix> { }` | MVP | yes | RFC 8781. Flintwall does no NAT64 itself, so something on the path has to |
| pref64-lifetime | int, 0-65528, seconds | lesser of 3 x ra-interval max and 65528 | - | `AdvValidLifetime` in `nat64prefix` | MVP | yes | radvd rounds it up to a multiple of 8 |
| captive-portal-url | string, an `https://` URL | empty | captive-portal | `AdvCaptivePortalAPI` | MVP | yes | RFC 8910, for an external portal's API. Flintwall has no portal of its own |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | control plane | - | MVP | `running`, `waiting-for-interface`, `retiring` while a removed entry sends its zero-lifetime RAs, `disabled`, `not-advertising` with `advertise=no`, `radvd-down` with the reason |
| advertised-prefixes | rendered config | - | MVP | Each with its lifetimes, including those deprecating |
| advertised-routes | rendered config | - | MVP | Including the pool's, and each lifetime |
| advertised-dns | rendered config | - | MVP | What `dns` resolved to, and what waits |
| warnings | commit checker | - | MVP | |
| ras-sent | `/proc/net/dev_snmp6/<interface>` `Icmp6OutRouterAdvertisements` | - | MVP | Since the interface appeared |
| rss-received | `Icmp6InRouterSolicits` | - | MVP | |
| ras-received | `Icmp6InRouterAdvertisements` | - | MVP | Above zero means another router is advertising here |
| last-ra-sent | when `ras-sent` last went up, sampled each second | - | MVP | |
| advertised-router-lifetime | rendered config | - | MVP | What goes out now, after `default-router` |
| default-route | the kernel, read at each pass and on each route event | - | MVP | With `default-router=auto`: the LAN's table, and its IPv6 default route or why there's none |
| other-routers | a socket reading RAs on advertising interfaces | - | MVP | Each other router's address, when last heard, its router lifetime and its prefixes, for 10 minutes after its last RA. At most 16 routers an interface and 16 prefixes each are kept, a source must be link-local, and what was turned away is counted after the list (A-2011). Raises the alarm `ra-other-router:<interface>`, the commonest cause of "IPv6 works for some hosts" |

### Actions
| Action | What it does | Tier |
|---|---|---|
| send-now | Has radvd reread its config, which sends an RA on every interface at once, measured on radvd 2.21 | MVP |

### Validation
- Error: two entries for one interface (E-ND-1).
- Error: `ra-interval` isn't `min-max`, its min is under 3 or above 0.75 x max, or its max is outside 4-1800, as RFC 4861 and radvd limit it (E-ND-2).
- Error: `ra-lifetime` is not 0 and is below ra-interval max or above 9000 (E-ND-3).
- Error: `mtu` is not 0 and is below 1280 (E-ND-4).
- Error: a `route` that is neither an IPv6 prefix nor an `/ipv6/pool` (E-ND-5).
- Error: a `dns` entry that isn't an IPv6 address, an interface, or `<interface>@<pool>` with a pool that exists, or an `<interface>` that has more than one global IPv6 address in config (E-ND-6).
- Error: `pref64` of a length other than /32, /40, /48, /56, /64 or /96, or not IPv6 (E-ND-7).
- Error: `captive-portal-url` that isn't an `https://` URL (E-ND-8).
- Warning: `dns-lifetime` or `dnssl-lifetime` below 3 x ra-interval max (W-ND-1, RFC 8106).
- Warning: `managed-address-configuration=yes` on an interface with no `/ipv6/dhcp-server` row, so a server elsewhere must exist (W-ND-2).
- Warning: `ra-lifetime=0`: hosts on this interface get no default router from it (W-ND-3).
- Warning: an advertising interface with no DNS for IPv6 hosts: neither a `dns` to advertise nor an `/ipv6/dhcp-server` row on it, so SLAAC hosts have no IPv6 resolver (W-ND-4, RFC 7084 L-11).
- Warning: `pref64` is set. Flintwall does no NAT64, so something on the path has to translate (W-ND-5).
- Warning: `mtu` above the MTU the interface's own row sets (W-ND-6).
- Error: an `ra-src-address` that isn't link-local (E-ND-9).
- Warning: `unrestricted-unicast` with no `clients` (W-ND-7).
- Warning: `dns-flush-on-exit`, `dnssl-flush-on-exit` or `route-remove-on-exit` with `remove-adv-on-exit` off, as radvd then sends no last RA (W-ND-8).
- Checked once `/ip/dns` exists: `dns` naming an address of this box that `/ip/dns/access` doesn't open to this interface's prefixes, and one that's on no interface or routed prefix.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| IgnoreIfMissing | radvd.conf | Fixed on, as interfaces may disappear |
| AdvHomeAgentFlag, AdvHomeAgentInfo, HomeAgentLifetime, HomeAgentPreference, AdvMobRtrSupportFlag | radvd.conf | Mobile IPv6 is not supported |
| abro, AdvVersionLow, AdvVersionHigh, and its AdvValidLifetime | radvd.conf | 6LoWPAN border router option |
| advertise-dns value `self` | common platform property | Replaced by naming an address in `dns`, so the address is explicit |
| dnr, and its AdvDNRAddr, AdvDNRPriority, AdvDNRSvcPort, AdvDNRSvcAlpn, AdvDNRSvcDohpath, AdvDNRLifetime and FlushDNR | radvd.conf, RFC 9463 | radvd 2.21 refuses a `DNR` block, "syntax error", measured, and its radvd.conf(5) has no DNR. To come back when radvd has it |

## /ipv6/nd/prefix

One prefix advertised on an interface. An interface can have several. The reference deployment advertises a GUA and a ULA on one VLAN.

**Backend:** one `prefix <addr>/<len> { }` block per entry inside the interface's `radvd.conf` block.

**Example:** `2001:db8:1:10::/64` and `fd00:db8:1:10::/64` on one interface, with RDNSS pointing at the router's ULA address. With `from-pool=isp`, the prefix is the piece of `isp` the interface's own address takes, or the one `subnet-id` names.

**Deprecation on removal.** Removing or disabling a prefix does not silently stop advertising it, because hosts would keep the address until valid lifetime ran out. The control plane keeps the block with `AdvPreferredLifetime 0` and `AdvValidLifetime` set to `deprecate-valid-lifetime` for `deprecate-for`, and then removes it, and what it's deprecating is kept on the state dataset, so a restart doesn't cut it short. This covers a prefix whose address was removed, and one a pool no longer gives the interface. radvd's own `DeprecatePrefix` only acts at shutdown, so it does not cover this case. **A delegated prefix that the ISP replaces is deprecated the same way:** the /64s made from the old one stay advertised with `AdvPreferredLifetime 0` beside the new ones, until the old delegation's valid lifetime ends, so hosts move to the new prefix for new connections at once, rather than when the old one runs out (A-104). RFC 4862 limits how far an unauthenticated RA can shorten a remaining valid lifetime (the two-hour rule), so hosts may keep the address for up to that long.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| prefix | IPv6 prefix | none | prefix | `prefix` block | MVP | yes | This or `from-pool` |
| from-pool | `/ipv6/pool` name | none | - | control plane renders the prefix from the pool | MVP | yes | For delegated prefixes that change |
| subnet-id | hex, within the pool | none | - | which piece of the pool | MVP | yes | With `from-pool`. Unset is the piece the interface's own address from that pool takes |
| interface | interface name | required | interface | enclosing `interface` block | MVP | yes | |
| on-link | yes, no | yes | on-link | `AdvOnLink` | MVP | yes | |
| autonomous | yes, no | yes | autonomous | `AdvAutonomous` | MVP | yes | |
| valid-lifetime | seconds, or unlimited | 86400 | valid-lifetime | `AdvValidLifetime` | MVP | yes | radvd's default is 1 day. Capped for a prefix from a delegation |
| preferred-lifetime | seconds, or unlimited | 14400 | preferred-lifetime | `AdvPreferredLifetime` | MVP | yes | radvd's default is 4 hours. Capped the same way |
| decrement-lifetimes | yes, no | no | - | `DecrementLifetimes` | MVP | yes | For a literal prefix. A prefix from a delegation is counted down to its end when that's below the cap, whatever this says, as radvd can only count down from a fixed value |
| deprecate-on-remove | yes, no | yes | - | control plane, see above | MVP | yes | |
| deprecate-for | duration | 2h | - | control plane timer | MVP | yes | |
| deprecate-valid-lifetime | int, seconds | 7200 | - | `AdvValidLifetime` while deprecating | MVP | yes | |
| deprecate-on-exit | yes, no | no | - | `DeprecatePrefix` | MVP | yes | When radvd stops, its last RA has this prefix at preferred 0 and valid 7200, measured, which it sends only with the entry's `remove-adv-on-exit` on (W-NDP-5). radvd(5) says to use it only with one router advertising it |
| router-address | yes, no | no | - | `AdvRouterAddr` | MVP | yes | The R flag: the box's own address on the interface in the prefix goes out in place of the prefix, as Mobile IPv6 needs. With no such address, the prefix goes out as it is |
| dhcp6-pd-preferred | yes, no | no | dhcp6-pd-preferred | `AdvDHCPv6PDPreferred` | MVP | yes | RFC 9762's P flag: hosts should ask for a prefix by DHCPv6 rather than make addresses. A warning with no `/ipv6/dhcp-server` row delegating on the interface (W-NDP-4) |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | deprecation, then block removed | MVP | flap | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | control plane | - | MVP | `advertised`, `deprecating`, `waiting-for-pool`, `waiting-for-nd` with no `/ipv6/nd` entry on the interface, `disabled` |
| on-interface | compared with `/ip/address` | - | MVP | Whether the prefix is on the interface |
| deprecating-until | control plane timer | - | MVP | |
| effective-prefix | pool or literal value | - | MVP | |
| advertised-valid-lifetime, advertised-preferred-lifetime | rendered config | - | MVP | What goes out now, after the caps |

### Actions
| Action | What it does | Tier |
|---|---|---|
| remove-now | Ends a deprecation now: the prefix goes out with lifetimes of 0 for 10 seconds, then not at all. RFC 4862's two-hour rule means hosts may keep the address up to 2 hours anyway | MVP |

### Validation
- Error: both `prefix` and `from-pool` are set, or neither (E-NDP-1).
- Error: `preferred-lifetime` above `valid-lifetime` (E-NDP-2).
- Error: the same prefix appears twice on one interface (E-NDP-3).
- Error: `from-pool` names no pool, or `subnet-id` without `from-pool` (E-NDP-4).
- Error: `prefix` isn't IPv6 (E-NDP-5).
- Warning: the prefix is not on the interface: no `/ip/address` on it lies in the prefix. Checked against a pool's piece once it's known (W-NDP-1).
- Warning: `autonomous=yes` with a length other than /64, because SLAAC will not form addresses on most hosts (W-NDP-2).
- Warning: no enabled `/ipv6/nd` entry for the interface, so nothing advertises it (W-NDP-3).
- Warning: `dhcp6-pd-preferred` with no `/ipv6/dhcp-server` row delegating on the interface (W-NDP-4).
- Warning: `deprecate-on-exit` while the interface's entry has `remove-adv-on-exit` off (W-NDP-5).
- A removed prefix goes into deprecation, and the commit's plan says so, with `deprecate-for`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Base6to4Interface, 6to4-interface | radvd.conf | 6to4 is deprecated |
| base6-interface | radvd.conf `Base6Interface` | Measured on radvd 2.21, it doesn't combine the written prefix with the interface's address: it replaces all of it with the first 64 bits of each of that interface's addresses, and advertises every one of them, a loopback's `::1` as a /128 among them. An address's `advertise`, or a prefix from a pool, does what it was for, and correctly |
| Prefix `::/64` | radvd.conf | Advertises every prefix on the interface implicitly. Prefixes here are explicit, or an address's `advertise`, so the on-interface check stays meaningful |
| autoignoreprefixes | radvd.conf | Only meaningful with `::/64` |
| snac-router | radvd.conf `AdvSNACRouterFlag` | radvd 2.21 refuses it, "syntax error", measured, and its radvd.conf(5) has no such option |

## /ipv6/dhcp-client

DHCPv6 client for addresses and prefix delegation, on any interface, a PPP session's included.

**Backend:** dhcpcd 10.5.2, one instance per interface for IPv6 alone, `dhcpcd -6 -B -f <file> <interface>`, beside that interface's IPv4 instance and independent of it. The file has `noconfigure`, `noipv6rs`, the hook as `script`, `iaid`, `ia_na <iaid>` and `ia_pd <iaid>/::/<prefix-length> -`, so dhcpcd assigns nothing to LAN interfaces itself, and `option sol_max_rt` always, as RFC 7084 WAA-8 requires. The control plane puts an IA_NA address on the interface with its lifetimes, and the delegated prefix into the `/ipv6/pool` that `pool-name` names, which hands out its pieces (A-105).

**Router advertisements are the kernel's (A-226).** On every WAN, PPP included, the kernel takes them, through `/ipv6/settings/interface` `accept-ra` and the PPP clients' own, which is where the default route, the WAN's own SLAAC address and its prefix routes come from. dhcpcd gets `noipv6rs` on every block and only does DHCPv6, so nothing has two owners. Measured on 6.18.60: dhcpcd with `noipv6rs` and an IA configured solicits at once, with no RA, and leaves `accept_ra` as it was.

**RFC 9096 and RFC 7084, as built (A-227).**

- **A stable IAID** (WPD-10): `iaid auto` is a number made from this row's permanent id, so it's the same across restarts, reconnects, updates and an interface that's replaced, and status shows it.
- **No release on restart** (WPD-9): stopping, a change, a restart of the core or of dhcpcd, an update and a reboot never send a RELEASE. Only the `release` action does.
- **The DUID is kept** (RFC 7084 W-5): the first one dhcpcd makes is copied to the state dataset, and written back before every start, so a wiped dhcpcd directory doesn't change it. `custom-duid` sets one, and as config it goes with a backup, so a replaced box gets the same delegation.
- **The last prefix across a reboot** (L-13): the pool's prefix and when its lifetimes end are kept on the state dataset. A different prefix after a boot deprecates the stored one, as on reconnect (A-104).
- **Lifetimes never outlast the delegation** (L-15, L-16): what's advertised and handed out from a pool is capped by what's left of it, by `/ipv6/nd` and `/ipv6/dhcp-server`.
- **A null route for the delegation** (WPD-5): an `unreachable` route for the whole delegated prefix in `main`, where the LANs' own routes are, shown as a dynamic `/ip/route` or `/ipv6/route` owned by this client, so traffic to a part no LAN uses is answered with an ICMPv6 unreachable, rather than looping to the ISP. The LANs' own /64s are longer, so they win.
- **Unreachable for a prefix being deprecated** (L-14): while a pool's old prefix is deprecated, forwarded traffic from it to anywhere outside the pools' prefixes is rejected with ICMPv6 destination unreachable, code 5, "source address failed ingress/egress policy", from a generated firewall rule with its own counter, `dhcp6-stale-source`. A replaced prefix's piece stays on its interface, deprecated, until its valid lifetime ends, so the hosts still using it, and the reject's own answer, reach them on their link.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | required | interface | `dhcpcd -6 ... <interface>` | MVP | restart | Any interface, including PPPoE and L2TP. A PPP interface vanishes on reconnect, so the client restarts when it returns and asks for the same delegation, with the same IAID |
| request | list of address, prefix | address, prefix | request | `ia_na`, `ia_pd` | MVP | restart | IA_NA and IA_PD |
| prefix-length | int, 1-64 | 56 | - | `ia_pd <iaid>/::/<length> -` | MVP | restart | The length asked for, as a hint. The server decides |
| prefix-hint | IPv6 prefix | none | prefix-hint | `ia_pd <iaid>/<prefix>/<length> -` | MVP | restart | |
| delegation-min-length, delegation-max-length | int, 1-64 | 48, 64 | - | the control plane's check of the reply | MVP | yes | The delegated prefix lengths taken. A prefix outside them, one that is not global unicast (`::/8`, link-local, multicast), or one that overlaps an address or prefix the box has by config, the destination of a static route, or an address of another client, or a longer delegation to another client (of two that overlap the shorter is refused; two equal ones keep the earlier), or any prefix the kernel holds on a link or in a routing table, from any source (router advertisements, PPP, routing protocols, other WANs; A-2440), is refused and shown in `refused`; the IA_NA address is held to a host's address that is not the box's own (A-2012) |
| pool-name | `/ipv6/pool` name | none | pool-name | the pool it feeds | MVP | yes | Needed with `request` prefix. The pool's `prefix-length` says how big each piece is, and is the only setting for it |
| iaid | int, 0-4294967295, or auto | auto | - | `iaid`, `ia_na`, `ia_pd` | MVP | restart | auto is made from this row's permanent id, and kept (RFC 9096 WPD-10) |
| custom-iana-id, custom-iapd-id | int, 0-4294967295 | none | custom-iana-id | `ia_na <id>`, `ia_pd <id>` | MVP | restart | Unset uses `iaid` |
| duid-type | ll, lt, uuid | lt | - | `duid` | MVP | restart | Only for the first DUID made. After that the stored one is used |
| custom-duid | hex bytes separated by colons | none | custom-duid | the DUID file, written before start | MVP | restart | Config, so in the backup, and a replaced box asks with the same DUID |
| rapid-commit | yes, no | no | - | `option rapid_commit` | MVP | restart | Option 14 |
| use-peer-dns | yes, no | no | use-peer-dns | `/ip/dns/dynamic-server` rows | MVP | yes | Option 23's servers become dynamic forwarders while the lease lasts (A-480). Option 23 is always asked for, `option dhcp6_name_servers`, and shown in status (A-481). A link-local server is left out, as a forwarder can't carry a zone |
| use-peer-domain | yes, no | yes | - | `option dhcp6_domain_search` | MVP | restart | Option 24. Asked for and shown as the status `domain-search`; the resolver is not given the list |
| use-peer-ntp | yes, no | no | use-peer-ntp | `/system/ntp/client/server` dynamic rows | MVP | yes | Options 56 and 31's servers become NTP sources while the lease lasts (A-480). Both are always asked for, `option dhcp6_ntp_server` and `option dhcp6_sntp_servers`, and shown (A-481) |
| anonymous | yes, no | no | - | `anonymous` | MVP | restart | RFC 7844 |
| prefix-aliases | list of alias names | empty | prefix-aliases | dynamic entries of `/firewall/alias-list`, owned by this client | MVP | yes | The delegated prefix joins these while it's held, and leaves them when it's replaced or lost |
| allow-reconfigure | yes, no | no | allow-reconfigure | `noauthrequired` | MVP | restart | |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | instance stopped, with no release | MVP | flap | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| status | hook `$reason`, and the control plane's timers | status | MVP | `bound`, `renewing`, `rebinding`, `searching`, `stopped`, `disabled`, `waiting-for-interface` |
| duid | the stored DUID | duid | MVP | |
| iaid | the instance's file | - | MVP | |
| address | hook `new_dhcp6_ia_na1_ia_addr1` | - | MVP | |
| prefix | hook `new_dhcp6_ia_pd1_prefix1` | prefix | MVP | |
| prefix-length | hook `new_dhcp6_ia_pd1_prefix1_length` | - | MVP | |
| valid-lifetime, preferred-lifetime | hook `_vltime`, `_pltime`, counting down | - | MVP | |
| expires-after | computed | expires-after | MVP | |
| t1, t2 | hook `new_dhcp6_ia_pd1_t1`, `_t2`, or the IA_NA's | - | MVP | |
| renew-at, rebind-at | computed from T1 and T2 | - | MVP | |
| dns-servers | hook `new_dhcp6_name_servers` | - | MVP | |
| refused | the control plane | - | MVP | DNS or NTP servers from the reply that were not used, and why (A-1160): loopback, multicast, link-local, unspecified, IPv4-mapped or the box's own address, and any past 8; and for a DHCPv6 client a delegated prefix or address that was refused (A-2012) |
| domain-search | hook `new_dhcp6_domain_search` | - | MVP | |
| ntp-servers | hook `new_dhcp6_ntp_server`, `new_dhcp6_sntp_servers` | - | MVP | |
| server-duid | hook `new_dhcp6_server_id` | - | MVP | |
| server-address | dhcpcd's log, `REPLY6 received from` | - | MVP | Usually a link-local address |
| last-status-code | dhcpcd's log | - | MVP | Such as `NoPrefixAvail` or `NoBinding`, with the server's message |
| last-renew, renew-failures | control plane | - | MVP | A `RENEW6` or `REBIND6` reply the core takes is a renewal, for an address, a delegation or both; a Renew with no answer in 10 seconds counts as a failure (A-5491) |
| last-failure-reason | dhcpcd's log, and the control plane's timers | - | MVP | |
| options | the reply as the server sent it, from dhcpcd's lease file, decoded with the hook's values | - | MVP | Every option received: code, name, raw hex and the decoded value, such as 64 AFTR name (Q5 option 1) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| renew | `dhcpcd -6 -N <interface>` with a lease: a Renew (RFC 8415 18.2.4) with the server's DUID and the IAs held; no answer by T2 is a Rebind. `dhcpcd -6 -n` with no lease. Refused when the client isn't running (A-5380) | MVP |
| release | `dhcpcd -6 -k <interface>`: releases, then asks again. The only way a release is sent | MVP |

### Validation
- Error: two clients on one interface (E-DHCP6-1).
- Error: `request` includes prefix and `pool-name` is empty, since the delegation would go unused, or `pool-name` names no pool (E-DHCP6-2).
- Error: `custom-duid` isn't 3 to 130 hex bytes separated by colons (E-DHCP6-3).
- Warning: `prefix-length` is longer than the pool's `prefix-length`, so the pool would hold no whole piece (W-DHCP6-1).
- Warning: `rapid-commit=yes` when the ISP's server is not known to support it. Harmless, as the client falls back (W-DHCP6-2).
- Error: a `prefix-aliases` entry names no `/firewall/alias-list` (E-DHCP6-4).
- Error: `delegation-min-length` is longer than `delegation-max-length` (E-DHCP6-5).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| accept-ra | dhcpcd `ipv6rs` | The kernel owns router advertisements on every WAN, through `/ipv6/settings/interface` and the PPP clients (A-226). Two owners of one thing is what this removes |
| default-route-check | the DHCPv4 client's | DHCPv6 carries no route, so there's no default for a check to take out. The IPv6 default comes from router advertisements, and a check on one is omitted with its workaround in [routing.md](routing.md) (A-1306) |
| add-default-route, default-route-table, default-route-distance | common platform property | DHCPv6 carries no route. The default comes from the router's advertisement, which the kernel takes, or a PPP client's `add-default-route6` (A-226) |
| slaac-on-wan | dhcpcd `ipv6ra_autoconf` | The kernel's, as `/ip/settings/interface` `autoconf` |
| pool-prefix-length | common platform property | The pool's `prefix-length` says it, and two settings for one size could only disagree |
| sol-max-rt | RFC 7084 WAA-8 | Always asked for, so there's nothing to set |
| script | common platform property | Replaced by events |
| use-interface-duid | common platform property | `duid-type=ll` covers it |
| validate-server-duid | common platform property | No dhcpcd knob found |
| ia_ta | dhcpcd.conf | Temporary addresses have no use on a router WAN |
| dhcpcd direct assignment to LAN interfaces | dhcpcd `ia_pd` interface list | Bypasses `/ipv6/pool` and the RA prefix checks |
| Several IA_PDs | dhcpcd, several `ia_pd` lines | Later: `request` takes one prefix, and a pool takes one feed |

## /ipv6/dhcp-client/prefix-history

One row per delegated prefix, as `/ip/dhcp-client/lease-history` has for addresses. A prefix change renumbers the LANs, so its history matters more. Status only, kept on the state dataset under the same limit.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| interface | the client | - | MVP | |
| prefix | hook | - | MVP | |
| pool | the client's `pool-name` | - | MVP | |
| acquired, ended | control plane | - | MVP | Empty `ended` means this is the current one |
| duration | computed | - | MVP | |
| end-reason | hook, and the control plane | - | MVP | `expired, couldn't renew`, `replaced`, `released`, `no-prefix-available`, `disabled` |
| t1, t2 | hook | - | MVP | The last ones given |
| valid-lifetime, preferred-lifetime | hook | - | MVP | The last ones given |
| renewals | control plane | - | MVP | |
| server-duid | hook | - | MVP | |


## /ipv6/dhcp-server

Stateful DHCPv6: addresses for hosts, prefixes delegated to routers behind the box, such as a /60 to a second router on the LAN (A-111), and options for hosts on SLAAC that ask with an Information-Request (RFC 7084 L-9). SLAAC stays the normal way hosts get addresses, and this runs beside it where it's wanted. **It's off unless configured:** each row serves one interface, and with no rows, or every row disabled, `kea-dhcp6` doesn't run at all.

**Backend:** `kea-dhcp6` 3.0.3 for every server, run, checked, reloaded and read as `kea-dhcp4` is (`/ip/dhcp-server`). Each /64 the interface has is a Kea subnet, in a shared network named after the server when there are several, with subnet ids eight to a server from the identity allocator: the first seven for its /64s, ULA first, and the last for a server whose interface has none.

**Behaviour.**

- **Addresses follow the prefix.** Addresses come from `address-range` within each /64 the interface has, from the config or from a delegated pool through the interface's own addresses (A-104, A-105). When the ISP's prefix changes, the interface's address does, and the next pass reloads Kea with the new /64, with no commit. Leases on an old prefix are refused at their next renew.
- **No lifetime handed out is longer than what's left upstream.** For a /64 from a delegation, preferred and valid lifetimes are capped at RFC 9096's 2700 s and 5400 s, and, once less is left, at what's left of the prefix on the interface, rounded down to five minutes so the config changes no more often than that. A delegation from a pool is capped the same way by the pool's own lifetimes.
- **Delegations never include the box's own.** The pool's prefix is carved into the fewest aligned pieces that hold none of the /64s any interface of the box uses, nor `delegate-exclude`, each a Kea `pd-pools` entry, so nothing the box routes itself is ever given away.
- **A delegated prefix gets a route** to the router it went to, by the router's link-local address as Kea's hook reports it (`QUERY6_REMOTE_ADDR`), on the server's interface, with the kernel's `dhcp` protocol, so the routes subsystem leaves it alone. It's removed when the lease ends, or when the server is disabled or removed. The router's address is kept with the lease on the state dataset, so the route comes back after a restart; a delegation whose router isn't known yet says so in `route-state` until it renews.
- **The firewall.** A delegated prefix is reached through the interface it was delegated on, so its traffic is in that interface's zone.
- **One lease per IA**, as Kea gives: a router asking for two prefixes in one IA_PD gets one.
- **The server's DUID** is made once, of `server-duid-type`, and kept in `/var/lib/kea`, on the state dataset, so it survives updates and reboots. On a high-availability pair with a virtual address on a served interface it is one DUID for both boxes, so a Renew to the old active is answered by the new one: type EN, from `server-duid-enterprise-id` and `server-duid-identifier` if the type is EN and they are set, else enterprise number 32473 (the documentation number) and an identifier from a hash of the virtual addresses, which both boxes share. It is worked out from the config at each start and not kept in a file (A-2617).
- **A delegation has a subnet of its own** when the server serves /64s: the delegation's prefix, in the same shared network, holds the `pd-pools` and the prefixes of static leases. Kea has no lifetimes for a pool, so on a /64's subnet the delegation's lifetimes (RFC 9096's caps, or a deprecated delegation's preferred 0) fell on that /64's addresses, a static ULA's among them. The /64s keep their own (A-2618). A static lease's `prefix-id` that covers a /64 the box uses, or one in `delegate-exclude`, is not delegated, and the server's status says which (A-2618).

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, up to 63 bytes | required | name | control plane, and the shared network's name | MVP | yes | |
| interface | interface name | required | interface | `interfaces-config`, the subnets' `interface` | MVP | yes | |
| addresses | yes, no | no | address-pool | `pools` in each /64's subnet | MVP | yes | No hands out options and delegations only |
| address-range | string, a host part range | `::1000-::ffff` | - | `pools` `pool` | MVP | yes | Within each /64 |
| address-prefixes | all, global, ula | all | - | which /64s get a subnet | MVP | yes | |
| delegate-pool | string, an IPv6 prefix or a pool's name, or none | none | prefix-pool | `pd-pools` | MVP | yes | A `/ipv6/pool` follows the upstream delegation |
| delegate-length | int, 48-64 | 60 | prefix-length | `pd-pools` `delegated-len` | MVP | yes | |
| delegate-exclude | list of subnet-ids, up to 64 | none | - | left out of the `pd-pools` | MVP | yes | The box's own /64s are always left out |
| relay | list of IPv6 address, up to 16 | none | relay | `relay` `ip-addresses` | MVP | yes | |
| rapid-commit | yes, no | no | rapid-commit | `rapid-commit` | MVP | yes | |
| preference | int, 0-255 | 0 | preference | `preference`, option 7 | MVP | yes | Sent only when above 0 |
| aliases | list of alias names, up to 32 | none | aliases | control plane | MVP | yes | |
| address-registration | yes, no | yes | - | `addr-reg-enable`, option 148, always sent | MVP | yes | RFC 9686. Kea takes ADDR-REG-INFORM, and the hook reports `addr6_register` |
| dns-register | none, static-only, all | all | - | the lease names the registrar writes | MVP | yes | A-533. Covers this server's leases and RFC 9686 registrations, AAAA and PTR. `static-only` names only hosts with a static lease, DHCPv6 or IPv4 by the source MAC (A-531). A static lease's `dns-register` can only narrow it. Leases are handed out whatever it says |
| dns-server | list of IPv6 address, or self, up to 8 | `self`, the box's addresses | dns-server | `dns-servers`, option 23 | MVP | yes | self is the interface's ULA and global addresses, ULA first. Named as on the DHCPv4 network (A-534) |
| domain-search | list of DNS names, up to 32 | none | domain | `domain-search`, option 24 | MVP | yes | Unset is the interface's `domain` from `/ip/settings/interface` (A-535), which the server's lease names go in too |
| ntp-server | list of IPv6 address, or self, up to 8 | none | - | `ntp-server`, option 56, and `sntp-servers`, option 31 | MVP | yes | Named as on the DHCPv4 network (A-534) |
| information-refresh-time | duration, 10m-49710d6h28m14s, or auto, none | auto | - | `information-refresh-time`, option 32 | MVP | yes | auto is 4h on an interface with a /64 from a delegation |
| captive-portal-url | string, up to 512 bytes | none | - | `v6-captive-portal`, option 103 | MVP | yes | RFC 8910 |
| dhcp-options | list of option names, up to 64 | none | - | `option-data` | MVP | yes | |
| preferred-lifetime | duration, 10s-49710d6h28m14s, or unlimited | 45m | preferred-lifetime | `preferred-lifetime` | MVP | yes | Capped as above |
| valid-lifetime | duration, 10s-49710d6h28m14s, or unlimited | 1h30m | valid-lifetime | `valid-lifetime` | MVP | yes | Capped as above |
| min-preferred-lifetime | duration, 10s-49710d6h28m14s, or unlimited, or none | none | - | `min-preferred-lifetime` | MVP | yes | |
| max-preferred-lifetime | duration, 10s-49710d6h28m14s, or unlimited, or none | none | - | `max-preferred-lifetime` | MVP | yes | |
| min-valid-lifetime | duration, 10s-49710d6h28m14s, or unlimited, or none | none | - | `min-valid-lifetime` | MVP | yes | |
| max-valid-lifetime | duration, 10s-49710d6h28m14s, or unlimited, or none | none | - | `max-valid-lifetime` | MVP | yes | |
| renew-time | duration, 1s-49710d6h28m14s, or auto | auto | - | `renew-timer`, or `calculate-tee-times` | MVP | yes | |
| rebind-time | duration, 1s-49710d6h28m14s, or auto | auto | - | `rebind-timer`, or `calculate-tee-times` | MVP | yes | |
| t1-percent | int, 1-10000, hundredths of a percent | 5000 | - | `t1-percent` | MVP | yes | |
| t2-percent | int, 1-10000, hundredths of a percent | 8000 | - | `t2-percent` | MVP | yes | |
| unknown-client-policy | allow, parking, deny | allow | - | as on `/ip/dhcp-server` | MVP | yes | |
| parking-lease-time | duration, 10s-1d | 5m | - | a generated class's lifetimes | MVP | yes | |
| allowed-classes | list of class names, up to 32 | none | - | `client-classes` | MVP | yes | |
| allocator | iterative, random, flq | iterative | - | `allocator` | MVP | yes | |
| pd-allocator | iterative, random, flq | iterative | - | `pd-allocator` | MVP | yes | |
| cache-threshold | int, 0-99, percent | 0 | - | `cache-threshold` | MVP | yes | |
| cache-max-age | duration, 1s-1d, or unlimited | unlimited | - | `cache-max-age` | MVP | yes | |
| lease-max | int, 1-16777216, or unlimited | unlimited | - | `limits` hook `address-limit` | MVP | yes | A-534's per-network limit: a DHCPv6 server is one interface's network |
| leases-per-client | int | none | - | none: Kea has no per-client lease limit | Later | yes | A-534. Kea gives an address per IA a client asks for, with no cap per DUID; as on IPv4, the core could only take leases back. Owner, 2026-11-07: Later. When built, default 1 address per client, counted apart from delegated prefixes, which keep no cap by default, as a downstream router may ask for several |
| rogue-detection | yes, no | yes | - | none yet: nothing looks for other DHCPv6 servers | Later | yes | A-534. The DHCPv4 probe and snooper have no DHCPv6 half; the switch comes with one, as a switch with nothing behind it would be a setting that does nothing. Owner, 2026-11-07: Later |
| delegation-max | int, 1-16777216, or unlimited | unlimited | - | `limits` hook `prefix-limit` | MVP | yes | |
| pd-exclude | prefix | none | - | `pd-pools` `excluded-prefix`, RFC 6603 | Later | yes | One prefix of each delegation, for the link between the routers |
| delegate-lengths | list of ints | none | - | several `pd-pools`, chosen by the router's hint | Later | yes | |

**Static leases** are `/ipv6/dhcp-server/lease` rows.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | compile and the process | - | MVP | running, waiting-for-interface, waiting-for-prefix, failed or disabled, with why |
| prefixes | compile | - | MVP | Each /64 and its subnet id |
| delegate-prefix | compile | - | MVP | The prefix delegations come from, and what's kept out |
| active-leases | the bound address leases of its subnets in the lease table | - | MVP | |
| pool-total, pool-free | pool-total: Kea `total-nas`; pool-free: that less the lease-table count, never below 0 | - | MVP | |
| delegations | lease table and routes | - | MVP | Each prefix, its router and its route |
| delegations-total, delegations-free | Kea `total-pds`, `assigned-pds` | - | MVP | |
| declined-addresses, reclaimed-leases | Kea | - | MVP | |
| allocation-failures | Kea `subnet[id].v6-allocation-fail` | - | MVP | Rising raises `dhcp-server-allocation-failed:6/<name>` |
| registered-addresses | lease table | - | MVP | RFC 9686 registrations |
| packets-received, packets-sent | Kea `pkt6-received`, `pkt6-sent` | - | MVP | Box-wide |
| solicits, advertises, requests, replies, renews, rebinds, releases, declines, info-requests | Kea `pkt6-*` | - | MVP | Box-wide |
| dropped | Kea `pkt6-receive-drop` | - | MVP | |
| last-event | lease table | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reclaim | Kea `leases-reclaim` | MVP |

### Validation
- Error: two direct servers on one interface (E-DHCP-1), or one on an interface a `/ipv6/dhcp-relay` relays (E-DHCP-2).
- Error: `delegate-length` no longer than a literal `delegate-pool` (E-DHCP-25), or a `delegate-pool` name that's no `/ipv6/pool` (E-DHCP-26).
- Error: a `delegate-exclude` past the end of a literal `delegate-pool` (E-DHCP-28). With a pool named instead, the prefix isn't known until it arrives, so an exclude past its end is ignored and said so in the server's `why`. A server that serves its /64s while its delegation waits for a prefix is `running`, with the wait in `why`; `waiting-for-prefix` is for one with nothing to serve.
- Error: `delegate-exclude` with no `delegate-pool`, `address-range` with `addresses=no`, `parking-lease-time` without parking (E-DHCP-5).
- Error: the lifetime and timer order rules (E-DHCP-10, E-DHCP-11), and a non-https `captive-portal-url` (E-DHCP-8).
- Warning: `delegate-length` other than a multiple of 4 (W-DHCP-8), which can't be written on a nibble boundary in reverse DNS.
- Notice: `rapid-commit` (N-DHCP-4).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Reconfigure | RFC 8415 | Kea's manual: "Client reconfiguration (RECONFIGURE) is not yet supported". Hosts learn a new prefix at T1, which the 45-minute default keeps short |
| Temporary addresses (IA_TA) | Kea | Hosts make their own privacy addresses with SLAAC |
| Leasequery, bulk leasequery | Kea hooks | Carrier features |
| High availability of leases | Kea HA hook | `Later`: M12 replicates leases through the control plane (A-393) |
| `kea-dhcp-ddns` | Kea | Names go to unbound through the control plane |

## /ipv6/dhcp-server/lease

A static DHCPv6 lease: a Kea reservation in each subnet of its server, by DUID or by MAC (Kea finds a client's MAC from a link-layer DUID, a relay's option 79 or its EUI-64 link-local address, `mac-sources any`; a client with another kind of DUID and a random address has none, so use its DUID). A `block-access` lease by MAC drops a client found by any of those: its DUID-LL or DUID-LLT, option 79, and its link-local source or relay peer address.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| server | server name | required | server | which subnets the reservation goes in | MVP | yes | |
| duid | string, hex bytes | none | duid | `duid` | MVP | yes | One of duid and mac-address |
| mac-address | MAC | none | mac-address | `hw-address` | MVP | yes | |
| address | string, a host part | none | address | `ip-addresses`, the host part in each /64 | MVP | yes | Follows a prefix change |
| prefix-id | string, a subnet-id in hex | none | - | `prefixes`, the piece at `delegate-length` | MVP | yes | Follows a prefix change |
| host-name | DNS name | none | host-name | `hostname` | MVP | yes | |
| aliases | list of alias names, up to 32 | none | aliases | control plane | MVP | yes | |
| alias-mode | bound, always | bound | - | control plane | MVP | yes | |
| block-access | yes, no | no | - | `DROP` class test | MVP | yes | Only on this lease's `server` |
| classes | list of class names, up to 16 | none | - | `client-classes` | MVP | yes | |
| dhcp-options | list of option names, up to 64 | none | - | `option-data` | MVP | yes | |
| dns-register | yes, no | yes | - | the lease names the registrar writes | MVP | yes | |
| iaid | int | none | iaid | | Later | yes | Kea reserves for a client, whatever IA it asks in |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| status, dynamic, type, active-address, active-duid, active-mac-address, iaid, active-server, host-name, classes, preferred-lifetime, valid-lifetime, expires-after, last-seen, router, route-state, active-aliases, interface, relay-address | the lease table, from Kea's events and `lease6-get-all` | - | MVP | |
| dns-name, dns-state | DNS registrar | - | MVP | As on the IPv4 lease |
| router-alarm | Lease table | - | MVP | Shown on a delegated prefix only when a message for it came from a source other than the router, or the interface, it was established with (A-970). Text says which source and which router; the route was not changed. Always present, empty when there is nothing to say (A-1697). Cleared by a new binding (release, decline or expiry) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| import | Loads leases into a candidate, from csv, cli or Kea's format | MVP |
| export | Writes them in one of those | MVP |

### Validation
- Error: not exactly one of `duid` and `mac-address` (E-DHCP-12), an unknown server (E-DHCP-13), an `address` on a server with `addresses=no` or a `prefix-id` on one that delegates nothing, outside its pool, or covering a /64 of the server's `delegate-exclude` where the pool is written as a prefix (E-DHCP-14, A-2618), and duplicates on one server (E-DHCP-15), and an address that is one of the box's own (E-DHCP-30, both families).

## /ipv6/dhcp-server/active

Every lease `kea-dhcp6` holds now: addresses, delegated prefixes and registered addresses, static and dynamic.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| address | Kea lease | - | MVP | The row's id: an address or a prefix |
| status, dynamic, type, active-address, active-duid, active-mac-address, iaid, active-server, host-name, classes, preferred-lifetime, valid-lifetime, expires-after, last-seen, router, route-state, active-aliases, interface, relay-address, dns-name, dns-state | as on `/ipv6/dhcp-server/lease` | - | MVP | |
| router-alarm | Lease table | - | MVP | Shown on a delegated prefix only when a message for it came from a source other than the router, or the interface, it was established with (A-970). Text says which source and which router; the route was not changed. Always present, empty when there is nothing to say (A-1697). Cleared by a new binding (release, decline or expiry) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| make-static | Copies a lease into a static lease in a candidate | MVP |
| remove | Deletes a lease from Kea with `lease6-del`. A delegation's route goes with it | MVP |

## /ipv6/dhcp-server/lease-history

One row per binding of an address or prefix.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| address, type, duid, iaid, host-name, server, router, start, end, end-reason, renewals | lease table | - | MVP | |

## /ipv6/dhcp-server/option

A named custom DHCPv6 option, as `/ip/dhcp-server/option` is for DHCPv4. Option 17's sub-options are in `vendor-<id>`, with `vendor-opts` beside them.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, up to 63 bytes | required | - | control plane | MVP | yes | |
| code | int, 1-65535 | required | - | `code` | MVP | yes | |
| type | auto, string, binary, empty, boolean, fqdn, ipv4-address, ipv6-address, ipv6-prefix, uint8, uint16, uint32, int8, int16, int32, tuple | auto | - | `option-def` `type` | MVP | yes | |
| array | yes, no | no | - | `array` | MVP | yes | |
| value | string, up to 4096 bytes | none | - | `data` | MVP | yes | |
| space | dhcp6, vendor | dhcp6 | - | `space` | MVP | yes | |
| vendor-id | int, 1-4294967295, or none | none | - | `vendor-<id>`, `vendor-opts` | MVP | yes | |
| vendor-class | string, up to 255 bytes | none | - | a class matched on option 16 | MVP | yes | |
| force | yes, no | no | - | `always-send` | MVP | yes | |
| never-send | yes, no | no | - | `never-send` | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| raw-value, kea-name, used-by | control plane | - | MVP | |

### Validation
- As `/ip/dhcp-server/option`, with DHCPv6's codes (E-DHCP-16 to E-DHCP-19).

## /ipv6/dhcp-server/class

A set of DHCPv6 clients, as `/ip/dhcp-server/class` is for DHCPv4. The MAC is read from a DUID-LL or DUID-LLT, or a relay's option 79.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, up to 63 bytes | required | - | `fw-c-<name>` | MVP | yes | |
| match | all, any | all | - | | MVP | yes | |
| vendor-class | string, up to 255 bytes | none | - | `option[16]`, after its enterprise number | MVP | yes | |
| user-class | string, up to 255 bytes | none | - | `option[15]` | MVP | yes | |
| mac-prefix | list of MAC prefixes, up to 32 | none | - | `option[1]`, or `relay6[0].option[79]` | MVP | yes | |
| client-arch | list of int, 0-65535, up to 16 | none | - | `option[61]` | MVP | yes | |
| interface | interface name | none | - | `pkt.iface` | MVP | yes | |
| interface-id | string, text or 0x hex | none | - | `relay6[0].option[18]` | MVP | yes | |
| remote-id | string, text or 0x hex | none | - | `relay6[0].option[37]`, after its enterprise number | MVP | yes | |
| relay-address | list of IPv6 address, up to 16 | none | - | `relay6[0].linkaddr` | MVP | yes | |
| expression | string, up to 1024 bytes | none | - | `test` | MVP | yes | |
| dhcp-options | list of option names, up to 64 | none | - | `option-data` | MVP | yes | |
| lease-time | duration, 10s-49710d6h28m14s, or unlimited, or server | server | - | `valid-lifetime` | MVP | yes | |
| min-lease-time | duration, 10s-49710d6h28m14s, or unlimited, or server | server | - | `min-valid-lifetime` | MVP | yes | |
| max-lease-time | duration, 10s-49710d6h28m14s, or unlimited, or server | server | - | `max-valid-lifetime` | MVP | yes | |
| preferred-lifetime | duration, 10s-49710d6h28m14s, or unlimited, or server | server | - | `preferred-lifetime` | MVP | yes | |
| drop | yes, no | no | - | `DROP` | MVP | yes | |
| packet-rate-limit | int, 1-1000000, or unlimited | unlimited | - | `limits` `rate-limit` | MVP | yes | |
| lease-limit | int, 1-16777216, or unlimited | unlimited | - | `limits` `address-limit` and `prefix-limit` | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| used-by, active-leases, kea-test | control plane | - | MVP | |

## /ipv6/dhcp-server/settings

What every DHCPv6 server shares: `kea-dhcp6`'s own settings, as `/ip/dhcp-server/settings` with the same backend knobs, less DHCPv4's socket type, outbound interface, client id, compatibility switches and other-server probe, and with the server's DUID.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| decline-probation | duration, 0s-365d | 24h | - | `decline-probation-period` | MVP | yes | |
| reclaim-interval | duration, 1s-1d, or none | 10s | - | `reclaim-timer-wait-time` | MVP | yes | |
| max-reclaim-leases | int, 0-1000000 | 100 | - | `max-reclaim-leases` | MVP | yes | |
| max-reclaim-time | int, 0-100000, ms | 250 | - | `max-reclaim-time` | MVP | yes | |
| unwarned-reclaim-cycles | int, 0-1000 | 5 | - | `unwarned-reclaim-cycles` | MVP | yes | |
| hold-reclaimed-time | duration, 1s-365d, or none | 1h | - | `hold-reclaimed-time` | MVP | yes | |
| flush-reclaimed-interval | duration, 1s-1d, or none | 25s | - | `flush-reclaimed-timer-wait-time` | MVP | yes | |
| lfc-interval | duration, 1s-7d, or none | 1h | - | `lfc-interval` | MVP | yes | |
| lease-checks | none, warn, fix, fix-del, del | warn | - | `lease-checks` | MVP | yes | |
| multi-threading | yes, no | yes | - | `enable-multi-threading` | MVP | yes | |
| thread-pool-size | int, 1-256, or auto | auto | - | `thread-pool-size` | MVP | yes | |
| packet-queue-size | int, 1-65535 | 64 | - | `packet-queue-size` | MVP | yes | |
| parked-packet-limit | int, 0-65535 | 256 | - | `parked-packet-limit` | MVP | yes | |
| statistic-sample-count | int, 0-1000 | 20 | - | `statistic-default-sample-count` | MVP | yes | |
| statistic-sample-age | duration, 0s-1d | 0s | - | `statistic-default-sample-age` | MVP | yes | |
| log-level | error, warn, info, debug | warn | - | `loggers` | MVP | yes | |
| log-dhcp | yes, no | no | - | `kea-dhcp6.packets` and the rest at info | MVP | yes | |
| forensic-log | yes, no | no | - | `legal_log` | MVP | yes | |
| forensic-log-days | int, 1-3650 | 90 | - | control plane | MVP | yes | |
| forensic-request-format | string, up to 1024 bytes | none | - | `request-parser-format` | MVP | yes | |
| forensic-response-format | string, up to 1024 bytes | none | - | `response-parser-format` | MVP | yes | |
| lenient-option-parsing | yes, no | no | - | `lenient-option-parsing` | MVP | yes | |
| server-duid-type | LLT, EN, LL | LLT | - | `server-id` `type`, with `persist` | MVP | yes | Made once, then kept. Ignored on a high-availability pair with a virtual address, which has one EN DUID for both boxes (A-2617) |
| server-duid-enterprise-id | int, 0-4294967295 | 0 | - | `server-id` `enterprise-id` | MVP | yes | |
| server-duid-identifier | string, up to 256 bytes | none | - | `server-id` `identifier` | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state, pid, uptime, reloads, sockets, multi-threading, thread-pool-size, packet-queue-size, config-hash, version, last-error, lease-file, config-file | as on `/ip/dhcp-server/settings` | - | MVP | |
| server-duid | Kea's `kea-dhcp6-serverid` file | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| restart | Stops `kea-dhcp6` and starts it again | MVP |
| reclaim | Kea `leases-reclaim` | MVP |
| reset-statistics | Kea `statistic-reset-all` | MVP |

## /ipv6/dhcp-relay

A DHCPv6 relay agent on one interface (A-304), with RFC 8415's Relay-Forward and Relay-Reply messages.

**Backend:** in the core. A UDP socket on port 547, bound to the interface and in `ff02::1:2`, takes clients' messages and, when allow-downstream-relays is on, those of relays below. A Relay-Forward from the clients' interface is dropped and counted unless it is on (A-3045). Each becomes a Relay-Forward, with one more hop, the link address, the client's address as peer address, the message in option 9, and this relay's interface id (option 18), remote id (option 37), subscriber id (option 38) and the client's MAC (option 79, read from the frames by a packet socket), sent from the address toward the first server to every server. A Relay-Reply is acted on only when it comes from a server where that server is (A-804): a unicast server's address arriving on the interface of the kernel's route to it, a link-local server's on `upstream-interface`, and for a multicast server any unicast source, but only on `upstream-interface`, each read from the datagram's `IPV6_PKTINFO`; otherwise it's dropped, counted in `dropped-unknown-server` or `dropped-wrong-interface`, and the second raises the alarm `dhcp-relay-refused-reply:6/<name>`. It must then have a hop count under `max-hops`, this relay's interface id (or link address), and inside it a message only a server sends: an Advertise, Reply or Reconfigure with hop count 0, or a Relay-Reply for a relay below whose hop count is one less; and its peer address must be link-local or on the interface's prefixes. Its message goes to the peer address on the interface, to port 546, or 547 for a relay below. A Reply that delegates a prefix gets a route to it by the router's address, with the kernel's `dhcp` protocol, for its valid lifetime (RFC 8987), unless the prefix isn't global unicast, its length is outside `delegation-min-length` to `delegation-max-length`, it overlaps a prefix the box has, the main table already has a route to it of another protocol, another relay holds it, or the relay already holds `max-delegations`: each refusal is counted in `dropped-delegations`, logged, and raises `dhcp-relay-refused-delegation:6/<name>`. A Reply for a prefix the relay holds that is relayed to another address leaves the route where it is and probes the router that holds it: the route moves only if that router no longer answers neighbour discovery, and otherwise `contested-delegation` is raised naming both addresses and counted in `dropped-delegations` (A-2013). No delegation can make a default route.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, up to 63 bytes | required | name | control plane | MVP | yes | |
| interface | interface name | required | interface | the client side's socket | MVP | yes | |
| servers | list of IPv6 address, up to 8 | required | dhcp-server | where each message goes | MVP | yes | `ff05::1:3` is all servers on the site |
| upstream-interface | interface name | none | - | the zone of a multicast or link-local server | MVP | yes | |
| link-address | IPv6 address, or auto | auto | link-address | Relay-Forward `link-address` | MVP | yes | |
| max-hops | int, 1-32 | 8 | - | `hop-count` | MVP | yes | HOP_COUNT_LIMIT |
| allow-downstream-relays | yes, no | no | - | whether a Relay-Forward arriving on the clients' interface is relayed | MVP | yes | A-3045, as the DHCPv4 relay's (A-1227). A client on the segment can write a Relay-Forward with any link address in it, and a server that picks the subnet by the relay nearest the client then serves it from a link it is not on: it can run that pool dry, and the server records a host that is not there. So by default such a message is dropped and counted. Set it on a segment with relays below this one. The hop count check stays as it is |
| interface-id | string, text or 0x hex, or interface, none | interface | interface-id | option 18 | MVP | yes | |
| remote-id | string, text or 0x hex, or none | none | remote-id | option 37 | MVP | yes | |
| remote-id-enterprise | int, 0-4294967295 | 0 | - | option 37's enterprise number | MVP | yes | |
| subscriber-id | string, text or 0x hex, or none | none | subscriber-id | option 38 | MVP | yes | |
| client-link-layer | yes, no | yes | - | option 79 | MVP | yes | The client's MAC is the one the frame that carried the message came from, found by the source address and the transaction id together; a second MAC for the same message, or none seen, sends no option 79 (A-4140) |
| route-delegations | yes, no | yes | - | routes from each Reply's IA_PD | MVP | yes | The routes are kernel routes of protocol dhcp, held until the delegation's valid lifetime ends. They are taken out when the relay is stopped, deleted or changed in any way that restarts it (`no` here is one), and a core that is started again removes the ones the last left, found from a file of what the relays installed under `relay/` in the state directory, since the DHCP server's delegation routes share the protocol and must stay. The relay learns its delegations again from the next Reply that passes through it (A-1162) |
| delegation-min-length | int, 16-128 | 48 | - | the shortest delegated prefix given a route | MVP | yes | A-804 |
| delegation-max-length | int, 16-128 | 64 | - | the longest delegated prefix given a route | MVP | yes | A-804 |
| max-delegations | int, 1-65535 | 1024 | - | routes the relay holds at once | MVP | yes | A-804 |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state, listening-on, requests, replies, dropped-hops, dropped-malformed, dropped-unknown-server, dropped-send, last-request, last-reply | the relay | - | MVP | |
| dropped-wrong-interface, dropped-delegations, dropped-fault | counters | - | MVP | Each raises an alarm for ten minutes (A-804) |
| dropped-downstream-relay | counter | - | MVP | Relay-Forward messages dropped while allow-downstream-relays is off |
| link-address | the relay | - | MVP | |
| delegations | the relay's routes | - | MVP | |

### Validation
- Error: two relays on one interface (E-RELAY-1), a multicast or link-local server with no `upstream-interface` (E-RELAY-2), a server that's the link address (E-RELAY-3), no interface id with a link address of `::` (E-RELAY-4), the clients' own interface as upstream (E-RELAY-5), or `delegation-min-length` over `delegation-max-length` (E-RELAY-7).
- Warning: a remote id with enterprise number 0 (W-RELAY-1).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| vrf | common platform property | `Later`, with VRF |

## /ipv6/pool

A named IPv6 prefix, static or fed by DHCPv6 prefix delegation.

**Backend:** control plane data, consumed by `/ip/address`, `/ipv6/nd/prefix`, `/ipv6/nd` `route`, `/ipv6/dhcp-server`, `/firewall/nat` NPTv6 and the `<interface>@<pool>` forms (A-106, A-107). A pool with no `prefix` is a delegated one: the `/ipv6/dhcp-client` whose `pool-name` names it feeds it.

**A delegated pool across a restart and a reboot.** Its last prefix, with when its lifetimes end, is kept on the state dataset. After a restart or a boot it's used again while its valid lifetime lasts, so the LAN keeps its addresses while the client asks again, and a different prefix from the server then deprecates the stored one as a reconnect would (RFC 9096, L-13, A-104).

**What's taken from it.** Each piece is the pool's prefix cut at `prefix-length`, picked by `subnet-id`: `10` of a /48 at /64 is `<prefix>:10::/64`. A `subnet-id` of `auto` is picked once from the identity store and kept (A-105). A delegation smaller than one piece's place needs is accepted and logged as an error, as RFC 7084 WPD-3 asks: what doesn't fit waits with `waiting-for-pool: subnet-id outside prefix`, the rest keep their place, an alarm names what's waiting, and nothing is renumbered to fit.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | DNS label, 1-63 | required | name | control plane only | MVP | yes | Also what `<interface>@<pool>` names |
| prefix | IPv6 prefix | none | prefix | control plane | MVP | yes | Empty when a DHCPv6 client feeds it. `generate-ula` fills it with a ULA /48 |
| prefix-length | int, 1-128 | 64 | prefix-length | control plane | MVP | yes | Size of each piece taken from it. The only setting for it: `/ipv6/dhcp-client` has none of its own |
| from-pool | pool name | none | from-pool | control plane | Later | yes | Takes a prefix from another pool |
| comment | string | empty | comment | control plane only | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| actual-prefix | static value, or the feeding client's delegation | actual-prefix | MVP | Empty while a delegated pool has none |
| valid-lifetime | the delegation, counting down | valid-lifetime | MVP | `forever` for a static pool |
| preferred-lifetime | the delegation, counting down | preferred-lifetime | MVP | |
| dynamic | control plane | dynamic | MVP | True when fed by a client |
| allocations | control plane | used | MVP | Each piece taken: its prefix, its `subnet-id`, and what holds it, such as `/ip/address <id> on lan0`, or why it's waiting |
| fed-by | control plane | - | MVP | The client that feeds it, and its interface |
| changed-at | control plane | - | MVP | When its prefix last changed |
| previous-prefix | control plane | - | MVP | What it held before, while that's still being deprecated, and until when |
| state | control plane | - | MVP | `static`, `delegated`, `waiting-for-delegation`, or `delegation-unusable` while its WAN has no default route or its lease is rebinding |

### Actions
| Action | What it does | Tier |
|---|---|---|
| generate-ula | Fills `prefix` with a ULA /48 from a random global id, as RFC 4193 says, in the candidate. It's then ordinary config: it doesn't change by itself, and goes with export and backup | MVP |

**Static, delegated and ULA side by side.** A LAN can have any mix: a static GUA, from a provider that routes a fixed prefix, a /64 from a delegated pool, and a ULA from a static pool. Only a delegated pool changes by itself. When it does, only what's taken from it moves, each network to the same `subnet-id` in the new prefix, and a static address or advertised prefix, GUA or ULA, is left as it is. DNS and other services the LAN relies on are best on the ULA, which never changes (A-105).

### Validation
- Error: `prefix` isn't IPv6, or `prefix-length` is shorter than `prefix` (E-POOL-1).
- Error: two pools overlap (E-POOL-2).
- Error: two `/ip/address` rows take one `subnet-id` of one pool, or a static pool's `subnet-id` is outside it (E-POOL-3). For a delegated pool, the size is only known at runtime, so that's the waiting state above.
- Error: two `/ipv6/dhcp-client` rows feed one pool, or a client feeds a pool with a `prefix` (E-POOL-4).
- Warning: a pool with no `prefix` that no client feeds. Consumers report waiting (W-POOL-1).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| None | | |

## /system/ntp/client

Time synchronisation.

**Backend:** chronyd from `chrony-nts`, started by the core on a generated `chrony.conf`, with `sourcedir` for sources, so that server changes apply through `chronyc reload sources` without a restart. `/system/ntp/client/server` holds the source list. The core reaches chronyd only through its Unix socket, with `cmdport 0`, so nothing on the network can. **chronyd runs only when it has something to do:** a source, or `/system/ntp/server` enabled. With neither, the alarm `ntp-no-source` stays up, as there is no default source (the owner's question Q9 in the M7 audit).

**Fixed, not settings:**

- `leapseclist /usr/share/zoneinfo/leap-seconds.list`, the time zone database's own list. Alpine 3.24's `tzdata` has it and has no `right/` zones, measured on 2026-11-06, so `leapsectz right/UTC` would find nothing.
- `logchange 0.5`: a step or slew of more than half a second is written to chronyd's log, which the core reads into `clock-steps`, as a silent step breaks logs and certificates.
- `ntsdumpdir` on the state dataset, for the client's NTS cookies and the server's keys, so a restart doesn't redo NTS-KE.
- `chronyc onoffline` after each commit and each 30-second pass, so a source with no route is marked offline and isn't polled into a dead WAN, and comes back when the route does.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| disabled | yes, no | no | enabled | chronyd run while there's a source | MVP | restart | |
| makestep-threshold | duration, 0s-365d | 1s | - | `makestep` first argument | MVP | restart | Needed on boxes with no good RTC |
| makestep-limit | int, -1-1000000 | 3 | - | `makestep` second argument | MVP | restart | Updates during which a step is allowed. -1 is always |
| rtcsync | yes, no | yes | - | `rtcsync` | MVP | restart | Kernel copies time to the RTC every 11 minutes on Linux |
| authselectmode | require, prefer, mix, ignore | mix | - | `authselectmode` | MVP | restart | With `mix`, one plain source can still steer a clock that has NTS sources. W-NTP-4 suggests `prefer` once there's an NTS source |
| minsources | int, 1-16 | 1 | - | `minsources` | MVP | restart | Written only above 1 |
| maxdistance | int, 1-100 | 3 | - | `maxdistance` | MVP | restart | Seconds. Written only when not 3 |
| maxclockerror | decimal ppm, 0-1000 | 1 | - | `maxclockerror` | MVP | restart | Written only when not 1 |
| maxchange-offset | duration, 1ms-365d | none | - | `maxchange`, its threshold | MVP | restart | Refuses a clock update larger than this, after `maxchange-start` updates: one source that goes wrong can't carry the clock a long way. Empty is off. chronyd exits after `maxchange-ignore` refusals and is started again (W-NTP-11) |
| maxchange-start | int, 0-1000000 | 1 | - | `maxchange`, its delay | MVP | restart | Updates after start before the check applies, so the first correction of a clock far out is allowed |
| maxchange-ignore | int, 0-1000 | 1 | - | `maxchange`, its ignore count | MVP | restart | Large updates to ignore before chronyd exits |
| leapsecmode | system, step, slew, ignore | system | - | `leapsecmode` | MVP | restart | Written only when not `system` |
| source-address | list of IP addresses, one of each family | any | - | `bindacqaddress` | MVP | restart | `bindacqaddress`, one line for each. E-NTP-6 for two of one family |
| acquisition-port | int, 1-65535 | none | - | `acquisitionport` | MVP | restart | Empty is a port chosen at random for each request |
| acquisition-device | interface name | none | - | `bindacqdevice` | MVP | restart | Interface name |
| dscp | int, 0-63 | 0 | - | `dscp` | MVP | restart | Written only when not 0 |
| refresh | duration, 1m-365d | 14d | - | `refresh` | MVP | restart | How often source names are looked up again. Written only when not 14d. Not the `refresh` action, which looks them up now |
| nts-refresh | duration, 1h-365d | 28d | - | `ntsrefresh` | MVP | restart | chrony's default, four weeks |
| hwtimestamp | list of interface names | empty | - | `hwtimestamp` | MVP | restart | A card that can't timestamp stops chronyd starting, so a bad name is a failed commit, not a quiet fallback |
| trusted-certs | list of certificate names | empty | - | `ntstrustedcerts 0`, a file the core writes from the trusted rows | MVP | restart | For NTS sources with a private CA. Set 0, which has the system's CAs too unless `nosystemcert` Only an enabled row marked `trusted` counts: a disabled one, or one that isn't trusted, gives no CA, and a connection that depended on it fails. |
| nosystemcert | yes, no | no | - | `nosystemcert` | MVP | restart | Set 0 then holds only `trusted-certs` |
| nocerttimecheck | int, 0-100 | 1 | - | `nocerttimecheck` | MVP | restart | Upstream default is 0. A box with no RTC cannot validate an NTS certificate before its clock is set. |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| status | `chronyc -c tracking`, Leap status and Reference ID | status | MVP | synchronised, unsynchronised, stopped, or no-source |
| synced-server | `chronyc -c tracking`, Reference ID | synced-server | MVP | |
| stratum | `chronyc -c tracking`, Stratum | synced-stratum | MVP | |
| offset | `chronyc -c tracking`, System time | system-offset | MVP | Seconds the clock is from true time now |
| last-offset | `chronyc -c tracking`, Last offset | - | MVP | |
| rms-offset | `chronyc -c tracking`, RMS offset | - | MVP | |
| frequency | `chronyc -c tracking`, Frequency | freq-drift | MVP | ppm |
| leap-status | `chronyc -c tracking`, Leap status | - | MVP | Normal, Insert second, Delete second, Not synchronised |
| skew | `chronyc -c tracking`, Skew | - | MVP | ppm |
| root-delay | `chronyc -c tracking`, Root delay | - | MVP | |
| root-dispersion | `chronyc -c tracking`, Root dispersion | - | MVP | |
| update-interval | `chronyc -c tracking`, Update interval | - | MVP | |
| sources | `chronyc -c sources` | - | MVP | Each as chronyd has it. See `/system/ntp/client/server` |
| activity | `chronyc -c activity` | - | MVP | online, offline, burst, unresolved. An unresolved source is a name DNS couldn't answer |
| clock-steps | chronyd's log, from `logchange` | - | MVP | How many times the clock moved by more than half a second since the core started counting, and the last. The log is read as it grows and cut back in place to 256 KiB past 1 MiB, and the count is kept, so a cut never lowers it |

### Actions
| Action | What it does | Tier |
|---|---|---|
| burst | `chronyc burst` | Later |
| step-now | `chronyc makestep` | MVP |
| refresh | `chronyc refresh`, resolving names again | Later |
| reset-sources | `chronyc reset sources` | Later |

### Validation
- Notice N-NTP-1: `disabled=no` and no sources. The clock stays free-running, chronyd doesn't run unless the server is on, and DNSSEC and NTS can fail. A notice, not a warning, as every box has it until a source is set, and the `ntp-no-source` alarm is what stays up (A-232).
- Warning W-NTP-2: an NTS source is configured and `nocerttimecheck=0`, so a box with no RTC can't check the server's certificate until its clock is set.
- Warning W-NTP-3: every source is a hostname. An IP-addressed source lets the clock start with no working DNS, which DNSSEC needs the clock for.
- Warning W-NTP-4: an authenticated source (NTS or a symmetric key), and `authselectmode=mix`, so a plain source can still steer the clock. `prefer` stops that while an authenticated source is usable.
- Error E-NTP-1: `chronyd -p` rejects the generated config.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| mode broadcast, multicast, manycast | common platform property | Unicast and pool only. Broadcast time is unauthenticated. |
| vrf | common platform property | No VRF path in the agreed tree |
| reset-freq-drift | common platform command | chrony handles this through its drift file, and `reset-sources` is available |
| log, logdir | chrony.conf | Statistics files are not needed. Status comes from chronyc. |
| logchange | chrony.conf | Fixed at 0.5 s, as above |
| leapsectz | chrony.conf | Alpine's `tzdata` has no `right/` zones, measured. `leapseclist` with the database's own list does the same |
| ntsaeads | chrony.conf | The default is the only two there are |
| maxslewrate, maxupdateskew, maxdrift, corrtimeratio | chrony.conf | Specialist tuning |
| lock_all | chrony.conf | No need on an appliance with no swap |
| refclocks | chrony.conf | No hardware reference clock is in scope |
| use-peer-ntp | common platform property | Set per client instead, as `use-peer-ntp` on `/ip/dhcp-client` and `/ipv6/dhcp-client`, whose servers become dynamic rows of `/system/ntp/client/server` (A-480) |

## /system/ntp/client/server

One NTP source.

**Backend:** one `server` or `pool` line in a `.sources` file, applied with `chronyc reload sources`. Status pairs each of chronyd's sources with its row by the name in config, from `chronyc -c -N sources`. A WAN client with `use-peer-ntp` adds dynamic rows here, named for it, while its lease lasts (A-480): they come after configured sources, and an address that is also configured is written once.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | hostname or IP address | required | servers | `server` or `pool` argument | MVP | yes | |
| pool | yes, no | no | - | `pool` instead of `server` | MVP | yes | |
| iburst | yes, no | yes | - | `iburst` | MVP | yes | |
| minpoll | int, -7-24 | 6 | - | `minpoll` | MVP | yes | 64 seconds |
| maxpoll | int, -7-24 | 10 | - | `maxpoll` | MVP | yes | 1024 seconds |
| nts | yes, no | no | - | `nts` | MVP | yes | Needs the `chrony-nts` package |
| ntsport | int, 1-65535 | 4460 | - | `ntsport` | MVP | yes | The server's NTS-KE port |
| trusted-certs | list of certificate names | empty | - | `certset`, with an `ntstrustedcerts` set of its own | MVP | yes | Trusted rows this source alone is checked against, with no system CA. Sources with the same list share a set. chronyd reads a set's file when it starts a key exchange for a source, so a change of the certificates in a set that exists is a rewrite of the file and two `chronyc reload sources` (the sources that use it taken away, then put back), with chronyd running; a new set, or the loss of the last, changes `chrony.conf` and restarts chronyd (A-1883) Only an enabled row marked `trusted` counts: a disabled one, or one that isn't trusted, gives no CA, and a connection that depended on it fails. |
| prefer | yes, no | no | - | `prefer` | MVP | yes | |
| noselect | yes, no | no | - | `noselect` | MVP | yes | |
| trust | yes, no | no | - | `trust` | MVP | yes | |
| require | yes, no | no | - | `require` | MVP | yes | |
| maxsources | int, 1-16 | 4 | - | `maxsources` | MVP | yes | Pool only |
| maxdelay | duration, 1ms-1m | none | - | `maxdelay` | MVP | yes | Empty is chrony's own, 3 s |
| port | int, 1-65535 | 123 | - | `port` | MVP | yes | |
| version | int, 1-4 | 4 | - | `version` | MVP | yes | |
| family | any, ipv4, ipv6 | any | - | the address of that family, resolved by the control plane | MVP | yes | The box looks the name up itself and gives chronyd the first address of that family (a pool's, up to `maxsources`), as chrony has no option for one family of a name, and the catalogue's `ipv4`/`ipv6` words are not `server` options. Looked up by the control plane every 5 minutes and when a source is first named, off the commit (a commit reads the last answer and waits for no lookup), the addresses sorted. A failed lookup keeps the last answer; before the first answer, or with none of that family, there is no source, and the ntp-source-unresolved alarm says so. A changed answer starts a reconcile. E-NTP-7 for a literal address of the other family, E-NTP-8 with `nts`, which is checked against the name chronyd is given |
| key-id | int, 1-4294967295 | none | auth-key | `key` | MVP | yes | The key's number in the server's key file. Set with `key` (E-NTP-11 otherwise), and not with `nts` (E-NTP-10). Two sources with one number must have the same `key-type` and the same `key`, which a named secret gives (E-NTP-12), as chronyd has one key to a number (A-3891) |
| key-type | SHA256, SHA384, SHA512, SHA3-256, SHA3-384, SHA3-512, AES128, AES256, SHA1, MD5 | SHA256 | - | the second word of the key file's line | MVP | yes | The hash or cipher the server's key file names for this number. AES128 and AES256 are CMAC. MD5 gives W-NTP-13. chronyd 4.8 on the image accepts all ten (A-3910). AES128 needs a key of 16 bytes and AES256 of 32, as characters or `HEX:` and twice as many digits (E-NTP-13) |
| key | secret | none | - | the third word of the key file's line | MVP | yes | Write-only: the config holds a reference, and the value is shown nowhere, logged nowhere and left out of an export unless it is taken with its secrets. Text with no whitespace, or `HEX:` and an even number of hex digits. Written to `ntp.keys` in the key directory (a tmpfs), mode 0400 and owned by chronyd's user, named by `keyfile`; a change of the keys is `chronyc rekey` with chronyd running, and the first key, or the loss of the last, changes `chrony.conf` and restarts chronyd |
| xleave | yes, no | no | - | `xleave` | MVP | yes | Interleaved mode, more accurate against a capable server |
| minstratum | int, 0-16 | 0 | - | `minstratum` | MVP | yes | |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | line omitted | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | `chronyc -c sources`, state | - | MVP | Each of the row's sources, a pool's several: selected, combined, not combined, falseticker, too variable, unreachable |
| address | `chronyc -c -n sources` | - | MVP | What the name resolved to |
| stratum | `chronyc -c sources`, Stratum | - | MVP | |
| poll | `chronyc -c sources`, Poll | - | MVP | |
| reach | `chronyc -c sources`, Reach | - | MVP | The last eight polls, in octal |
| last-rx | `chronyc -c sources`, LastRx | - | MVP | Seconds ago |
| offset | `chronyc -c sources`, Last sample | - | MVP | |
| std-dev | `chronyc -c sourcestats`, Std Dev | - | MVP | |
| nts-state | `chronyc -c authdata` | - | MVP | Mode, KeyID, Type, Cook |
| authentication | `chronyc -c authdata`, Mode, KeyID and KLen | - | MVP | Each source: `NTS`, `symmetric key N (type, bits)` (the `SK` row) or `none`. The type is the row's, as chronyc gives it as a number |
| selection-state | `chronyc -c selectdata`, state | - | MVP | |
| selection-reason | `chronyc -c selectdata`, state, in words | - | MVP | Why a source isn't used: noselect, unsynchronised, missing samples, large distance, jittery, waiting for others, stale, orphan, not trusted, not preferred, falseticker |
| local-address | `chronyc -c ntpdata`, Local address | - | MVP | |
| leap-status | `chronyc -c ntpdata`, Leap status | - | MVP | |
| authenticated | `chronyc -c ntpdata`, Authenticated | - | MVP | |
| interleaved | `chronyc -c ntpdata`, Interleaved | - | MVP | |
| ntp-tests | `chronyc -c ntpdata`, NTP tests | - | MVP | Which of RFC 5905's tests the last packet passed |
| rx-count | `chronyc -c ntpdata`, Total RX, valid and good | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|

None.

### Validation
- Error E-NTP-2: `minpoll` above `maxpoll`.
- Error E-NTP-3: `maxsources` set on a non-pool entry.
- Error E-NTP-10: `nts` with a symmetric key (`key-id` or `key`) on one source.
- Error E-NTP-11: `key-id` without `key`, or `key` without `key-id`.
- Error E-NTP-12: two sources with one `key-id` and another `key-type` or `key`.
- Error E-NTP-13: an AES128 key that is not 16 bytes, or an AES256 key that is not 32 (as characters, or as `HEX:` and twice as many digits; `ASCII:` and the text counts the text only, as chronyd counts it).
- Warning W-NTP-13: `key-type` MD5.
- Warning W-NTP-5: `nts=yes` with `address` given as an IP literal, since the certificate must match the name.
- Warning: the source is not reachable by the firewall output policy. `Later`, with the rule-reading checks of `/ip/dns/access`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| polltarget, presend, maxdelayratio, maxdelaydevratio, mindelay, asymmetry, offset, minsamples, maxsamples, filter, extfield, copy, burst, auto_offline, offline, maxunreach | chrony.conf | Specialist tuning with no home network or small site need. `offline` and `auto_offline` are what `onoffline` does for every source |
| peer | chrony.conf | Symmetric mode is not needed |

## /system/ntp/server

Serving time to named zones and networks. No client is served unless named.

**Backend:** chronyd `allow`, `bindaddress`, `ratelimit` and `local`. chrony's `allow` takes only addresses and subnets, not zones, so a zone expands to the prefixes of its interfaces' addresses in `/ip/address`, at each commit. What's allowed changes with `chronyc deny all` and an `allow` for each prefix, with no restart. `port 0` disables serving.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| disabled | yes, no | yes | enabled | `port 123`, or `port 0` when off | MVP | restart | |
| allowed-zones | list of firewall zones | empty | - | `allow <prefix>`, or `chronyc allow` at runtime | MVP | yes | |
| allowed-networks | list of `/ip/dhcp-server/network` rows | empty | - | `allow <prefix>`, or `chronyc allow` at runtime | MVP | yes | Each network's IPv4 prefix, read at each commit. Deleting a network is refused while it is listed. The zone's firewall rule isn't judged for a network (W-NTP-7 reads zones only) |
| allowed-prefixes | list of IP prefixes | empty | - | `allow <prefix>`, or `chronyc allow` at runtime | MVP | yes | |
| denied-prefixes | list of IP prefixes | empty | - | `deny <prefix>` | MVP | yes | Refused with `chronyc deny` after the allows; the more specific rule wins, so a host or subnet can be left out of a served zone |
| listen-address | list of addresses, one per family | any | - | `bindaddress` | MVP | restart | chrony binds one address of each family |
| bind-device | interface name | none | - | `binddevice` | MVP | restart |  |
| ratelimit-interval | int, -19-12 | 3 | - | `ratelimit interval` | MVP | restart | Applied per client IP, as a power of 2 seconds |
| ratelimit-burst | int, 1-255 | 8 | - | `ratelimit burst` | MVP | restart | |
| ratelimit-leak | int, 1-4 | 2 | - | `ratelimit leak` | MVP | restart | Written only when not 2 |
| ratelimit-kod | int, 0-4 | 0 | - | `ratelimit kod` | MVP | restart | Written only when not 0 |
| client-log-limit | size, 8192-1073741824 | 524288 | - | `clientloglimit` | MVP | restart | Written only when not 524288 |
| local-clock | yes, no | no | use-local-clock | `local` | MVP | restart | Keeps serving when upstreams are lost |
| local-stratum | int, 1-15 | 10 | local-clock-stratum | `local stratum` | MVP | restart | |
| local-distance | decimal seconds, 0.001-1000 | 1 | - | `local distance` | MVP | restart | With `local-clock`; W-NTP-12 otherwise. Written only when not 1 |
| local-orphan | yes, no | no | - | `local orphan` | MVP | restart | With `local-clock`; W-NTP-12 otherwise |
| smoothtime | max frequency and wander | none | - | `smoothtime` | Later | restart | Serves deliberately wrong time, so it gets a warning of its own |
| nts-server | yes, no | no | - | `ntsservercert`, `ntsserverkey` | MVP | restart | The certificate is written on a tmpfs for chronyd (A-475). A new certificate restarts chronyd |
| nts-certificate | certificate name, or management | management | - | `ntsservercert`, `ntsserverkey` | MVP | restart | `management` is the box CA's certificate for the box's names (A-322). A renewal restarts chronyd, which reads it at start |
| nts-port | int, 1-65535 | 4460 | - | `ntsport` | MVP | restart | TCP. W-NTP-10 when an allowed zone can't reach it |
| nts-ratelimit-interval | int, -19-12 | 6 | - | `ntsratelimit interval` | MVP | restart | |
| nts-ratelimit-burst | int, 1-255 | 8 | - | `ntsratelimit burst` | MVP | restart | |
| nts-rotate | duration, 0s-365d | 7d | - | `ntsrotate` | MVP | restart | 0s never |
| nts-processes | int, 0-64 | 1 | - | `ntsprocesses` | MVP | restart | 0 serves NTS-KE in chronyd itself |
| nts-server-name | hostname or address | none | - | `ntsntpserver` | MVP | restart | |
| max-nts-connections | int, 1-100000 | 100 | - | `maxntsconnections` | MVP | restart | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| expanded-prefixes | control plane | - | MVP | Exactly what was allowed |
| packets-received | `chronyc -c serverstats`, NTP packets received | - | MVP | |
| packets-dropped | `chronyc -c serverstats`, NTP packets dropped | - | MVP | Rate limit drops show here |
| client-log-dropped | `chronyc -c serverstats`, Client log records dropped | - | MVP | A silent loss: clients the rate limit stopped tracking |
| nts-ke-dropped | `chronyc -c serverstats`, NTS-KE connections dropped | - | MVP | |
| nts-connections | `chronyc -c serverstats`, NTS-KE connections accepted | - | MVP | |
| nts-certificate-fingerprint | the file written for chronyd | - | MVP | SHA-256 of the certificate NTS-KE serves |
| clients | `chronyc -c clients` | - | Later | Per-client packets and drops |

### Actions
| Action | What it does | Tier |
|---|---|---|

None.

### Validation
- Warning W-NTP-7: a zone in `allowed-zones` doesn't allow `ntp` to the box, so its clients can't reach the server. The rule-reading check of the mDNS relay's W-MDNS-1. The reverse, a firewall rule letting a zone in that isn't allowed here, is `Later`.
- Warning W-NTP-8: `disabled=no` with no allowed zone, network or prefix, as nothing can be served.
- Warning W-NTP-9: `local-clock=yes` and `local-stratum` below 5, since clients could prefer an unsynchronised clock over real sources.
- Error E-NTP-4: two `listen-address` of one family.
- Error E-NTP-6: `source-address` has two addresses of one family. `chrony takes one source address of each family`
- Error E-NTP-7: a source's `family` is not the family of its literal address. `the address is {IPv4|IPv6}, and family is {family}`
- Error E-NTP-8: a source with `nts` has a `family`. `an NTS source is checked against the name chronyd is given, and family gives it an address: use family=any, or a name that has only that family's address`
- Warning W-NTP-11: `maxchange-offset` is set. `chronyd exits when a source moves the clock by more than maxchange-offset more often than maxchange-ignore allows, and is started again, with the clock as it was`
- Warning W-NTP-12: `local-distance` or `local-orphan` is set with `local-clock` off. `local-distance and local-orphan are for local-clock, which is off, so they do nothing`

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| broadcast, multicast, manycast, broadcast-addresses | common platform properties | Unauthenticated and not needed. Clients use unicast. |
| vrf | common platform property | No VRF path in the agreed tree |
| auth-key | common platform property | NTS is the authenticated option |
| cmdport, bindcmdaddress, cmdallow | chrony.conf | The command socket is local only. The control plane is its only user. |
| nts-dump-dir | chrony.conf `ntsdumpdir` | Fixed on the state dataset, for client and server alike, as above |

## /system/snmp

SNMP agent, off by default. The reference deployment needs SNMPv3 from one source, so the core is `MVP`.

**Backend:** snmpd from `net-snmp`, started by the core with `-C -c` on a generated `snmpd.conf`, so no other config file is read, its pid file and persistent data on the state dataset. The Alpine build has `--with-openssl` and `--enable-blumenthal-aes`. Changes restart snmpd, with only a short monitoring gap and no traffic effect. The file holds the users' passwords, so it's written only when applying, readable by root alone, and the commit's own copy has secret references in their place. snmpd has no check mode, so what it logs as it starts is read after each restart, and a line it couldn't parse fails the commit.

**Fixed, not settings:** `interface_replace_old yes`, so a PPP interface that comes back takes its old row in `ifTable` rather than leaving a dead one beside it. `sysServices 78`, a router's. `sysName` is `/system/identity`. Notifications read the agent as an internal v3 user, `_flintwall`, made with a random password at each start, `auth` and not `priv`, as snmpd's internal queries are `authNoPriv` and a `priv` user fails every one, measured, and allowed by nothing outside. Link traps are `linkUpDownNotifications`' own `monitor` lines, every 10 s rather than 60, with `-S` so a restart doesn't send a `linkDown` for every interface that's already down (A-231).

**What a user can read.** With no `view`, a user reads everything apart from HOST-RESOURCES-MIB's `hrSWRun`, `hrSWRunPerf` and `hrSWInstalled`, which hold every process's arguments and the installed software. A user's `view` narrows that further, and the three stay out unless it names one of them itself.

**Needed for monitoring.** All are read-only views of the standard MIBs, which snmpd 5.9.5.2 on Alpine 3.24 answers as shipped: measured on 2026-11-06, `ifXTable`, HOST-RESOURCES-MIB and UCD-SNMP-MIB are there.

| Data | MIB and object | Notes |
|---|---|---|
| Interface counters | IF-MIB `ifTable`, `ifXTable` (`ifHCInOctets`, `ifHCOutOctets`) | 64-bit counters need v2c or v3. A PPP interface keeps one row across reconnects, by `interface_replace_old`, though its `ifIndex` changes, so pollers should key on `ifName` |
| CPU | HOST-RESOURCES-MIB `hrProcessorLoad`, UCD-SNMP-MIB `ssCpuRaw*`, `laLoad` | |
| Memory | UCD-SNMP-MIB `memAvailReal`, `memTotalReal`, HOST-RESOURCES-MIB `hrStorageTable` | |
| Temperature | Not available by default | The LM-SENSORS-MIB module is not requested in the Alpine build. A small `pass` program reading `/sys/class/hwmon` exposes it under the enterprise OID. |
| Enterprise OIDs | `sysObjectID`, `pass`, `extend`, `master agentx` | Rooted at the documentation enterprise number 32473 (RFC 5612), for good, as A-314 decides. Not built: the enterprise MIB is `Later` |

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| disabled | yes, no | yes | enabled | snmpd started or stopped | MVP | restart | |
| contact | string, not ending in a backslash | empty | contact | `sysContact` | MVP | restart | Setting it makes the object read-only. Carried to the file as hex, so it is never read as a template (A-1010) |
| location | string, not ending in a backslash | empty | location | `sysLocation` | MVP | restart | Setting it makes the object read-only. Carried to the file as hex, so it is never read as a template (A-1010) |
| listen-address | list of addresses, each with an optional port, `192.0.2.1`, `192.0.2.1:1161`, `2001:db8::1` or `[2001:db8::1]:1161`, or an interface's name | none | - | `agentaddress`, `udp:` or `udp6:` by the address's family | MVP | restart | Required when enabled, so the agent is never on the wildcard by default. An interface stands for its addresses in `/ip/address`, and, with an enabled DHCP client on it, the address the client holds, read when snmpd is configured and again when the lease changes (A-3642). `<interface>@<pool>` waits for prefix pools (A-107), and is refused until then |
| engine-id | hex, 5 to 32 bytes | generated, then kept | engine-id-suffix | `exactEngineID` | MVP | restart | Generated once as RFC 3411's format 5, random octets, and kept on the state dataset, because localised keys depend on it |
| engine-id-type | generated, mac | generated | - | `engineIDType 3`, with no `exactEngineID` | MVP | restart | `generated` is the random id Flintwall makes and keeps; `mac` has snmpd build it from the MAC of `engine-id-interface`, so it follows that card. The address types (`engineIDType` 1 and 2) are not offered: measured, snmpd builds them from the host name and ignores `engineIDNic`, which gave `127.0.0.1`. E-SNMP-12 with `engine-id` set. Status `engine-id` is then read from the agent |
| engine-id-interface | interface name | none | - | `engineIDNic` | MVP | restart | With `engine-id-type`: the interface whose MAC the id is built from. E-SNMP-13 without `engine-id-type=mac` |
| sys-object-id | OID | snmpd's own | - | `sysObjectID` | MVP | restart | Empty leaves net-snmp's own object id. Flintwall has no MIB of its own yet, so nothing claims one under 32473 (A-314), and the id is left to be set |
| traps | list of link-up-down, auth-failure, alarm | link-up-down, auth-failure | trap-generators | `monitor -S -r 10` on `ifOperStatus` with `notificationEvent` linkUp and linkDown, and `authtrapenable` 1 or 2 | MVP | restart | Sent to every `/system/snmp/trap-target`. A link is looked at every 10 s. A cold start is sent at every start of snmpd too, which snmpd has no switch for, measured The alarm trap is `.1.3.6.1.4.1.32473.1.2`, under the documentation enterprise number as every object the box serves is (A-314), with four string variables: `.1` the alarm's kind, `.2` its severity, `.3` its cause, and `.4` `raised` or `cleared`. Delivery to a real receiver is not proved |
| interface-fadeout | int, 0-31536000 seconds | 300 | - | `interface_fadeout` | MVP | restart | Written only when not 300 |
| max-getbulk-repeats | int, 1-1000000 | none | - | `maxGetbulkRepeats` | MVP | restart | Empty is no limit |
| max-getbulk-responses | int, 1-1000000 | 100 | - | `maxGetbulkResponses` | MVP | restart | Written only when not 100 |
| sys-descr | string | the kernel's | - | `sysDescr` | MVP | restart | Carried to the file as hex, as `contact` is, so it is never read as a template |
| temperature | yes, no | no | - | `pass .1.3.6.1.4.1.32473.1.1`, a script the core writes | MVP | restart | The hottest of `/sys/class/thermal/thermal_zone*/temp`, in thousandths of a degree Celsius, at `.1.3.6.1.4.1.32473.1.1.1.0`; a box with no thermal zone serves nothing there. snmpd keeps an object that was not there for up to half a minute, measured (a value that changes shows at once), so a zone that appears is served after that |
| extend | list of conntrack, version, pool-health, alarms, update-state, ntp-offset, ha-role | empty | - | `extend <name> <script>`, scripts the core writes | MVP | restart | Only these seven, each a fixed read-only script that prints one line; a name outside the list is refused by the type and again by the writer, so no command a user writes reaches snmpd. Read in NET-SNMP-EXTEND-MIB (`nsExtendOutput1Line`). The last four are the core's own statuses, written to files every 10 s and printed by the script: `alarms` is the alarms raised and how many of them are acknowledged (`3 1`), `update-state` is `/system/update` `state`, `ntp-offset` is `/system/ntp/client` `offset` in seconds, `ha-role` is `/system/ha/status` `role`. A value missing or older than a minute reads `none` (A-1883); a status the core could not read reads `unreadable`, which a poller can tell from a box with nothing to say |
| agentx | yes, no | no | - | `master agentx`, `agentXSocket` | Later | restart | For a future Go sub-agent, and BIRD's BGP4-MIB at M11 |
| interface-speed | list of interface and speed | none | - | `interface <name> <type> <speed>` | Later | restart | For PPP, WireGuard and tunnels, which report no speed |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | snmpd's pid file and process | - | MVP | `running`, `disabled` or `failed`, with snmpd's last log line after it when it failed (the state stays when it fails) |
| engine-id | the generated config, as snmpd was started with it | engine-id | MVP | |
| listening-on | the kernel's UDP sockets on the listen ports | - | MVP | What snmpd really has open |
| allowed-zones | `/firewall/zone` `management` | - | MVP | The zones that name `snmp` (A-145) |
| effective-sources | control plane | - | MVP | What the firewall's `snmp` row lets in: the union of the enabled users' `allowed-from` |
| auth-failures | snmpd's log, read through a pipe (A-2500), `Authentication failed for <user>` | - | MVP | Counted since snmpd started, with the last user named. snmpd 5.9.5.2 logs a v3 failure with its user and no source, and logs nothing for a wrong v2c community or an unknown v3 user, measured |
| usm-errors | snmpd's own SNMP-USER-BASED-SM-MIB `usmStats`, and SNMPv2-MIB's `snmpInASNParseErrs`, read by `snmpget` over a Unix socket only the core reaches, with a v2c community snmpd takes there alone, so reading them moves none | - | MVP | unsupported-security-levels, not-in-time-windows, unknown-user-names, unknown-engine-ids, wrong-digests, decryption-errors, and asn-parse-errors, where net-snmp 5.9.5.2 counts a wrong privacy key, measured. Since snmpd started. Shown as a line for each counter, its name and its count. A rise over what was last acknowledged in any but unknown-engine-ids and not-in-time-windows raises `snmp-usm-errors`: those two count every new v3 poller's discovery of the engine and its time (RFC 3414). snmpd records no source for any of them: the source of each request is in the firewall's connection log, `/firewall/connection-log` filtered to the SNMP port, as the `snmp` management row logs connections like any other (A-456, A-234) |
| unsupported-mibs | control plane check | - | Later | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| test | Runs a local `snmpget` of `sysDescr` as a named user, using `net-snmp-tools` | Later |
| acknowledge-usm-errors | Takes the USM counters as they are now, so only a rise from here raises `snmp-usm-errors` | MVP |

### Validation
- Error E-SNMP-1: `disabled=no` with no `listen-address`.
- Error E-SNMP-2: `disabled=no` with no enabled `/system/snmp/user`.
- Error E-SNMP-3: `disabled=no` and no zone names `snmp` in its `management`, as nothing would reach it.
- Error E-SNMP-9: a `listen-address` that's neither an address with an optional port nor an interface with an address in `/ip/address` or an enabled DHCP client (IPv4 or IPv6), or one with a zone.
- Error E-SNMP-12: `engine-id-type` other than `generated` with `engine-id` set. `engine-id is set, so engine-id-type has nothing to build: clear one of them`
- Error E-SNMP-13: `engine-id-interface` is set with `engine-id-type=generated`, or with `engine-id` set. `engine-id-interface is for an engine id snmpd builds: set engine-id-type to mac, and leave engine-id empty`
- Warning W-SNMP-5: `engine-id` changed, as v3 clients with cached engine IDs need to rediscover it.
- Warning: a firewall rule accepts UDP 161 from a source no user allows, or the reverse. `Later`, with the rule-reading checks of `/ip/dns/access`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| vrf | common platform property | No VRF path in the agreed tree |
| allowed-zones as a setting | this catalogue, before A-145 | One stored relation: `/firewall/zone` `management` names `snmp`, as it names `ssh`, and this object shows it as status |
| Write access | snmpd `rwuser`, `rwcommunity` | Configuration changes only go through the commit model |
| v1 | snmpd | Lacks 64-bit counters and is obsolete |
| Embedded Perl, arbitrary `exec`, `sh` | snmpd.conf | Runs commands from the agent. Alpine also builds with `--disable-embedded-perl`. |
| disk, load, proc thresholds, `monitor` | snmpd.conf | The monitoring system should alert, not the agent |
| An auth-failure event with its source | the M7 audit | snmpd doesn't log the source of any failure, measured on 5.9.5.2. `usm-errors` counts each kind from snmpd's own counters, `auth-failures` counts what it does log, and the source of every request the `snmp` row lets in is in `/firewall/connection-log` (A-456) |

## /system/snmp/user

SNMPv3 users and v2c communities.

**Backend:** `createUser` and `rouser -s usm` for v3. `rocommunity` or `rocommunity6` for v2c, one line for each source. Each with `-V` its view.

**Source limits.** The real requirement is v3 with a source limit, and **snmpd cannot enforce it per v3 user.** `createUser`, `rouser`, `group` and `access` have no source field. Only community directives (`rocommunity`, `com2sec`) take one. So:

- **v2c:** `allowed-from` becomes the community's source field, enforced by snmpd per community, and the firewall's `snmp` row lets it in too.
- **v3:** `allowed-from` becomes a source match on `snmp` in the `management` row (firewall.md). It accepts the union of the `allowed-from` of all enabled users, and drops other sources, on each family.
- **The limit is per agent, not per user.** The nftables rule matches sources and cannot read the USM user name. If two v3 users have different sources, each can attempt authentication from the other's source. A commit warning states this.
- **the reference deployment is exact.** One v3 user with one source is fully enforced.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | `createUser` name, or the row's label for v2c | MVP | restart | Not the community, which is a secret of its own |
| version | v3, v2c | v3 | - | `createUser` and `rouser`, or `rocommunity` | MVP | restart | |
| community | string, 8 or more, no whitespace, quote, backslash or `#`, write-only | required for v2c | community | `rocommunity` community, quoted | MVP | restart | A secret, returned as `is-set` |
| security | noauth, auth, priv | priv | security | `rouser` level | MVP | restart | noauth is only allowed by explicit setting, with a warning |
| authentication-protocol | MD5, SHA, SHA-224, SHA-256, SHA-384, SHA-512 | SHA-256 | authentication-protocol | `createUser` auth type | MVP | restart | Flintwall default. MD5 and SHA draw a warning. |
| authentication-password | string, 8 or more, write-only | required for v3 | authentication-password | `createUser` auth passphrase | MVP | restart | snmpd's minimum is 8 |
| encryption-protocol | DES, AES, AES-192, AES-256 | AES | encryption-protocol | `createUser` priv type | MVP | restart | snmpd.conf(5) lists DES and AES. `AES-192` and `AES-256` are in snmpusm.c, and the Alpine build enables them, but they are not in the man page (unverified at runtime). |
| encryption-password | string, 8 or more, write-only | required for priv | encryption-password | `createUser` priv passphrase | MVP | restart | Upstream reuses the auth passphrase if unset. Flintwall requires it. |
| allowed-from | list of IP prefixes | required | addresses | v2c: source field; v3: nftables rule | MVP | restart | The list must be non-empty. Any-source must be written as `0.0.0.0/0` or `::/0`. Aliases are `Later`, as snmpd's source field takes prefixes alone |
| view | list of OIDs, numeric | the whole MIB, less `hrSWRun`, `hrSWRunPerf` and `hrSWInstalled` | - | `view`, then `rouser -V` | MVP | restart | Limits what the user can read |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | lines omitted | MVP | restart | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| authentication-password | control plane | - | MVP | `is-set` only |
| encryption-password | control plane | - | MVP | `is-set` only |
| effective-sources | control plane | - | MVP | Shows the union when it is wider than this user's list |
| effective-view | control plane | - | MVP | The view's lines as snmpd has them |

### Actions
| Action | What it does | Tier |
|---|---|---|

None.

### Validation
- Error E-SNMP-4: `version=v2c` with no `community`, or `version=v3` with one.
- Error E-SNMP-5: a password or community under 8 characters, or holding whitespace, a control character, a quote, a backslash or `#` (A-1010).
- Error E-SNMP-6: `security=priv` with no encryption password, or `security` above noauth with no authentication password.
- Error E-SNMP-7: no `allowed-from`.
- Error E-SNMP-10 (not shown: the field's type refuses first, with its own code): a `view` entry that isn't a numeric OID.
- Warning W-SNMP-1: two enabled users have different `allowed-from`. The limit is the union, as described above.
- Warning W-SNMP-2: `version=v2c`, because the community and the data travel unencrypted.
- Warning W-SNMP-3: `authentication-protocol` is MD5 or SHA, or `encryption-protocol` is DES.
- Warning W-SNMP-4: `allowed-from` is any address.
- Warning W-SNMP-6: `security=noauth`.
- Warning W-SNMP-7: a `view` names `hrSWRun`, `hrSWRunPerf` or `hrSWInstalled`, so the user reads every process's arguments.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| read-access | common platform property | Always read-only |
| write-access | common platform property | Writes only go through the commit model |
| TSM and KSM models | snmpd | Not needed |
| AES-192-C, AES-256-C key-localisation variants | net-snmp source | Vendor-specific variants, and not in the man page |

## /system/snmp/trap-target

Where notifications go. Every target gets every kind in `/system/snmp` `traps`.

**Backend:** one `trapsess` line each: `-v 3` with the named user's credentials, or `-v 2c -c` its community, `-Ci` for an inform, `-s` the source address, and `udp:` or `udp6:` by the target's family.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | IP address | required | trap-target | `trapsess` host | MVP | restart | A hostname is `Later` |
| port | int, 1-65535 | 162 | - | `trapsess` host's port | MVP | restart | |
| user | name of a `/system/snmp/user` | required | trap-community | `trapsess -u` and its keys, or `-c` the community | MVP | restart | Its version is the trap's version |
| inform | yes, no | no | - | `trapsess -Ci` | MVP | restart | An inform is acknowledged and sent again until it is. v3 informs use the receiver's engine ID, traps the agent's |
| src-address | IP address | none | src-address | `trapsess -s` | MVP | restart | Of the same family as `address`, and an address of the box's in `/ip/address`. An `<interface>@<pool>` form waits for pools (A-107) |
| comment | string | empty | comment | control plane only | MVP | yes | |
| disabled | yes, no | no | disabled | line omitted | MVP | restart | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| version | the named user | - | MVP | |

### Validation
- Error E-SNMP-8: `user` names no `/system/snmp/user`, or a disabled one.
- Error E-SNMP-11: `src-address` of the other family from `address`, or not one of the box's addresses in `/ip/address`.
- Warning W-SNMP-8: a trap target and `traps` empty, so nothing is sent.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| A target per notification type | snmpd `notificationEvent` | Every target gets every kind. A receiver filters |

## /system/lldp

LLDP transmit and receive per interface. On by default on ethernet ports, and announcing the box under the name in `/system/identity`, so it follows a rename with nothing else to set. Built (A-720, A-839, A-1539).

**Which ports:** the default covers each ethernet port and bond, and **follows the roles of the zones on it** (A-720): the zones of the port itself and of every interface on top of it (its VLANs, a bridge it's a port of, a bond it is a member of, and VLANs on those). LLDP sends and listens when any of those zones is `internal` or `management` (A-839), and is off when they're all `wan` or `vpn`, so the box doesn't announce its name to an ISP or over a provider's link. A trunk carrying both kinds still runs it, as it faces a switch of the operator's. A port with no zone on it or above it follows `default-mode`. A PPPoE or DHCP client no longer decides (it did under D-42). A row for an interface overrides this either way, a WAN or VPN port included, with nothing refused: a WAN isn't always on the internet, and a neighbour's LLDP there can be useful.

**A bond's row applies to its members.** LLDP is per physical link, and a switch with LACP expects a frame on each member. A row on a VLAN, a bridge, a tunnel or a PPP interface is refused (E-LLDP-2): the frames are untagged and go link by link. `/system/lldp/port` shows each member.

**Backend:** our own codec of IEEE 802.1AB (about 300 lines, as mDNS has its own) on one `AF_PACKET` socket per physical port in the control plane, so no library is added and neither `lldpd` nor `mdlayher/lldp` is used. The socket is `SOCK_RAW` with `ETH_P_ALL`, bound to the port, with a classic BPF filter for ethertype 0x88cc, a multicast membership for 01:80:c2:00:00:0e and `PACKET_IGNORE_OUTGOING`. `ETH_P_ALL` because a protocol-specific handler on a bond member does not see frames the bond takes, while a tap runs before a bond's or bridge's receive handler (measured in the lab). The filter also refuses a frame that carried a VLAN tag (802.1Q or 802.1ad), as the kernel takes the tag off before a packet socket reads the frame and offset 12 would hold the inner ethertype; a frame is sent and read untagged (A-4210).

**Sent:** Chassis ID (MAC address, subtype 4: the lowest permanent MAC of the box's physical ports, stable across reboots, bonding and renames), Port ID (the interface name, subtype 5, or its MAC, subtype 3), TTL (`tx-interval` times `tx-hold` plus one, at most 65535), Port Description, System Name, System Description, System Capabilities (router, enabled; bridge too on a bridge port), one Management Address TLV for each address in `advertise-mgmt-address` (IPv4 subtype 1, IPv6 subtype 2) and the End TLV. Four frames one second apart on link up and on a change (802.1AB's fast start). A **shutdown frame** (TTL 0) when a port stops sending: a mode change, a zone turning all-WAN, an interface removed, a clean stop of the core.

**Received:** each TLV is read inside the frame's length, one at a time; a frame that is malformed is dropped at the first bad length and counted. Basic TLVs, the 802.1 port VLAN ID and the 802.3 MAC/PHY and maximum frame size TLVs are read; every other TLV is counted as unknown so nothing is dropped quietly. Neighbours are kept by port, chassis ID and port ID, aged by their TTL, and removed by TTL 0. At most 4 neighbours a port, 256 in all and 10 frames a second a port; what is over is counted. Strings are kept as bytes and shown with control characters escaped, as a neighbour's name is hostile input. A neighbour seen or gone is a log line under `system`, rate-limited. Neighbours are in memory only.

**Hardware note.** Some NICs run an LLDP agent in firmware that takes the frames before the kernel. `frames-received` of 0 with a switch that sends is the symptom.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | required | discover-interface-list | AF_PACKET socket on the interface | MVP | yes | One row per interface, to override the default. An Ethernet port or a bond (E-LLDP-1, E-LLDP-2, E-LLDP-3) |
| mode | no, rx-only, tx-only, tx-and-rx | from the roles, then `/system/lldp/settings` | mode | Go implementation | MVP | yes | |
| tx-interval | int, 5-3600 | from `/system/lldp/settings` | discover-interval | Go implementation timer | MVP | yes | Seconds |
| tx-hold | int, 2-10 | from `/system/lldp/settings` | - | TTL = tx-interval x tx-hold + 1 | MVP | yes | 802.1AB's msgTxHold is 4 |
| advertise-mgmt-address | list of addresses or interfaces, or none | none | - | Management Address TLV | MVP | yes | Off by default, since this discloses an address. Each address must be the box's own and not link-local (E-LLDP-4); `<interface>` is that interface's address |
| system-description | string | image name and version | - | System Description TLV | MVP | yes | |
| port-description | string | the interface's comment, else its name | - | Port Description TLV | MVP | yes | |
| port-id-subtype | interface-name, mac | interface-name | - | Port ID TLV subtype 5 or 3 | MVP | yes | Some switch tools key on one |
| comment | string | empty | comment | control plane only | MVP | yes | |
| txfast | fast start on link up | 4 frames, 1 s apart | - | 802.1AB txFast | Later | yes | Built fixed at the standard's values; a setting is Later |

### Status (read-only)
Shown by [/system/lldp/neighbor](#systemlldpneighbor) and [/system/lldp/port](#systemlldpport).

### Actions
| Action | What it does | Tier |
|---|---|---|
| clear-neighbors | Forgets the neighbours heard on a port | Later |

### Validation
- **E-LLDP-1:** two rows for one interface. `E-LLDP-1: two rows for {interface}`
- **E-LLDP-2:** a row on an interface that is not an Ethernet port or a bond. `E-LLDP-2: {interface} is a vlan, which has no LLDP of its own`
- **E-LLDP-3:** rows on a bond and on one of its members. `E-LLDP-3: rows for the bond {bond} and its member {interface}`
- **E-LLDP-4:** `advertise-mgmt-address` holds an address that is not this box's, or is link-local. `{address} is not an address of this box`
- **W-LLDP-1:** `tx-only` or `tx-and-rx` on a port whose zones, as above, are all `wan` or `vpn`, since it discloses the system's name there. A warning, not an error (A-720).
- **W-LLDP-2:** the port or its bridge forwards LLDP (`group-fwd-mask` bit 14), so a switch also hears the far side's frames as if they were this box's neighbours.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Proprietary neighbour discovery protocols | common platform feature | LLDP is the open standard |
| lldp-med, lldp-med-net-policy-vlan, lldp-poe-power, lldp-poe-in-power, lldp-dcbx | common platform properties | Switch and PoE features. The appliance is not a switch. |
| lldp-mac-phy-config, lldp-max-frame-size, lldp-vlan-info | common platform properties | Received and shown (`/system/lldp/neighbor`), and sending them stays omitted: there is no need |
| capabilities sent | common platform property | Fixed: router, enabled, and bridge on a bridge port. Nothing is gained by lying |
| dying-gasp | common platform property | Needs hardware support |
| add-dns-entries, add-dns-entries-suffix | common platform properties | Would let a neighbour write names into DNS |

### Settings, on `/system/lldp/settings`
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| default-mode | no, rx-only, tx-only, tx-and-rx | tx-and-rx | - | Go implementation | MVP | yes | For ports with no row and no zone on or above them, and for those with an internal or management zone |
| system-name | string | none | - | System Name TLV | MVP | yes | /system/identity's name when unset, so it follows a rename. Each box of a pair keeps its own |
| tx-interval | int, 5-3600 | 30 | - | Go implementation timer | MVP | yes | Seconds. For ports with no row |
| tx-hold | int, 2-10 | 4 | - | TTL = tx-interval x tx-hold + 1 | MVP | yes | For ports with no row |
| chassis-id | MAC | the lowest permanent MAC | - | Chassis ID TLV | Later | yes | Built fixed |

### Status (read-only), on `/system/lldp/settings`
Nothing to show: each port's mode and state are shown by [/system/lldp/port](#systemlldpport).

## /system/lldp/neighbor

One row for each neighbour heard, with the fields of its last frame. A view, from memory. Filter with `?interface=`. Built (A-1539).

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| interface | received frame | - | MVP | The port it was heard on |
| chassis-id | received TLV | neighbor-chassis-id | MVP | With the subtype. Shown by the chassis subtype list: a MAC as a MAC, a network address (subtype 5) as an address, text for the interface alias, port, interface name and locally assigned subtypes, anything else as hex (A-4118) |
| port-id | received TLV | neighbor-port-id | MVP | With the subtype, by the port subtype list: a network address is subtype 4, and the interface alias (1) is text (A-4118) |
| system-name | received TLV | neighbor-system-name | MVP | |
| system-description | received TLV | - | MVP | |
| port-description | received TLV | - | MVP | |
| capabilities | received TLV | - | MVP | What it can be |
| enabled-capabilities | received TLV | - | MVP | What it is |
| mgmt-address | received TLV | neighbor-mgmt-address | MVP | |
| ttl | received TLV | neighbor-ttl | MVP | |
| last-seen | Go implementation | - | MVP | |
| expires | Go implementation | - | MVP | |
| port-vlan-id | received TLV | - | MVP | 802.1 organisationally specific TLV. Shows a VLAN mismatch with the switch |
| mac-phy | received TLV | - | MVP | 802.3 TLV: autonegotiation, speed, duplex |
| max-frame-size | received TLV | - | MVP | 802.3 TLV. Shows an MTU mismatch with the switch |
| unknown-tlvs | Go implementation | - | MVP | TLVs not decoded |

## /system/lldp/port

Each port LLDP covers, with the mode in force and its counters. A view. Built (A-1539).

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| interface | control plane | - | MVP | |
| mode | control plane | - | MVP | The mode in force |
| why | control plane | - | MVP | row, zone roles: all wan or vpn, zone roles: internal, default-mode or not an ethernet port |
| state | control plane | - | MVP | running, off, or why the socket is not open |
| sending-as | Go implementation | - | MVP | The chassis ID, port ID and TTL actually sent |
| frames-sent | Go implementation | frames-sent | MVP | |
| frames-received | Go implementation | frames-received | MVP | |
| frames-discarded | Go implementation | - | MVP | 802.1AB's counter |
| tlvs-discarded | Go implementation | - | MVP | 802.1AB's counter |
| neighbors-aged-out | Go implementation | - | MVP | 802.1AB's counter |
| too-many-neighbors | Go implementation | - | MVP | Ours |
| rate-limited | Go implementation | - | MVP | Ours |
| frames-not-sent | Go implementation | - | MVP | Ours. Frames due that could not be sent, such as on a port that is down or unplugged. The log says why when it starts, when the reason changes and when frames go out again, not on every interval: info with no carrier, warning with one (A-5437) |
| last-send-error | Go implementation | - | MVP | Ours. Why the last frame was not sent, empty once one is |

## /ip/mdns-relay

Relays mDNS discovery between networks, one way and by service type, so a device kept on an IoT network, such as a cast receiver, can still be found from the LAN, while the IoT network learns nothing about the LAN (A-109). It only carries discovery: casting to the device is a connection like any other, and needs a rule allowing it. The relay opens nothing.

**Backend:** the control plane, in Go, `internal/recon/mdns`: one socket per family on port 5353, joined to `224.0.0.251` and `ff02::fb` on each interface a rule names, and open only while a rule wants it. The wire format is its own small reader and writer, not `golang.org/x/net/dns/dnsmessage`, which refuses any label holding a dot, and instance names often have one, such as `Mr. Smith's Printer` (A-230). Not avahi's reflector: Alpine 3.24 has only a release candidate of avahi 0.9, which needs dbus, and its reflector repeats every service both ways between every interface it's given, so it can't keep the LAN's services from the IoT network.

**What a rule does.** `from` is where the devices are, and `to` is where the clients are.

- A query from `to` for a listed service type is sent on `from`, from the box's own address there. Nothing else from `to` reaches `from`. A question for a subtype of a listed type, such as `_printer._sub._ipp._tcp.local`, for an instance of one, such as `Hall._googlecast._tcp.local`, and for service enumeration, `_services._dns-sd._udp.local`, counts as for that type, and enumeration's answers are cut to the listed types.
- **What a query carries about `to` is taken out.** A relayed query has only its allowed questions, with no known answers and no authority records, so a LAN client asking for `_googlecast._tcp` doesn't tell the IoT network which receivers the LAN already knows, or which names a LAN host is probing for. It goes out without the unicast-response bit, so every answer comes back to the group, where the relay hears it.
- **Follow-up address queries.** A client that has a relayed SRV record later asks for its target's A or AAAA by name, as those records expire sooner than the SRV. A question for a host name the relay has seen as the target of a relayed SRV record is relayed too, while that record lives, so casting doesn't stop a couple of minutes after discovery.
- An answer or announcement on `from` for a listed type is sent on `to`: its PTR, SRV and TXT records, and the A and AAAA records of the host they name. Nothing else from `from` reaches `to`. Answers sent to the box's own address on port 5353 are heard as well as the group's.
- **Link-local addresses are taken out** of what's relayed, `fe80::/10` and `169.254.0.0/16`, as they only work on the link they came from, and a client would try them and fail. A host left with no address it can use has its address records dropped, counted as `link-local-only`.
- **Goodbyes are relayed.** An announcement with a TTL of 0 removes a service, and clients on `to` would keep a receiver that's gone without it. They're counted in `goodbyes-relayed`.
- **Name clashes.** A host or instance name that a host on `to` already claims isn't relayed into `to`, counted as `name-conflict`, with both sides in `name-conflicts`. Otherwise a LAN host called `printer.local` that hears a relayed `printer.local` from the IoT network treats it as a conflict and renames itself. The relay learns claims from what `to`'s hosts announce and answer, and from what they probe for. Before a name it hasn't checked goes into `to` for the first time, it asks `to` for it and waits 300 ms, so a host that announced before the relay started still wins.
- Each family is relayed on its own group. Packets go out with a TTL and hop limit of 255, from the box's address on that link, as RFC 6762 requires, so clients accept them.
- A packet from one of the box's own addresses is never relayed, so two rules in opposite directions can't loop, and the relay's own packets aren't looped back to it.
- **Each rule is its own instance, and rules never chain.** One rule for LAN1 and LAN2 and another for LAN3 and LAN4 keep the two sets apart: what's relayed into LAN2 isn't passed on by any other rule, even one naming LAN2, as it comes from the box's own address. Reaching LAN3 from LAN1 takes a rule naming both.
- **`direction=both`** relays each way between `from` and `to` with the same filters, for two networks that should see each other's services. It's one rule, not two.
- **One to many, and many to one.** `from` and `to` are lists, so `from=iot to=lan1,lan2,lan3` shows the IoT network's devices on all three. A rule only relays between its two sides, never within one, so those three LANs don't see each other's services through it, with either `direction`.
- **Interfaces that aren't there** are normal: the rule waits for them, says which in `waiting`, and starts on each as it appears, with no commit.

**Counting.** `dropped` counts packets for what applies to a whole packet, `own-packet`, `bad-ttl`, `off-link`, `not-from-address`, `rate-limit`, `legacy-unicast` and `malformed`, and records or questions for the rest (`claim-limit` counts records), so one announcement with an unlisted record in it counts that record and still relays the others.

**Alarm.** While a rule's `claim-limit` rises, a table of names has no room for what the relay was asked to keep (a source past its share, or a link whose table is full), and the warning `mdns-relay-refusing:<rule>` is raised, with how many were refused. It is held for 10 minutes after the counter last rose, as the firewall's limit sets' is (A-3647).

**The firewall.** The relay receives mDNS on both sides, so both zones need `mdns` allowed to the box itself. Enabling a rule doesn't add that: the commit warns until it's there. Answers it hears unicast are on the same port, so the same row covers them. Casting needs a rule from the LAN to the device for the built-in `googlecast` service, and the replies come back as part of that connection, so the IoT network still can't start anything towards the LAN.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | control plane | MVP | yes | |
| from | list of interface names | required | - | sockets on those interfaces | MVP | yes | Where the devices are |
| to | list of interface names | required | - | sockets on those interfaces | MVP | yes | Where the clients are |
| direction | one-way, both | one-way | - | control plane | MVP | yes | `both` also relays `to`'s services to `from` |
| services | list of service types such as `_googlecast._tcp`, or `any` | required | - | control plane filter | MVP | yes | `any` relays every type, which also tells `to` everything `from` has |
| family | both, ipv4, ipv6 | both | - | which groups | MVP | yes | |
| from-address | list of addresses, prefixes or aliases | any | - | control plane filter, on the answer's source | MVP | yes | Only these devices are relayed, so a new device on the IoT network isn't shown until it's added. An alias is a `host` or `network` one, read from its `entries` field and its `/entry` rows at each commit: addresses, prefixes and ranges. An entry that is a hostname is not looked up, and one that names another alias is not followed: it is left out with W-MDNS-5. A `host` alias kept by DHCP static leases suits it |
| instance-name | list of patterns, `*` matching any run of characters | any | - | control plane filter | MVP | yes | Such as `Living Room*`, to relay one receiver of several. Without case, as mDNS names are |
| rate-limit | int, 1-10000 packets per second, per rule and family | 50 | - | control plane token bucket | MVP | yes | What's over it is dropped and counted as `rate-limit`, so a noisy device can't flood the LAN |
| disabled | yes, no | no | - | control plane | MVP | yes | |
| comment | string | empty | - | control plane only | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | control plane | - | MVP | `running`, `waiting` while an interface is missing, or `disabled` |
| waiting | control plane | - | MVP | The rule's interfaces that aren't there |
| queries-relayed, answers-relayed | control plane | - | MVP | Per family |
| goodbyes-relayed | control plane | - | MVP | Per family. Records with a TTL of 0 |
| dropped | control plane | - | MVP | By reason: `not-listed`, `not-from-address`, `not-instance-name`, `link-local-only`, `name-conflict`, `own-packet`, `rate-limit`, `legacy-unicast`, `bad-ttl` (TTL or hop limit not 255, RFC 6762 section 11), `off-link` (source not on the interface's link), `claim-limit` (a name a host claimed was not remembered: the interface learns at most 512 records a second, a source holds at most 256 claims and an interface 8,192, and a claim lasts at most 2 hours), `malformed` (a packet that could not be read: cut short, or a name or pointer the reader refuses) |
| seen | control plane | - | MVP | Each service instance relayed: name, type, host, addresses, interface, last seen |
| name-conflicts | control plane | - | MVP | Each name not relayed because a host on the other side claims it: the name, the interface and address it came from, and the interface and address of the host claiming it |

### Actions
| Action | What it does | Tier |
|---|---|---|
| browse | Lists what's on `from` for the rule's types now, without relaying anything: a one-shot query from a port of its own, so the answers come back to it alone | MVP |

### Validation
- Error E-MDNS-1: an interface in both `from` and `to`.
- Error E-MDNS-2: a service type not of the form `_name._tcp` or `_name._udp`, with a name of 1 to 15 letters, digits and dashes (RFC 6335).
- Error E-MDNS-3: a `from-address` alias that doesn't exist, or isn't a `host` or `network` alias. Also an alias whose hostname entries lead back to it, directly or through other aliases (a loop).
- Warning W-MDNS-5: a `from-address` alias lists a hostname, which the relay can't look up and leaves out, so devices named only that way are not relayed from. List their addresses.
- Error E-MDNS-4: an `instance-name` pattern longer than 63 bytes, an instance label's limit.
- Warning W-MDNS-1: an interface in the rule is in no zone, or its zone doesn't allow `mdns` to the box. The rule can't hear anything there until it does.
- Warning W-MDNS-2: `from` or `to` is a WAN interface: the out-interface of a masquerade or source NAT row, or the interface of a default route.
- Warning W-MDNS-3: `services=any`.
- Warning W-MDNS-4: two rules relaying the same service type into one interface from different sets, which a client there sees as one list.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Reflecting every interface both ways | avahi `enable-reflector` | Exposes the LAN's services to the IoT network, which is what the relay is for keeping apart |
| SSDP and DIAL relay | UDP 1900, used by some TVs and media apps | Answers come back unicast with a `LOCATION` URL, so it needs a proxy rather than a relay. `Later`, as its own object |
| A cache of answers | avahi | Forwarding is enough at home scale, and a cache could answer with a device that's gone. `Later` if query volume needs it |
| Legacy unicast queries | RFC 6762 section 6.7, a query from a port other than 5353 | Only one-shot resolvers send them, and the answer goes back unicast to that port, which a relay can't do without keeping state. They're dropped and counted as `legacy-unicast`. `Later` |
| Unicast DNS-SD, a discovery proxy | RFC 8766 | Serves services through ordinary DNS. `Later` |

## /tool/netwatch

**Omitted (owner, 2026-11-15).** Netwatch would be a second front end for the `/routing/check` worker: same probes, same sockets, and a check that nothing points at already raises events only (`event=yes`, its default). Use `/routing/check` to watch a host. Two objects probing one host would disagree briefly, and every row below has a check field or a reason already given in [routing.md](routing.md).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| name, comment, disabled | common platform properties | Same names on `/routing/check` |
| host | common platform property | `target`. A host name is not offered for `icmp` there: a name with many addresses would probe one at random |
| type (icmp, tcp-conn, http-get, https-get, dns) | common platform property | `type` icmp, tcp, http (with `http-tls`), dns |
| interval, timeout, startup-delay, start-delay | common platform properties | Same names on `/routing/check` (`start-delay` is its `startup-delay`) |
| ignore-initial-up, ignore-initial-down | common platform properties | `initial-state` with `startup-delay` |
| src-address, interface, routing-table | common platform properties | `source-address`, `source-interface`, `routing-table`, all built there |
| up-event, down-event | common platform properties | `event=yes` emits `routing.check.state`; a trigger names what to do |
| packet-count, packet-interval, packet-size, ttl | common platform properties | Same names on `/routing/check` |
| thr-avg, thr-jitter, thr-loss-percent | common platform properties | `latency-threshold`, `jitter-threshold`, `loss-threshold` |
| thr-max, thr-stdev, thr-loss-count | common platform properties | Specialist; average, jitter and loss cover the need |
| accept-icmp-time-exceeded, early-success-detection, early-failure-detection | common platform properties | Omitted from `/routing/check` already, with reasons |
| port, thr-tcp-conn-time, thr-http-time, http-codes, check-certificate, certificate | common platform properties | `port`, `latency-threshold`, `http-expect-status`, `http-tls-verify`, `http-tls-ca` |
| record-type, dns-server | common platform properties | `dns-type`, `target` |
| status, since, done-tests, failed-tests | status fields | `state`, `last-change`, `probes-done`, `probes-failed` |
| sent-count, response-count, loss-count, loss-percent, rtt-avg, rtt-min, rtt-max, rtt-jitter, rtt-stdev | status fields | `sent`, `received`, `loss`, `latency-*`, `jitter` |
| tcp-connect-time, http-status-code, http-resp-time | status fields | `latency`, `last-http-status` |
| ip, ip6, name-servers, mail-servers | status fields | Omitted there too; `/tool/dns-lookup` shows answers |
| test-now | action | `probe-now` |
| up-script, down-script, test-script, type simple | common platform properties | Replaced by events, as no object here takes a user script; `simple` is `icmp` with defaults |
| the five validation rules (timeout over interval, a setting of another type, source not on an interface, fast interval with a name, same host as a check) | validation | Each has its `/routing/check` counterpart |

## /tool/wol

Sends a Wake-on-LAN magic packet. Needs the `tools` permission. Built (A-1538).

**Backend:** plain UDP from a socket bound to the interface (`SO_BINDTODEVICE`, `SO_BROADCAST`), or an `AF_PACKET` frame with ethertype 0x0842, in the control plane, with no library. The packet is 6 bytes of `ff`, the MAC 16 times, then the password if there is one. Tools run with `run` (A-520). The path runs it in the CLI (A-5500): `/tool/wol 02:00:5e:00:53:01 interface=eth1`, the MAC given first without its name, and `/wol` at the root is the same path. `/tool/wol` alone prints its usage, and the verbs of a table are not offered there.

### Arguments
| Argument | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| mac | MAC | required | mac | magic packet payload | MVP | yes | Per-run argument, not stored. Unicast only (E-WOL-1). Positional in the CLI (A-5500) |
| interface | interface name | required | interface | `SO_BINDTODEVICE`, or raw frame on the interface | MVP | yes | Required, because a broadcast with no interface goes out the default route, which is usually the internet (E-WOL-2) |
| method | udp, ethernet | udp | - | UDP datagram, or ethertype 0x0842 frame | MVP | yes | |
| address | IP address | `255.255.255.255`, or `ff02::1` with `ipv6` | - | UDP destination | MVP | yes | A directed broadcast or a unicast address wakes a host through another router (E-WOL-4) |
| ipv6 | yes, no | no | - | family of the default destination | MVP | yes | |
| destination-mac | broadcast, target | broadcast | - | frame destination | MVP | yes | With `method=ethernet` |
| port | int, 1-65535 | 9 | - | UDP destination port | MVP | yes | |
| password | 4 or 6 bytes hex, write-only | none | - | magic packet trailer | MVP | yes | Never in status, audit or log (E-WOL-3) |
| count | int, 1-5 | 1 | - | packets, 100 ms apart | MVP | yes | Some NICs miss the first |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | the tool | - | MVP | How many wake-ups are going |
| stopped | the tool | - | MVP | Whether the last run was ended by stop or Ctrl-C |
| sent-at | last run | - | MVP | |
| method | last run | - | MVP | |
| destination | last run | - | MVP | An address and port, or a MAC |
| packets | last run | - | MVP | |
| notice | last run | - | MVP | The interface's zone is `wan` or `vpn` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| run | Sends the packet | MVP |
| wake-lease | Sends to the MAC of a named `/ip/dhcp-server/lease`, on its server's interface | Later |

### Validation
- **E-WOL-1:** `mac` is not a valid unicast MAC. `E-WOL-1: mac must be a unicast MAC address`
- **E-WOL-2:** `interface` does not exist, is down, or (with `method` ethernet) has no hardware address, as a PPP link or a tunnel has not. `E-WOL-2: interface {interface} is down`
- **E-WOL-3:** `password` is not 4 or 6 bytes. `E-WOL-3: password must be 4 or 6 bytes in hex`
- **E-WOL-4:** `address` is of a family the interface has no address in. `E-WOL-4: {interface} has no IPv4 address, so a packet to {address} can't leave it`
- Notice, in the result: the interface's zone has role `wan` or `vpn`. An action has no commit warning, and the packet is sent.
- A send the output policy drops (`EPERM`) is an error that names the firewall.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Omitted interface | common platform behaviour | Sending out the default route is an unsafe default |


## Codes with no section of their own

Codes the checks raise that no object section above describes, in order. Each says what it is about; the object or setting is in the message the operator sees.

| Code | Kind | What it says |
|---|---|---|
| E-NTP-5 | error | The certificate the NTS server names is disabled or has no private key, so NTS key exchange cannot be served. |
| E-DHCP-IMPORT | error | A DHCP import writes its result into a candidate configuration, so the action needs the name of a candidate. |
| E-DNS-IMPORT | error | A DNS CSV import stages rows into a candidate configuration, and was refused because it has no candidate, no header or an unknown column. |
| E-DHCP-31 | error | A DHCP client action needs a client row to act on, and none was named. |
| E-DHCPD-1 | error | Lease records cannot be read because the resolver and DHCP service is not running on this box. |
| E-DHCPD-11 | error | A DHCP export or status action needs a running configuration to read from, and none is loaded yet. |
| E-DHCPD-12 | error | A DHCP export was asked for a format the box does not know; use one of the formats it lists. |
| E-DHCPD-13 | error | The at time of a DHCP history view is not a time such as 2026-01-02T15:04:05Z; give it in that form. |
| E-DHCPD-2 | error | A DHCP probe action needs the name of the DHCP server to probe from, and none was given. |
| E-DHCPD-3 | error | The box has no way to start the DHCP server software again, so the restart action cannot run. |
| E-DHCPD-4 | error | The action needs the named DHCP server's software to be running, but it is not. |
| E-DHCPD-5 | error | A DHCP action that makes a static lease writes into a candidate configuration, and no candidate was named. |
| E-DHCPD-6 | error | A DHCP lease action was refused because it names a lease that is not there. |
| E-DHCPD-7 | error | The lease belongs to a DHCP server that is not one of the configured servers, so it cannot be turned into a static lease. |
| E-DHCPD-8 | error | A DHCP import contained lines that could not be parsed, so nothing was imported; the message gives the first bad line. |
| E-DHCPD-9 | error | A DHCP import stopped on a row the schema refused, so rows before it were imported and the message gives the reason for that row. |
| E-DNS-30 | error | A DNS action was refused because it needs a row or feed to act on, and none was named. |
| E-DNS-31 | error | The address given to the DNS action is not a valid IP address. |
| E-DNS-32 | error | The named blocklist feed has not run yet, so there is no data for this action. |
| E-DNS-33 | error | A DNS flush action needs the name or zone to flush, and none was given. |
| E-MDNS-5 | error | An mDNS relay action was refused because of an argument it names, such as an invalid wait time. |
| E-MDNS-6 | error | The mDNS relay rule named in the action is disabled, so it cannot be used until it is enabled. |
| E-NTP-9 | error | The time daemon is not running, so there is no source to step the clock to. |
| E-POOL-5 | error | generate-ula fills a candidate's prefix, so it needs a candidate and the pool to fill. |
| E-SNMP-14 | error | An SNMP user action was refused because snmpd is not running. |
