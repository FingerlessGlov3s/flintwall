---
title: "Errors, warnings and notices"
description: "Every error, warning and notice code, with what it says."
generated: true
---

A code starting `E-` refuses a change, one starting `W-` is a warning that a commit holds until it is acknowledged (see the [REST API](../rest/)), and one starting `N-` is a notice: information a commit report carries that needs no acknowledgement. Each object's page in the [settings reference](../objects/) lists the codes its own rules raise. The list is also served as JSON, with the same words, at `GET /rest/codes`.

There are 1376 codes.

| Code | Kind | What it says |
|---|---|---|
| `E-ACME-1` | error | An ACME certificate cannot be ordered because its ACME account has not yet agreed to the certificate authority's terms of service. |
| `E-ACME-2` | error | An ACME account has only one of eab-key-id and eab-hmac-key set, but external account binding needs both or neither. |
| `E-ACTION` | error | The action asked for is not one this object declares, so nothing was run. |
| `E-ACTION-FAILED` | error | The action failed inside the box for a reason that is not the caller's, such as a command that failed or a file that could not be written; the message says what and the fault is logged. |
| `E-ACTION-NO-FILE` | error | The action should have made a file for download and made none. |
| `E-ACTION-NOT-BUILT` | error | The action is declared on this object but nothing on this box does it yet, so it was not run. |
| `E-ACTION-REFUSED` | error | The action was refused for a reason that has no code of its own: the message names the argument, or the state of the box, that stopped it. |
| `E-ACTION-SCOPE` | error | The action works on the whole object and was given a row, or works on a row and was given none. |
| `E-ADDON` | error | An addon's request was refused because the addon is not configured, is not enabled, or is not allowed to do what it asked. |
| `E-ADDON-1` | error | An addon's listen-zones names a zone with the wan role, which would make the addon reachable from the internet side. |
| `E-ADDON-10` | error | The addon named in the request is not installed, or a logs request did not say which addon to read. |
| `E-ADDON-11` | error | An addon still has config, so remove its /system/addon row and its own rows, commit, and then remove the addon. |
| `E-ADDON-12` | error | The addon's log cannot be read on this box, so nothing can be shown. |
| `E-ADDON-13` | error | A trusted-keys entry on the addon settings can't be used: it is not a minisign public key, or it names flintwall, which only the image's own key signs for. Correct it or remove it. |
| `E-ADDON-2` | error | A running addon's config row grants it set-ports on a firewall service-list row that is not owned by that addon. |
| `E-ADDON-3` | error | An addon upload was refused (bad offset, not a signed package, over the size limit, wrong checksum), or the box has no addon upload directory. |
| `E-ADDON-4` | error | A running addon with listen-zones has a manifest port that one of the box's own services (SSH, web, API, resolver, NTP or SNMP) already uses. |
| `E-ADDON-5` | error | A package asks for access that reaches the box's accounts, which only root or a user in the full group may install, update or revert to. |
| `E-ADDON-6` | error | An addon file named in a request is not in the addon upload directory, so upload it first and then name it. |
| `E-ADDON-7` | error | The addon host refused the request because the permissions the package asks for have not been approved by the caller. |
| `E-ADDON-8` | error | The addon host refused the request because it would replace data the addon has kept, and replace-data was not given. |
| `E-ADDON-9` | error | The addon host refused the request because the package is signed with a different key from the installed one, and accept-key-change was not given. |
| `E-ADDON-VALIDATE` | error | An addon's own validation of the settings it was given failed, and the message gives the addon's reason. |
| `E-ADDR-DUP` | error | The same address is listed twice on one interface. |
| `E-ADDR-EUI` | error | The setting eui-64 and temporary addresses need the address to be a /64 with no host part of its own, such as 2001:db8:1::/64. |
| `E-ADDR-LABEL` | error | An IPv4 address label must start with the interface's name, as the kernel requires. |
| `E-ADDR-LIFE` | error | A preferred-lifetime is above valid-lifetime, or is set on an IPv4 address with no valid-lifetime, which the kernel would silently make permanent. |
| `E-ADDR-MAPPED` | error | An interface cannot hold an IPv4-mapped IPv6 address such as ::ffff:192.0.2.1. |
| `E-ADDR-MCAST` | error | A multicast address is set on an interface without autojoin, and the kernel refuses it. Turn on autojoin to join the group on the link. |
| `E-ADDR-OPTIMISTIC` | error | The setting optimistic is set on an address, but the kernel ignores it unless the interface's /ipv6/settings/interface row has optimistic-dad on. |
| `E-ADDR-PEER` | error | A peer-prefix is set with no network to take its length from, so it cannot describe the far end. |
| `E-ADDR-POOL` | error | An address that takes its prefix from a pool is wrong: subnet-id has no from-pool, the pool does not exist, or the address is not a host part. |
| `E-ALLOC` | error | An allocation pool operation was refused: a number is still in use by the running config, an owner has none, or the pool's revision cannot be read. |
| `E-APPLY` | error | A step of applying the commit failed, and the commit was rolled back. |
| `E-AUDIT-1` | error | The audit log's forward-action must name a remote logging action of this box, because a copy kept on the box itself protects nothing. |
| `E-AUTH` | error | The request carries no valid identity, so the box cannot tell who is asking; log in first. |
| `E-BACKUP` | error | A restore was refused: the backup is of the wrong format or version, lacks the data asked for, or the audit log could not be written first. |
| `E-BACKUP-1` | error | A backup file name was refused: it must use letters, digits, dots, dashes and underscores and end in the backup suffix. |
| `E-BACKUP-2` | error | A backup was asked for, but no passphrase is set in /system/backup to seal it under. |
| `E-BACKUP-4` | error | A backup was not started because the container volumes' estimated size is more than the free space in the backup directory. |
| `E-BACKUP-5` | error | A backup push named a backup target that does not exist. |
| `E-BACKUP-6` | error | A backup push named a backup target that is turned off; turn it on to push a backup there. |
| `E-BACKUP-7` | error | The file named in a backup request is not a backup file on this box. |
| `E-BACKUP-8` | error | A backup action's target argument names no backup target on this box. |
| `E-BACKUP-9` | error | The setting backup-datasets names container volumes, but this box cannot read or write container volumes, so they cannot be backed up or restored. |
| `E-BAK-1` | error | Scheduled and on-commit backups are sealed under the backup passphrase, so a passphrase must be set before they can be turned on. |
| `E-BAK-2` | error | The setting include-secrets is on but no backup passphrase is set to seal the secrets under. |
| `E-BAK-3` | error | A backup target is turned on but no passphrase is set in /system/backup, and backups are sealed under that passphrase. |
| `E-BAK-4` | error | A backup target of this type is missing a setting that its type requires. |
| `E-BAK-5` | error | An SFTP backup target has neither a key nor a password to log in with. |
| `E-BAK-6` | error | An S3 backup target's prefix starts with a slash, which it must not. |
| `E-BAK-7` | error | A bucket in the S3 host name needs the endpoint to be a DNS name, not an IP address; with an address, use path-style addressing. |
| `E-BAK-8` | error | The setting backup-datasets names a mount of type tmpfs, which lives in memory and has no dataset; name a mount of type dataset instead. |
| `E-BANDWIDTH-1` | error | The bandwidth test has no safe account to run iperf3 as, because the account is root, missing, or the helper account whose traffic the firewall drops. |
| `E-BFD-AUTH` | error | BFD authentication is turned on but no password is set. |
| `E-BFD-MULTIHOP` | error | A VRF has more than one BFD block with scope multihop, and only one is allowed per VRF. |
| `E-BFD-NEIGHBOR` | error | A BFD block for one neighbour is missing neighbor-address (or neighbor-local-address for a multihop one), or sets a field a neighbour block cannot take. |
| `E-BFD-SCOPE` | error | A BFD block's interfaces list is used on a block that is not scope=interface, or names only exclusions so it would match no interface. |
| `E-BGP-ADDRESS` | error | A BGP peer's remote-address is not an IP address. |
| `E-BGP-AO-ID` | error | A TCP-AO key must set key-id, or both send-id and recv-id but not both forms, and no other key of the peer may share its ids. |
| `E-BGP-AO-PEER` | error | A TCP-AO key belongs to a BGP peer whose authentication is not ao, so the key would do nothing. |
| `E-BGP-AS` | error | A BGP AS number is 23456, the reserved AS_TRANS placeholder, or a four-octet remote-as is used without enable-as4 and the matching capability. |
| `E-BGP-AUTH` | error | A BGP peer's authentication is inconsistent: ao needs an ao-key, md5 needs a password, and TCP-AO and an MD5 password cannot share one session. |
| `E-BGP-BFD` | error | BFD on a multihop BGP session needs local-address given as an address, so that the session's source is known. |
| `E-BGP-CAPS` | error | The setting require-extended-messages is set but extended-messages is not on, so the peer could never meet the requirement. |
| `E-BGP-CONFED` | error | The BGP confederation's AS is the same as the member AS, and the two must differ. |
| `E-BGP-GR` | error | A graceful-restart setting is wrong: a require option needs its feature set to aware or yes, or two timers are in the wrong order. |
| `E-BGP-HOLD` | error | A BGP timer is out of range: hold-time must be 0 or at least 3 seconds, and the keepalive and minimum hold times must fit under it. |
| `E-BGP-INSTANCE` | error | A BGP peer names no instance of its own and its template names none either, so it has no BGP instance to belong to. |
| `E-BGP-INSTANCE-DUP` | error | Another BGP instance already uses this AS number in this VRF, and each AS may appear only once per VRF. |
| `E-BGP-LOCAL` | error | A BGP peer's local-address cannot be resolved: auto, an interface or an address must lead to a single usable source address. |
| `E-BGP-MULTIHOP` | error | A setting for a direct BGP session (source-interface, check-link, or a link-local or interface-scoped peer) is used on a multihop session. |
| `E-BGP-NETWORK-DEFAULT` | error | The default prefix is listed under network, but it must be announced with default-originate instead. |
| `E-BGP-NETWORK-FAMILY` | error | A network prefix is of an IP family that is not in the peer's address-families, so it would never be announced. |
| `E-BGP-ONLINK` | error | The setting onlink is set on a BGP peer with no source-interface to say which link the next hop is on. |
| `E-BGP-PEER-DUP` | error | Another BGP peer already has this remote address and local address, so the two sessions would clash. |
| `E-BGP-PEER-LL` | error | A peer address of the form peer%interface takes the far end's link-local address from a PPP session, but that interface is not a PPP client. |
| `E-BGP-RFC8212` | error | An eBGP peer has no in-filter, but RFC 8212 requires a chain that says what to accept, or the session would take nothing. |
| `E-BGP-ROLE` | error | A BGP role is set on an iBGP peer, or require-role is set with no role, but roles apply only to eBGP (RFC 9234). |
| `E-BGP-RR` | error | The setting route-reflector-client is set on an external peer, but route reflection only applies to iBGP. |
| `E-BGP-RS` | error | The setting route-server-client is set on an internal peer, but a route server client must be an external neighbour. |
| `E-BGP-STRICT-BIND` | error | The setting strict-bind is on but there is no local-address given as an address, or source-interface, to bind to. |
| `E-BGP-TABLE` | error | A BGP instance names a routing table that Flintwall keeps by itself, or one that is not a plain kernel table, so BGP cannot use it. |
| `E-BGP-ZONE` | error | A BGP peer's address names an interface different from source-interface, or a link-local peer names no interface at all. |
| `E-BIRD-1` | error | The BIRD routing daemon is not running, so there are no routes to test or show. |
| `E-BIRD-2` | error | No BGP session, OSPF area, interface row or neighbour has the name or id asked for, so there is nothing to act on. |
| `E-BIRD-3` | error | A BIRD action's argument is invalid: a prefix, address, family, table or limit is malformed, or the named peer or table does not exist. |
| `E-BIRD-4` | error | A BIRD action cannot run: the generated config does not compile, a filter test is already running, or the table has nothing to show. |
| `E-BIRD-5` | error | No peer uses this BGP instance, so the routing daemon has no text generated for it to show. |
| `E-BIRD-6` | error | This OSPF area is not in the running config, so no instance runs it yet and it has no link state database to show. |
| `E-BIRD-ROUTER-ID` | error | A router-id is 0.0.0.0 or 255.255.255.255, but it must be non-zero and peers refuse 255.255.255.255. |
| `E-BODY` | error | The request body could not be read, is not valid JSON, or has fields the request does not accept. |
| `E-BODY-2` | error | The request body is more than 16 MiB, so send a large file in chunks instead. |
| `E-BOND-ARP` | error | ARP link monitoring is wrong for this bond: it does not work in 802.3ad, balance-tlb or balance-alb, and it needs an arp-interval and a target. |
| `E-BOND-DELAY` | error | A bond delay is set but miimon link monitoring is off, so the kernel refuses it or would ignore it. |
| `E-BOND-LACP` | error | A setting that only applies in bond mode 802.3ad is set on a bond in another mode. |
| `E-BOND-MAC` | error | A mac-address is set on a bond with fail-over-mac on, so the kernel does nothing with it. |
| `E-BOND-MEMBER` | error | A bond member is not usable: it is already in another bond, has VLAN children of its own, or is not an Ethernet port. |
| `E-BOND-MIN` | error | The setting min-links is above the number of members, so the bond could never come up. |
| `E-BOND-MON` | error | The settings miimon and arp-interval are both on, or arp-interval is set without arp monitoring, but the kernel allows only one monitor. |
| `E-BOND-PPS` | error | The setting packets-per-slave is set on a bond, but it only applies in balance-rr mode. |
| `E-BOND-PRIMARY` | error | The setting primary is set in a mode that does not use it (only active-backup, balance-tlb and balance-alb do), or is not one of the members. |
| `E-BOND-PRIO` | error | A bond's priority list names an interface that is not a member of this bond. |
| `E-BOND-TLB` | error | A setting that only applies in balance-tlb and balance-alb mode is set on a bond in another mode. |
| `E-BR-EMPTY` | error | With vlan-filtering on, a bridge port has no VLAN entry and no pvid, so it would silently carry no traffic. |
| `E-BR-FWDMASK` | error | The setting group-fwd-mask includes bits 0 to 2, but the kernel will not forward STP, pause or LACP frames. |
| `E-BR-MAC` | error | A bridge with auto-mac off has no admin-mac to use as its address. |
| `E-BR-QUERY` | error | A bridge's query-response-interval is not shorter than its query-interval, which multicast snooping needs. |
| `E-BR-RSTP` | error | A bridge asks for rstp or mstp, but no daemon for them is packaged and the kernel only does plain STP. |
| `E-BR-TIMERS` | error | A bridge's STP timers are inconsistent: forward-delay and max-message-age must satisfy the limits the protocol sets. |
| `E-BR-VLANSNOOP` | error | The setting mcast-vlan-snooping is on but vlan-filtering is off, and per-VLAN snooping needs VLAN filtering. |
| `E-BRV-BOTH` | error | A bridge VLAN entry lists the same port as both tagged and untagged. |
| `E-BRV-PORT` | error | A bridge VLAN entry names a port that is not on this bridge and is not the bridge itself. |
| `E-BRV-RANGE` | error | A bridge VLAN entry's vlan-ids list is not a valid list or range of VLAN ids. |
| `E-BRV-SNOOP` | error | A per-VLAN multicast snooping setting is used, but mcast-vlan-snooping is off on the bridge, so it would never be written. |
| `E-CANCELLED` | error | The request was cancelled before it finished, so nothing further was done. |
| `E-CANDIDATE` | error | The request needs a candidate and did not name one, or the candidate does not exist, is being committed, or has nothing to do. |
| `E-CANDIDATE-LIMIT` | error | This user already holds the most open candidates allowed, or a candidate has the most changes; discard or commit one first. |
| `E-CAPTURE-1` | error | A packet capture's filter is refused by tcpdump, so the capture did not start. |
| `E-CAPTURE-2` | error | A packet capture names an interface that does not exist. |
| `E-CAPTURE-3` | error | A capture that nobody watches was asked not to save, so its packets would have nowhere to go; set save=yes. |
| `E-CAPTURE-4` | error | A capture's file-name is not 1 to 64 letters, digits, dots, dashes or underscores, or a capture of that name already exists. |
| `E-CAPTURE-5` | error | A capture's size-limit is more than the free space on the capture dataset, or the free space cannot be read. |
| `E-CAPTURE-6` | error | A user already has a capture running, or two captures are running in all, which is the most allowed. |
| `E-CAPTURE-7` | error | A capture cannot run because the box has no capture dataset, no capture user or no tcpdump, and it does not fall back to another dataset. |
| `E-CAPTURE-8` | error | No capture has the name asked for. |
| `E-CERT-1` | error | A certificate row is called management, a name reserved for the box's own management certificate. |
| `E-CERT-10` | error | An ACME certificate lists an email address as a name, but an ACME CA issues only for DNS names and IP addresses. |
| `E-CERT-11` | error | A wildcard name is used with http-01, but a wildcard can only be proved with dns-01. |
| `E-CERT-12` | error | An IP address is used with dns-01, but only http-01 and tls-alpn-01 can prove an address (RFC 8738). |
| `E-CERT-13` | error | The challenge http-01 is chosen but acme-http-zones names no zones for the CA's checks to come from. |
| `E-CERT-14` | error | The challenge dns-01 is chosen but no acme-dns-update server is set to publish the challenge record. |
| `E-CERT-15` | error | A name's challenge record is not in the zone of the dns-01 update server, so it could not be published. |
| `E-CERT-16` | error | The pkcs12 argument must be the PKCS#12 bundle encoded in base64. |
| `E-CERT-17` | error | The PKCS#12 bundle could not be read, for example because it is damaged or its passphrase is wrong. |
| `E-CERT-18` | error | The certificate given could not be read as a PEM certificate. |
| `E-CERT-19` | error | The private key given could not be read, or its passphrase is wrong. |
| `E-CERT-2` | error | A key-size is given that belongs to the other key type, such as an RSA size on an elliptic-curve key. |
| `E-CERT-20` | error | The certificates given cannot be put in order into one chain ending at a leaf, so the import was refused. |
| `E-CERT-21` | error | An import needs certificate (with private-key if it is to be served), or pkcs12. |
| `E-CERT-22` | error | The key-type or key-size asked for a new certificate request is not valid. |
| `E-CERT-23` | error | A subject-alt-name given for a new certificate request is not a valid name or address. |
| `E-CERT-24` | error | The action import-signed is used on a row that is not a csr row, which is the only kind it applies to. |
| `E-CERT-25` | error | The action needs a certificate, but the row has none yet. |
| `E-CERT-26` | error | There is no private key on the row to export. |
| `E-CERT-27` | error | There is no box certificate authority yet, so nothing can be issued or shown from it. |
| `E-CERT-28` | error | The management certificate has not been made yet, so it cannot be used. |
| `E-CERT-29` | error | A certificate from this source is renewed by importing a new one, not by the renew action. |
| `E-CERT-3` | error | A certificate made on the box has no common-name and no subject-alt-name, so it would name nothing. |
| `E-CERT-30` | error | The revoke action applies only to an acme certificate. |
| `E-CERT-31` | error | There is no certificate yet, so there is nothing to revoke. |
| `E-CERT-32` | error | The certificate is not in the running config, so the action cannot act on it; commit it first. |
| `E-CERT-33` | error | The running config has not been applied yet, so the certificate cannot be acted on. |
| `E-CERT-34` | error | The ACME account the certificate uses is disabled, so it cannot order or renew. |
| `E-CERT-35` | error | The ACME account the certificate uses has not been registered with the CA yet. |
| `E-CERT-36` | error | The certificate's acme-dns-update server is disabled or no longer exists, so dns-01 cannot publish the challenge. |
| `E-CERT-4` | error | An imported certificate row has no certificate to import. |
| `E-CERT-5` | error | An imported private key is not the certificate's key, or a signed certificate is for a different request's key. |
| `E-CERT-6` | error | A certificate chain is invalid because one link is not signed by the next. |
| `E-CERT-7` | error | An RSA key is below 2048 bits, which is too small to accept. |
| `E-CERT-8` | error | An ACME certificate has no acme-account to order it with. |
| `E-CERT-9` | error | An ACME certificate has no names to order in subject-alt-name. |
| `E-CHECK` | error | A change was refused by a check that could not run. |
| `E-CHECK-DHCPGW` | error | The setting gateway=dhcp needs an IPv4 target, a source-interface, and an enabled DHCP client on that interface whose lease supplies the router. |
| `E-CHECK-DNS` | error | A dns check has no dns-name to ask for, or dns-expect does not fit dns-type (an IPv4 address with A, an IPv6 one with AAAA). |
| `E-CHECK-FAMILY` | error | A check's gateway or source address is not the same IP family as its target. |
| `E-CHECK-GW` | error | A check with a link-local gateway has no source-interface to say which link it is on. |
| `E-CHECK-HTTP` | error | An http check's http-url-path must start with / and contain no spaces or control characters, such as /health. |
| `E-CHECK-MARK` | error | A check's fwmark is not allowed: checks with a gateway or routing-table already mark their probes, and bits 12 to 19 and 24 to 31 are reserved. |
| `E-CHECK-PORT` | error | A tcp check has no port to connect to. |
| `E-CHECK-QUORUM` | error | A check's down-when or up-when is more than the targets it has, or the two could both be true at once (they must add up to more than the number of targets). |
| `E-CHECK-RAGW` | error | A check that follows the advertised router needs a source-interface, an IPv6 target, and the interface's ra-default-check naming it. |
| `E-CHECK-ROUND` | error | A check's packet-count times packet-interval is longer than its interval, so a round could not finish in time. |
| `E-CHECK-SELF` | error | A check's probes use the route the check controls, so once that route is withdrawn it could never recover; set gateway or source-interface. |
| `E-CHECK-STATUS` | error | An http check's http-expect-status is out of range: statuses run from 100 to 599, lowest first. |
| `E-CHECK-TARGET` | error | A check has no usable target: this type of check needs an address, a link-local one needs source-interface, the targets of one check are of one family, and current-router is a check's only target. |
| `E-CHECK-TIME` | error | A check's interval is shorter than its timeout, so a probe could still be running when the next one starts. |
| `E-CLAIM` | error | A caller tried to write a row it has no claim on, such as an addon changing a row it does not own. |
| `E-CLOCK-1` | error | The setting time-zone-name is not a zone in the installed time zone database. |
| `E-CLOCK-2` | error | The clock was set by hand while chrony is synchronised; add force=yes to set it anyway. |
| `E-CLOCK-3` | error | The time given to the clock's set action could not be read as a date and time. |
| `E-CLOCK-4` | error | This box has no hardware clock, so the hardware clock cannot be read or set. |
| `E-COMMIT-1` | error | A commit was held to an impact class with max-impact and its plan goes above it, so nothing was applied: review the change and commit again. |
| `E-COMMIT-2` | error | A commit was given the candidate digest it was looked at with, and the candidate has changed since, so nothing was applied: review the change and commit again. |
| `E-COMMIT-3` | error | A commit or rollback was given the running revision it was looked at with, and another commit has landed since, so nothing was applied: review the change against what runs now and try again. |
| `E-COMMUNITY-WILDCARD` | error | A community with a * is used where it cannot be, such as being added, set or sent, or with match-community-mode=all; give the whole community. |
| `E-COMPILE` | error | The configuration could not be compiled into rules. |
| `E-COMPUTED` | error | This field is set by the box when the row is added, so a client cannot give it or change it; leave it out. |
| `E-CONFIG-SIZE` | error | The configuration cannot be written out, or is over the size limit for a stored config; remove rows or entries before committing. |
| `E-CONFIRM-1` | error | A commit that changes how the box is reached needs a confirm timer, so it can be rolled back if the change locks you out. |
| `E-CONFIRM-2` | error | The confirm time is longer than 30 minutes, so use a shorter one, or safe mode for a longer window. |
| `E-CONFLICT` | error | A row changed after the candidate was based and the candidate changed it too; rebase the candidate first to resolve the conflict. |
| `E-CONSOLE-3` | error | A console setting held on the kernel command line or boot menu was changed, but this daemon has no fw-platform and cannot make it take effect. |
| `E-CPU-1` | error | The setting governor is not one of the governors this machine lists. |
| `E-CPU-2` | error | The setting min-frequency is above max-frequency; lower the minimum or raise the maximum. |
| `E-CPU-3` | error | A CPU frequency setting is outside the range the hardware supports. |
| `E-CPU-4` | error | The setting energy-preference is not one this machine lists, or the CPU driver offers none. |
| `E-CSRF` | error | The request's CSRF token is missing or wrong, so it was refused. |
| `E-CT-1` | error | The setting disabled is set to no on /container/settings, but the container component is not installed. |
| `E-CT-10` | error | A container image is not pinned by digest, or its digest is not an enabled /container/image row; pull it first or enable its row. |
| `E-CT-11` | error | A container image is unsigned or signed with the wrong key, but its registry has signature-policy=require. |
| `E-CT-12` | error | The container image has no linux/amd64 manifest, so it cannot run on this box. |
| `E-CT-13` | error | A container's user would run as the host's root or a reserved id with userns=none and allow-root off; use an id from 60000 up or userns=auto. |
| `E-CT-14` | error | A container's capabilities list includes a capability that is refused unless force-capability is set. |
| `E-CT-15` | error | The setting seccomp=unconfined on a container needs force-unconfined to be set as well. |
| `E-CT-16` | error | A container has a network but no address or address6, or has an address but no network. |
| `E-CT-17` | error | A container's address is outside the IPv4 subnets, or its address6 outside the IPv6 prefixes, of its network's bridge. |
| `E-CT-18` | error | A container's address is already used by another container, by the box itself, or as the bridge's own address. |
| `E-CT-19` | error | A container's memory-max or cpu-max is above the total allowed in /container/settings. |
| `E-CT-2` | error | The setting disabled is set to no on /container/settings, but the installed container component's version is not compatible with this box. |
| `E-CT-20` | error | The setting update-policy=auto has no health check to tell when a bad update should be reverted. |
| `E-CT-21` | error | A container's memory-high or memory-low is not below memory-max, or nofile is above nofile-hard. |
| `E-CT-22` | error | A container's sysctl names a key that is not on the list of namespaced keys a container may set. |
| `E-CT-23` | error | The setting health-probe=tcp has no health-port, or the container has no network, so the probe has nothing to connect to. |
| `E-CT-24` | error | An extra-hosts entry on a container is not in the form name=IP. |
| `E-CT-25` | error | A container is attached to a /container/network row that is disabled. |
| `E-CT-30` | error | An image reference names a registry that is not in /container/registry, or a repository outside that registry's repository-prefix. |
| `E-CT-31` | error | An image reference is incomplete: it needs a registry host, a repository and optionally a tag. |
| `E-CT-40` | error | A container network's interface is not an /interface/bridge. |
| `E-CT-41` | error | A container network's bridge is not in an enabled firewall zone, so its containers' traffic would be unzoned. |
| `E-CT-42` | error | A container network's bridge has ports of its own, so containers' traffic could leave at layer 2; force-physical-port allows it. |
| `E-CT-43` | error | A container network's bridge has no /ip/address to be the containers' gateway. |
| `E-CT-44` | error | A container network sets vlan, but the bridge does not have vlan-filtering on. |
| `E-CT-45` | error | Two container networks use the same bridge. |
| `E-CT-50` | error | A mount's destination is not an absolute clean path, or covers a reserved path such as /proc, /sys, /dev or /etc/hosts, or /tmp while tmpfs-tmp is set. |
| `E-CT-51` | error | Two mounts in one container share a destination or a name. |
| `E-CT-52` | error | A container mount's quota is below its reservation. |
| `E-CT-60` | error | A container environment variable sets both value and secret, or neither. |
| `E-CT-61` | error | An environment variable has a plain value but a name that sounds like a secret; use secret, or set not-secret=yes. |
| `E-CT-62` | error | A container environment value looks like a credential, such as a PEM header or a known token prefix, so store it as a secret instead. |
| `E-CT-63` | error | A container sets the same environment variable name twice, so each name may appear only once per container. |
| `E-CT-64` | error | A container environment row sets a delivery method on a plain value, but delivery only applies to a secret. |
| `E-CT-70` | error | A container registry has signature-policy=require but no trusted-key to check signatures against, so add a key or change the policy. |
| `E-CT-71` | error | A container registry has signature-policy=none without force-no-signature, so turning signature checking off must be confirmed explicitly. |
| `E-CT-72` | error | A registry's trusted-key is not a public key the box can use: it must be an ECDSA key on the 256-bit NIST curve, or an Ed25519 key, in PEM or base64 DER form. |
| `E-CT-73` | error | Two container registry rows name the same host, so each registry host may be listed only once. |
| `E-CT-74` | error | A container registry has a password but no username, so set the username or remove the password. |
| `E-CT-75` | error | The container pool-dataset cannot move while the old dataset still holds images or containers, so remove them first. |
| `E-CT-76` | error | The container pool-dataset sits below a parent dataset that does not exist, or is otherwise unusable, so create the parent or pick another dataset. |
| `E-CT-77` | error | A container upload was refused: the name must end in .fwc or .tar, the offset and contents must match the file kind, and the size must fit the limits. |
| `E-CT-78` | error | The container pool-dataset is a place the box itself uses, or a whole pool, so choose a dedicated dataset instead. |
| `E-CT-79` | error | A container action that writes rows needs the name of a candidate configuration to write them into, and none was given. |
| `E-CT-80` | error | Publishing a container port needs a protocol, a port and a from-zone, and at least one of them is missing. |
| `E-CT-81` | error | The container has no network attached, so there is no address to publish a port on. |
| `E-CT-82` | error | The from-zone, or the zone of the container's network, is not a zone in /firewall/zone, so the published port cannot be allowed. |
| `E-CT-83` | error | The container's IPv6 address follows a delegated prefix and cannot be published automatically, so publish it by hand using a dynamic-ipv6-host alias. |
| `E-CT-84` | error | Publishing was asked for an address family that the container does not have an address in. |
| `E-CT-85` | error | The container's image is not a plain image reference, so there is no tag to check for an update. |
| `E-CT-86` | error | The image tag already names the version being asked for, so there is nothing to update. |
| `E-CT-87` | error | A registry's ca-certificate is disabled, is not a trusted certificate row, or has no certificate to trust yet, so the registry cannot be verified. |
| `E-CT-88` | error | The container manager is not running, so this action cannot work: enable the container component and at least one container first. |
| `E-CT-89` | error | The item cannot be removed because a container still uses it, so remove or change that container first. |
| `E-CT-90` | error | The upload file name given does not match a file in the container upload directory. |
| `E-CT-91` | error | Destroying an orphan dataset needs the dataset name exactly as the orphan-datasets status shows it. |
| `E-CT-92` | error | A container component is already installed, so use update to change its version instead of install. |
| `E-CT-93` | error | This action is refused while the container system is enabled, so set disabled=yes in /container/settings first. |
| `E-CT-94` | error | No available container component fits this control plane to update to, and none is installed, so use install instead. |
| `E-CT-95` | error | The chosen component version is not older than the installed one, so rollback does not apply: rollback returns to a kept older version. |
| `E-CT-96` | error | No available container component fits this control plane, so nothing can be installed. |
| `E-CT-97` | error | No kept container component version older than the current one fits this control plane, so there is nothing to roll back to. |
| `E-CT-98` | error | A container registry names its CA both by ca-certificate and by ca-pem, so use only one of them. |
| `E-CT-99` | error | A registry's ca-pem holds no certificate: paste the CA's PEM from the BEGIN CERTIFICATE line to the END CERTIFICATE line. |
| `E-DHCP-1` | error | A second DHCP server is set to answer directly on an interface that another server already serves. |
| `E-DHCP-10` | error | A DHCP lease or lifetime is out of order: a minimum is longer than the default or maximum, or a preferred lifetime is longer than the valid one. |
| `E-DHCP-11` | error | DHCPv4 timers are out of order: renew-time must come before rebind-time, which must come before the lease ends, and t1-percent must be below t2-percent. |
| `E-DHCP-12` | error | A static lease must name exactly one identifier, such as a MAC address, client-id or agent-circuit-id, because the server matches a lease by one. |
| `E-DHCP-13` | error | A static lease names a DHCP server that does not exist. |
| `E-DHCP-14` | error | A static lease's address, or the delegated prefix it names, is outside what its server hands out or delegates. |
| `E-DHCP-15` | error | Another static lease on the same server already uses the same identifier or address, so each must be unique per server. |
| `E-DHCP-16` | error | A DHCP option code is one the box sets itself from other settings, so it cannot be set by hand as an option row. |
| `E-DHCP-17` | error | A DHCP option definition is not valid: the code is already defined by the server so use type=auto, has no known definition so needs a type, or is out of range. |
| `E-DHCP-18` | error | A DHCP option's value does not fit its type, or the option has no value at all. |
| `E-DHCP-19` | error | Vendor sub-options need the vendor's enterprise number, so set vendor-id on the option. |
| `E-DHCP-2` | error | A DHCP relay already relays this interface's clients elsewhere, so a DHCP server on the same interface cannot answer them too. |
| `E-DHCP-20` | error | A DHCP server names an alias in aliases that does not exist in /firewall/alias-list. |
| `E-DHCP-21` | error | A DHCP client class has no match setting, so it would match every client; give it at least one match. |
| `E-DHCP-22` | error | A DHCP client class expression spans several lines, but it must be written on one line. |
| `E-DHCP-23` | error | A DHCP address range overlaps another range of the same pool, or another pool of the same server. |
| `E-DHCP-24` | error | A DHCP address range is not inside any network of the server, or runs past the end of the network it starts in. |
| `E-DHCP-25` | error | A delegated prefix length is longer than the pool allows, so no prefix of that size can be delegated from it. |
| `E-DHCP-26` | error | A DHCPv6 server's delegate-pool names an IPv6 pool that does not exist in /ipv6/pool. |
| `E-DHCP-27` | error | A network is served by two DHCP servers, but the server software takes a network from one server only. |
| `E-DHCP-28` | error | A delegate-exclude prefix lies outside the delegation pool, so it excludes nothing; it must be inside the pool. |
| `E-DHCP-29` | error | DHCP client free-text settings cannot hold a secret placeholder, because the box only fills in secrets in settings meant for them. |
| `E-DHCP-3` | error | A DHCP server's address-pool names a pool that does not exist in /ip/pool. |
| `E-DHCP-30` | error | A static lease's address is one of the box's own addresses, so it cannot be handed to a client. |
| `E-DHCP-31` | error | A DHCP client action needs a client row to act on, and none was named. |
| `E-DHCP-32` | error | Two DHCP clients are set on one interface, but an interface may have only one client of each kind. |
| `E-DHCP-33` | error | An address is listed in both accept-servers and reject-servers of a DHCP client, so it is both accepted and refused. |
| `E-DHCP-34` | error | A DHCP client sets auth-protocol but no auth-secret, so authentication has no key to use. |
| `E-DHCP-4` | error | A DHCP server, pool or lease names a client class in allowed-classes or classes that does not exist. |
| `E-DHCP-5` | error | A DHCP setting only has an effect when another setting is turned on, or contradicts another one, and here it is not, so it would be ignored. |
| `E-DHCP-6` | error | A DHCP network's address range overlaps another network of the same server. |
| `E-DHCP-7` | error | A DHCP network's gateway is not inside the network, and no route in its routes list reaches it, so clients could not use it. |
| `E-DHCP-8` | error | A DHCP captive-portal-url must use https, so an http URL is refused. |
| `E-DHCP-9` | error | A DHCP server, network, class or lease names a dhcp-options entry that does not exist. |
| `E-DHCP-IMPORT` | error | A DHCP import writes its result into a candidate configuration, so the action needs the name of a candidate. |
| `E-DHCP6-1` | error | A DHCPv6 client row names an interface that is not in the configuration. |
| `E-DHCP6-2` | error | A DHCPv6 client row that requests a delegated prefix needs a pool-name that names an existing /ipv6/pool to receive it. |
| `E-DHCP6-3` | error | A DHCPv6 custom DUID must be 3 to 130 bytes long. |
| `E-DHCP6-4` | error | A DHCPv6 client's prefix-aliases names an alias that does not exist in /firewall/alias-list. |
| `E-DHCP6-5` | error | A DHCPv6 client's delegation-min-length is longer than its delegation-max-length, so no delegation could be accepted. |
| `E-DHCPD-1` | error | Lease records cannot be read because the resolver and DHCP service is not running on this box. |
| `E-DHCPD-11` | error | A DHCP export or status action needs a running configuration to read from, and none is loaded yet. |
| `E-DHCPD-12` | error | A DHCP export was asked for a format the box does not know; use one of the formats it lists. |
| `E-DHCPD-13` | error | The at time of a DHCP history view is not a time such as 2026-01-02T15:04:05Z; give it in that form. |
| `E-DHCPD-2` | error | A DHCP probe action needs the name of the DHCP server to probe from, and none was given. |
| `E-DHCPD-3` | error | The box has no way to start the DHCP server software again, so the restart action cannot run. |
| `E-DHCPD-4` | error | The action needs the named DHCP server's software to be running, but it is not. |
| `E-DHCPD-5` | error | A DHCP action that makes a static lease writes into a candidate configuration, and no candidate was named. |
| `E-DHCPD-6` | error | A DHCP lease action was refused because it names a lease that is not there. |
| `E-DHCPD-7` | error | The lease belongs to a DHCP server that is not one of the configured servers, so it cannot be turned into a static lease. |
| `E-DHCPD-8` | error | A DHCP import contained lines that could not be parsed, so nothing was imported; the message gives the first bad line. |
| `E-DHCPD-9` | error | A DHCP import stopped on a row the schema refused, so rows before it were imported and the message gives the reason for that row. |
| `E-DISK-10` | error | The disk action needs the disk or partition to act on named, and none was given. |
| `E-DISK-11` | error | The disk action needs the platform helper fw-platform to read or change the disks and boot partitions, and this daemon has none. |
| `E-DISK-12` | error | The drive is present now, so forget does not apply: forget is only for a drive that has been taken out. |
| `E-DISK-2` | error | A disk's error-recovery-time must be leave, or two numbers from 0 to 32767 in tenths of a second. |
| `E-DISK-3` | error | The last disk of the pool cannot be detached, since that would leave the pool with no storage. |
| `E-DISK-4` | error | The new disk is smaller than the pool's existing device, so it cannot be attached or used as a replacement. |
| `E-DISK-5` | error | Attach or replace was asked for a disk that already holds a filesystem, so it is refused unless force=yes, and the message lists what is on it. |
| `E-DISK-6` | error | The disk named does not identify exactly one disk, or is not a member of the pool, so name the disk or member as the pool lists it. |
| `E-DISK-7` | error | Another pool action is already running, so this one is refused until it finishes; the message names the running action. |
| `E-DISK-8` | error | Wiping a disk destroys its contents, so it is refused unless force=yes is given. |
| `E-DISK-9` | error | A disk action was given a value it does not accept: a self-test type must be short, long or abort, and scrub and trim take start, pause or stop. |
| `E-DNS-10` | error | A CNAME record shares its name with another record, but a CNAME must be the only record for its name. |
| `E-DNS-11` | error | Two enabled forward entries cover the same zone, counting a prefix as its reverse zone, so the resolver cannot choose between them. |
| `E-DNS-12` | error | Two DNS access entries cover the same prefix with different actions, so one would silently override the other. |
| `E-DNS-13` | error | A DNS access entry names a zone that is not a firewall zone in /firewall/zone. |
| `E-DNS-14` | error | A block-type static record answers for the name and everything under it, so it needs match-subdomain=yes to confirm that is intended. |
| `E-DNS-15` | error | A static DNS record's text or data holds a single quote or a line break, which the resolver's configuration cannot carry. |
| `E-DNS-16` | error | DNS over TLS or HTTPS names a service-certificate that is missing, disabled, a trusted CA, or has no private key to serve with. |
| `E-DNS-17` | error | A DNS over HTTPS upstream URL uses a host name that has no address in doh-upstream-addresses, so it cannot be looked up. |
| `E-DNS-18` | error | Two of the DNS listening ports (port, dot-port, doh-port and the forwarder port) are the same, so they would clash. |
| `E-DNS-19` | error | A blocklist feed uses http:// without allow-http, which is refused because anyone on the way could change the list. |
| `E-DNS-2` | error | DNS over TLS is on for a server address that has no #tls-name, so the certificate cannot be checked. |
| `E-DNS-20` | error | A blocklist feed has action=as-feed, but the feed is not format=rpz, so there are no per-record actions to follow. |
| `E-DNS-21` | error | Two enabled blocklist feeds use the same URL, so one would fetch the list twice. |
| `E-DNS-22` | error | A DNS view names a zone that is not a firewall zone in /firewall/zone. |
| `E-DNS-23` | error | Two DNS views are set for the same zone, but one zone's clients can be answered by only one resolver view. |
| `E-DNS-24` | error | A DNS view's outgoing-interface is in the view's own zone, so its queries must leave another way, such as a tunnel. |
| `E-DNS-25` | error | Both do-ip4 and do-ip6 are off, so the resolver would neither answer nor ask over any address; leave one on. |
| `E-DNS-26` | error | The do-tcp setting is off while DNS over TLS or HTTPS is on, but those run over TCP, so turn do-tcp on or the encrypted server off. |
| `E-DNS-27` | error | Both do-udp and do-tcp are off, so the resolver would neither answer nor ask; leave one on. |
| `E-DNS-28` | error | The custom-server or custom-toplevel setting holds a resolver option the box controls itself, such as include, username, chroot, directory or pidfile, which is refused. |
| `E-DNS-29` | error | The custom-server setting holds a clause header, but it may hold only options inside the server clause. |
| `E-DNS-3` | error | DNS cache-min-ttl is above cache-max-ttl, so no cache lifetime can satisfy both. |
| `E-DNS-30` | error | A DNS action was refused because it needs a row or feed to act on, and none was named. |
| `E-DNS-31` | error | The address given to the DNS action is not a valid IP address. |
| `E-DNS-32` | error | The named blocklist feed has not run yet, so there is no data for this action. |
| `E-DNS-33` | error | A DNS flush action needs the name or zone to flush, and none was given. |
| `E-DNS-34` | error | A static record's address-alias is used on a record that is not AAAA, or together with address, which are mutually exclusive. |
| `E-DNS-35` | error | A static record's address-alias names no dynamic-ipv6-host alias, so the record has no addresses to answer with. |
| `E-DNS-4` | error | A DNS listen or source address is written as interface@pool, which cannot work until the IPv6 pool has a prefix. |
| `E-DNS-5` | error | A static DNS record is missing the data its type needs, or an A or AAAA address is of the other family. |
| `E-DNS-6` | error | A static record has add-ptr=yes, but a reverse record can only be added for an A or AAAA record. |
| `E-DNS-7` | error | A PTR static record's name is not under in-addr.arpa or ip6.arpa, so it is not a reverse name. |
| `E-DNS-8` | error | A DNS forward entry's reverse prefix is not on an octet boundary for IPv4, or on a nibble boundary for IPv6. |
| `E-DNS-9` | error | A DNS access entry's src-type needs a field that is missing, or another field is set that does not belong to that src-type. |
| `E-DNS-IMPORT` | error | A DNS CSV import stages rows into a candidate configuration, and was refused because it has no candidate, no header or an unknown column. |
| `E-DNSUP-1` | error | A DNS update needs the TSIG key's secret, so set tsig-secret. |
| `E-ETH-ADV` | error | The advertise setting only applies with auto-negotiation on, so remove it or turn auto-negotiation on. |
| `E-ETH-DUPLEX` | error | The duplex setting only applies with auto-negotiation off, so remove it or turn auto-negotiation off. |
| `E-ETH-FLOWHASH` | error | A flow type is given twice in rx-flow-hash, so each type may appear once. |
| `E-ETH-PAUSE` | error | Pause setting auto needs auto-negotiation turned on. |
| `E-ETH-PRIVFLAG` | error | A private flag is given twice in priv-flags, so each flag may appear once. |
| `E-ETH-PRIVFLAG-DRIVER` | error | The priv-flags setting names a flag the network driver does not have, or the driver has none; use the names the driver lists. |
| `E-ETH-SPEED` | error | The speed setting only applies with auto-negotiation off, so remove it or turn auto-negotiation off. |
| `E-ETH-WOL` | error | The wol letter d means no wake-up at all, so it cannot be combined with other letters. |
| `E-EVENTS-1` | error | The event socket connection was refused, and the message gives the reason, such as too many open sockets. |
| `E-EVENTS-2` | error | An API token cannot open the event socket, which is only for a signed-in session. |
| `E-EVENTS-3` | error | A live read the window asked to have pushed was refused for a limit (the most a socket, a session or the box holds); the window reads it by itself instead. |
| `E-EVENTS-4` | error | A live read the window asked to have pushed is not one that can be (an action, a personal object, an answer too large, or no log follow on this box); the window reads it by itself instead. |
| `E-FIELD` | error | A setting names a field that does not exist on the object, so it is refused. |
| `E-FILE-1` | error | The download does not exist: it may already have been fetched, have expired, or belong to another session. |
| `E-FILE-2` | error | The file prepared for download could not be read from disk. |
| `E-FILTER-AS-PATH` | error | A route filter's AS path match is not valid, for example a bad pattern or a pattern that is not a subset the router can match. |
| `E-FILTER-CHAIN` | error | A BGP or other routing setting names a filter chain that has no /routing/filter row. |
| `E-FILTER-DEFAULT` | error | Rows of one filter chain disagree on default-action, but a chain has only one default. |
| `E-FILTER-EXT-COMMUNITY` | error | A filter extended-community list uses a wildcard or non-AS key, but the router's sets accept AS-number keys only; use match-ext-community for an IPv4 key. |
| `E-FILTER-JUMP` | error | A filter's action and jump-target disagree: action=jump needs a jump-target, a jump-target needs action=jump and an existing chain, and a chain cannot jump to itself. |
| `E-FILTER-LIST` | error | A routing filter row names a prefix, community or other list that does not exist. |
| `E-FILTER-PREFIX` | error | A routing filter prefix match has a length range that is not valid, for example one that runs backwards or goes past the address size. |
| `E-FILTER-RAW` | error | A raw filter row is not valid: action=raw and raw text must go together, raw takes no other matches or settings, and it may not hold placeholders or break out of its chain. |
| `E-FILTER-RPKI` | error | A filter uses match-rpki but no enabled /routing/rpki cache or static ROA exists to validate against. |
| `E-FILTER-SCOPE` | error | A set-kernel-scope in a filter chain is applied to routes with a gateway, which the kernel refuses at that scope, so the route would be left out. |
| `E-FW-01` | error | An interface is listed in two zones, but an interface may belong to only one zone. |
| `E-FW-02` | error | A zone is named self or any, or an interface is assigned to one of them, but those names are built in. |
| `E-FW-03` | error | Two policy rows have the same from and to zone pair, so only one policy per pair is allowed. |
| `E-FW-04` | error | A policy row names any as a zone, or self to self, but a policy row is for one real pair of zones. |
| `E-FW-05` | error | A NAT rule is in or across a stateless zone pair, but NAT needs connection tracking, so use a stateful pair. |
| `E-FW-06` | error | A policy has offload=yes with tracking=stateless, or involving self, but flow offload needs a connection tracking entry for forwarded traffic. |
| `E-FW-07` | error | A rule uses a helper in a zone pair with tracking=stateless, but a helper needs connection tracking to work. |
| `E-FW-08` | error | An ICMP match is not valid: a numeric icmp-type on family=both, a negated type with a code, an unknown type or protocol, or ipv6-icmp on family=ipv4. |
| `E-FW-09` | error | A rule with track= or stage=raw uses a match or setting that is not valid before connection tracking and routing, such as a connection match, a mark or an out-interface. |
| `E-FW-10` | error | A rule uses a stateful-only match in a stateless zone pair, which has no connection state to match on. |
| `E-FW-11` | error | A stateless zone pair's egress route is an ECMP route spanning more than one zone, so the classifier cannot predict the real next hop. |
| `E-FW-12` | error | A policy involving self cannot be stateless yet, because the route lookup returns nothing usable for local traffic. |
| `E-FW-13` | error | Flow offload includes a device beneath a shaped interface, so offloaded traffic would bypass the shaper; remove that device from flow-offload-devices. |
| `E-FW-14` | error | A rule's in-interface is not in its from zone, or its out-interface is not in its to zone. |
| `E-FW-15` | error | A rule uses an interface or setting that does not fit its direction: an out-interface to self, an in-interface from self, owner-user not from self, or tcp-reset without protocol=tcp. |
| `E-FW-16` | error | A rule with track= involves self, which is not supported yet because the route lookup returns nothing usable for local traffic. |
| `E-FW-17` | error | A destination-side action or mangle chain runs before the route is known, so an out-interface or out-zone cannot be used there. |
| `E-FW-18` | error | A port setting such as dst-port or to-ports is used without a protocol that has ports or a service, or a port is outside 0 to 65535 or runs high to low. |
| `E-FW-19` | error | A NAT row has a family problem: to-addresses of the wrong family, family=both where not allowed, or a port-map row that is not IPv4. |
| `E-FW-20` | error | A NAT row has companion-accept on, but the companion zone or service cannot be worked out, or the row is not destination NAT. |
| `E-FW-21` | error | Two NAT rules have an identical full match but different targets, so the later one could never apply. |
| `E-FW-22` | error | A mangle or NAT action is missing a setting it needs, such as new-packet-mark for mark-packet, or to-ports for redirect. |
| `E-FW-23` | error | A mangle row in the raw-prerouting chain uses a connection match or connection mark action, but connection tracking has not run yet there. |
| `E-FW-24` | error | The new-routing-mark setting is used in the forward, input or postrouting chain, but the route is already decided there. |
| `E-FW-25` | error | A change-mss action with clamp-to-pmtu is set in a chain before routing, but the path MTU needs a route that is not known yet. |
| `E-FW-26` | error | A new-mss above the matched MSS range can never take effect, because a clamp only lowers the value. |
| `E-FW-27` | error | One mark name is used with two kinds of mark in different mangle rows, but each name may have only one kind. |
| `E-FW-28` | error | An alias entry is a duplicate of another entry already in the same alias. |
| `E-FW-31` | error | A service-list row is not valid: an unknown protocol, a port on a protocol with no ports, a bad port range, an unknown ICMP type, or nothing to match. |
| `E-FW-32` | error | The members of a service-list row form a cycle, so a service would include itself. |
| `E-FW-33` | error | A built-in service cannot be changed or deleted, and only its owner may change its ports. |
| `E-FW-35` | error | A connection kill or purge needs a match or a zone to select connections, as only kill-all is unfiltered. |
| `E-FW-36` | error | An alias's members form a cycle or nest too deeply, and the message names the cycle. |
| `E-FW-37` | error | An alias entry or feed does not suit the alias type, such as a host address with bits beyond its mask in a network alias, or a missing field. |
| `E-FW-38` | error | A rule, zone or alias names an alias that does not exist, or an alias still in use by something is being removed. |
| `E-FW-39` | error | Two firewall rules have the same name, but rule names must be unique. |
| `E-FW-41` | error | A rule, NAT row or service names a service that does not exist. |
| `E-FW-42` | error | A NAT to-addresses CIDR has host bits set, or a range ends below where it starts, and the message gives the prefix or range that was probably meant. |
| `E-FW-43` | error | A rule has both a service and a port for the same side, and it is unclear whether both must match; make a service of your own with what you mean. |
| `E-FW-45` | error | A rule or NAT row names a ct-timeout-policy that does not exist. |
| `E-FW-46` | error | Two timeout policies in one list cover the same protocol and address family, but a connection can have only one. |
| `E-FW-47` | error | A ct-timeout-policy is set where no connection exists to apply it to: a rule that does not accept, one with track=no, or a stateless pair. |
| `E-FW-48` | error | An IP database url is not valid: it must start with https:// (or http:// with allow-http), contain {edition}, and not send a licence key over plain HTTP. |
| `E-FW-49` | error | An nptv6 row is not valid: it must be family=ipv6, with IPv6 prefixes of the same length that do not overlap. |
| `E-FW-50` | error | An nptv6 row uses proxy-ndp, but its out-interface does not have proxy-ndp=yes in /ipv6/settings/interface. |
| `E-FW-51` | error | A connection helper is given a protocol its type does not support, such as ftp with udp. |
| `E-FW-52` | error | A connection helper is set to IPv6, but the kernel has that helper type for IPv4 only, so l3proto must be ipv4. |
| `E-FW-53` | error | A rule names a helper that does not exist. |
| `E-FW-54` | error | A rule uses a helper but does not accept, has track=no or has stage=raw, but a helper needs the connection the rule accepts. |
| `E-FW-55` | error | A port-map entry's address or port is not valid: an IPv6 to-port that differs from external-port, a non-global IPv6 address, or an IPv4 address that is not a host's. |
| `E-FW-56` | error | Two enabled entries in a port map clash on protocol and external port, or the external port is one the box itself listens on. |
| `E-FW-57` | error | A port-map NAT row sets targets, ports or a protocol itself, but the map's entries supply those, so remove them from the row. |
| `E-FW-58` | error | A source-connection-limit is set on a stateless zone pair, which has no connection table for it to count. |
| `E-FW-59` | error | A source-connection-rate is set on a stateless zone pair, which has no connection tracking to count new connections. |
| `E-FW-60` | error | A match or mangle number is out of range, such as a DSCP above 63, a TTL or hop limit above 255, a packet size above 65535, or a range written high to low. |
| `E-FW-61` | error | The frag6-high-thresh setting is below frag6-low-thresh, counting the default of whichever is unset, and the kernel refuses a high threshold under the low one. |
| `E-FW-62` | error | The firewall rules would compile to more than 500,000 lines of nft text, mostly from rules to or from any across many zone pairs, which is refused. |
| `E-FW-63` | error | The firewall is not running yet, so this action cannot read or change its live state. |
| `E-FW-64` | error | This firewall action needs a row to act on, such as a zone, alias, helper, timeout policy, NAT rule, entry or service, and none was named. |
| `E-FW-65` | error | The firewall action names a zone pair that does not exist. |
| `E-FW-66` | error | The firewall action names a service, helper or timeout policy that does not exist. |
| `E-FW-67` | error | The firewall has nothing loaded yet, so there is no compiled ruleset to show. |
| `E-FW-68` | error | Another NAT rule has the same name, and the connection table names rules, so purging would end its connections too; give the rules different names first. |
| `E-FW-69` | error | A firewall url-import writes its result into a candidate configuration, so the action needs the name of a candidate. |
| `E-FW-70` | error | The firewall action needs the candidate configuration, and the engine could not reach one from where it was run. |
| `E-FW-71` | error | Refresh was asked of an alias that is not a URL alias, and only URL aliases can be refreshed. |
| `E-FW-72` | error | The firewall action needs an address and was given none, or the value given is not an address. |
| `E-FW-73` | error | The firewall action names an alias that does not exist in the running configuration. |
| `E-FW-74` | error | Dynamic entries were added to an alias that is not a host or network alias, and only those two kinds take them. |
| `E-FW-75` | error | The action names a built-in firewall list or set that does not exist, so there is nothing to act on. |
| `E-FW-76` | error | A value given as a port is neither a single port number nor a range of ports. |
| `E-FW-77` | error | A connection kill was given a filter it cannot match on, which would have ended every connection, so it was refused. |
| `E-FW-78` | error | A value given for the firewall action is not an IP address or a prefix. |
| `E-FW-79` | error | The protocol named in the request is not one the firewall knows, so it was refused. |
| `E-FW-80` | error | A firewall trace is already running, and a second would remove the first one's table, so wait until it has ended. |
| `E-FW-81` | error | A service already says its own protocols and ports, so proto and dport cannot be given alongside it. |
| `E-FW-82` | error | The packet simulation needs src and dst to be IP addresses, and one of them is not. |
| `E-FW-83` | error | The packet simulation was given a src and a dst of different address families, which cannot be one packet. |
| `E-FW-84` | error | The packet simulation was given both dst-service and src-service, and only one of them can be used at a time. |
| `E-FW-85` | error | The packet simulation needs proto, unless a service is given that says the protocol itself. |
| `E-FW-86` | error | A service in the simulation says its own protocols, so proto cannot be given together with it. |
| `E-FW-87` | error | A service in the simulation says its own ports, so give dport with src-service, or sport with dst-service. |
| `E-FW-88` | error | The packet simulation names a service that does not exist in the running configuration. |
| `E-FW-89` | error | The service named in the simulation has no protocol or port that a packet of the given address family could use. |
| `E-FW-90` | error | The connection tracking helper type named in the request is not one that exists. |
| `E-FW-91` | error | Module loading is sealed until the next boot, so the helper modules cannot be reloaded and the new parameters apply at the next boot. |
| `E-FW-92` | error | A dynamic alias entry can only be removed by the owner that added it, so this removal was refused. |
| `E-FW-93` | error | The address to remove from a dynamic alias has no entry there, so there is nothing to remove. |
| `E-FW-94` | error | A mangle rule in prerouting or output that stops later rules cannot carry both connection-limit and dst-limit, as the stop could skip one of them. |
| `E-FW-95` | error | A connection kill with reset is already running, and a second would remove the first one's rule, so try again in a few seconds. |
| `E-FW-96` | error | A match can never be true where the row compiles, so the row would never match, such as a state the pair's implicit rows always take first. |
| `E-FW-97` | error | A match is always true where the row compiles, so it says something the row doesn't do: leave it out. |
| `E-FW-98` | error | A read of the firewall's history or of the connection log for it has an argument that is not valid: a time must be RFC 3339, an address an address or a prefix, and newest a number from 1 to 100000. |
| `E-GRE-DUP` | error | Two GRE tunnels have the same local address, remote address and key, so the kernel could not tell their packets apart. |
| `E-GRE-V6` | error | This GRE setting only applies when the outer header is IPv4, and the tunnel's remote address is IPv6. |
| `E-GRE-V6LOCAL` | error | A GRE tunnel with an IPv6 remote-address must also have a local-address, as the kernel cannot choose one for it. |
| `E-GROUP-1` | error | A user group has the name of a built-in group, which cannot be redefined, so choose another name. |
| `E-GROUP-2` | error | A permission rule in a user group has a path prefix that does not match any configuration path on this box. |
| `E-GROUP-3` | error | A user group that still has members cannot be removed, so move its users to another group first. |
| `E-GROUP-4` | error | A group may have commit only with write access on at least one path, and rollback only together with commit. |
| `E-GROUP-5` | error | This commit would give a group or user more access than the person committing holds, which is not allowed. |
| `E-GUARD` | error | Safe mode refused the request: it is off, or it is held by another session, so the guarded commit step cannot proceed. |
| `E-HA-1` | error | High availability is enabled but incomplete: it needs a config-role, a sync interface with local-address and peer-address, and an enabled VRRP row. |
| `E-HA-20` | error | Two VRRP instances on the same interface use the same virtual-router-id for one address family. |
| `E-HA-21` | error | A VRRP instance mixes IPv4 and IPv6 addresses in virtual-address and virtual-address-extra, and one instance can carry only one family. |
| `E-HA-22` | error | An IPv6 VRRP instance must have a link-local address as its first virtual-address, and this one does not. |
| `E-HA-23` | error | A VRRP instance names the sync interface as its interface or track-interface, which is reserved for state sync. |
| `E-HA-24` | error | A VRRP track-interface names a PPP interface, which cannot be tracked by VRRP. |
| `E-HA-25` | error | A VRRP instance runs on a PPPoE, L2TP or WireGuard interface, which cannot carry VRRP. |
| `E-HA-26` | error | Unicast VRRP is set up wrongly: unicast-peer needs a unicast-source that is an address of the interface, and unicast-* fields need a unicast-peer. |
| `E-HA-27` | error | A VRRP instance names more than one sync-group, and an instance can belong to only one. |
| `E-HA-29` | error | vmac-xmit-base is set on a VRRP instance that does not have use-vmac enabled, so it would do nothing. |
| `E-HA-3` | error | An enabled client, tunnel or relay that cannot run on both boxes at once is not listed in active-only, so both boxes would run it. |
| `E-HA-4` | error | A DHCP server or router advertisement on an interface that has a virtual address is not listed in active-only, so both boxes would answer. |
| `E-HA-40` | error | The sync interface is a member of a firewall zone or carries a virtual address, and it must be a dedicated link. |
| `E-HA-41` | error | The sync interface is listed in a VRRP track-interface, which would let a sync fault trigger a failover. |
| `E-HA-42` | error | The sync addresses are wrong: local-address must be on the interface, peer-address in its subnet, both of one family and neither link-local. |
| `E-HA-43` | error | Connection sync over transport=tcp cannot be used with sync-mode ftfw or alarm, which need a datagram transport. |
| `E-HA-44` | error | disable-internal-cache needs notrack-replication mode and disable-external-cache needs ftfw mode, and this combination is not allowed. |
| `E-HA-45` | error | refresh-time and cache-timeout are needed with sync-mode=alarm and are not allowed without it. |
| `E-HA-46` | error | The ignore-address list of the sync settings contains a virtual address, which would stop connections to it being synced. |
| `E-HA-47` | error | Config sync is off while connection sync is on, and the peer's ruleset hash differs, so synced connections may be dropped on failover. |
| `E-HA-48` | error | transport=multicast needs a multicast-group of the same address family as the sync addresses, and it is missing or of the other family. |
| `E-HA-49` | error | The connection sync port and the config sync port are the same, and they must differ. |
| `E-HA-5` | error | A masquerade or source-nat rule would send traffic from this box's own address on an interface with a virtual address, which breaks on failover. |
| `E-HA-50` | error | This box is the config secondary, so a commit that changes the shared configuration is refused: make it on the primary. |
| `E-HA-51` | error | Commits are frozen while a paired update is running on this box or its peer, so wait until the update finishes. |
| `E-HA-52` | error | This box holds a newer schema than the primary's snapshot, so it discards local shared state and pulls a fresh snapshot from the primary. |
| `E-HA-54` | error | Flushing the caches empties both connection caches, so a failover now would lose every connection; give confirm=yes to do it anyway. |
| `E-HA-55` | error | The replicator is not running, either because high availability is off or because the core is still starting. |
| `E-HA-56` | error | Run update-pair on the active box, which updates the standby first, fails over to it and updates itself last. |
| `E-HA-57` | error | A high availability request was refused because of an argument or state it names, and the message says which one. |
| `E-HA-6` | error | An active-only entry names a row that does not exist, or a path that is not in the list of paths that can be active-only. |
| `E-HA-7` | error | An IPv6 router advertisement row on an interface with a VRRP instance must use that instance's first, link-local virtual-address as ra-src-address. |
| `E-HA-9` | error | A DHCP server hands out this box's own address as gateway or DNS server on an interface with a virtual address, which breaks on failover. |
| `E-HEALTH-1` | error | An alarm was acknowledged or unacknowledged that is not currently raised, so there is nothing to change. |
| `E-HEALTH-2` | error | A sensor override has a warn threshold that is not below its crit threshold, so the warning could never come first. |
| `E-HEALTH-3` | error | A support bundle can only be made by a user who can read every configuration path, and this user cannot. |
| `E-IF-LO` | error | The loopback interface lo belongs to the kernel and is not managed here, so no interface row may use that name. |
| `E-IF-LOOP` | error | Interfaces are stacked on one another in a loop, such as a VLAN on a bridge that is itself on that VLAN. |
| `E-IF-NAME` | error | The interface name is already used by another interface row, and names must be unique across all interface types. |
| `E-IF-REF` | error | An interface that another setting refers to would no longer exist after this change, so change the reference first or in the same commit. |
| `E-IF-RESERVED` | error | The name lo is the kernel's own loopback and is reserved, so an interface cannot be given it or take it from the kernel. |
| `E-IMMUTABLE` | error | This field can only be set when the row is added, so to change it remove the row and add it again. |
| `E-IMPORT` | error | The import text is not a configuration this box can read, because of its format, header, lines or contents. |
| `E-INTERNAL` | error | The system hit an unexpected internal fault, such as a response that could not be encoded, and the request failed. |
| `E-JOB-1` | error | Too many background jobs are running at once, so wait for one to end or cancel one. |
| `E-JOB-2` | error | There is no job with the given id, because it never existed or its record has expired. |
| `E-JOB-3` | error | The job is at a stage where it cannot be cancelled part way, so let it finish. |
| `E-JOB-4` | error | The job ended because it was cancelled, so its work was not completed. |
| `E-JOB-5` | error | The job is still running, so its result cannot be removed or read yet: cancel it first, or wait. |
| `E-KERNEL` | error | The setting asks for a kernel option that the kernel in this image does not have, so it cannot be honoured. |
| `E-KEY-1` | error | An RSA key is smaller than the minimum size the SSH service requires, so it would be refused at login. |
| `E-KEY-2` | error | verify-required only applies to a security key (an sk- key type), and this key is not one. |
| `E-KEY-3` | error | The allowed-from of an SSH key is outside the allowed-address of the user, so the key could never be used from there. |
| `E-KEY-4` | error | The same public key is also in a user's key list, and a root key must be different from every user's key. |
| `E-KEY-5` | error | A root key has an empty allowed-from, so it would be usable from nowhere; list the addresses it may log in from. |
| `E-L2TP-1` | error | The tunnel's underlay-interface is the tunnel itself, so its own packets would have to go through the tunnel. |
| `E-L2TP-2` | error | A source or underlay setting is of a different address family than connect-to, so the tunnel could not use it. |
| `E-L2TP-4` | error | The L2TP src-address is not an IPv4 or IPv6 address or an interface name (or interface@pool), so the tunnel socket cannot bind to it. |
| `E-LLDP-1` | error | Two LLDP rows are for the same interface, and an interface can have only one. |
| `E-LLDP-2` | error | An LLDP row is on an interface that is not an Ethernet port or a bond, and LLDP only runs on those. |
| `E-LLDP-3` | error | There are LLDP rows on both a bond and one of its member ports, and only one of them can run LLDP. |
| `E-LLDP-4` | error | advertise-mgmt-address holds an address that is not one of this box's addresses, or is link-local. |
| `E-LOG-1` | error | A logging action with target=remote has no remote address, so there is nowhere to send the log. |
| `E-LOG-10` | error | A log query argument is not valid: it must be a severity, an RFC 3339 time, a limit above 0 or an entry id. |
| `E-LOG-11` | error | A log read was refused (429) because its user already has their share of reads running and none finished in five seconds; try again soon. |
| `E-LOG-12` | error | A log read was refused (429) because logging searches its disk files one read at a time and another search held the turn for five seconds. |
| `E-LOG-13` | error | The action filter of a log read names an action that logging does not run, so name an action that exists. |
| `E-LOG-2` | error | queue-to-disk=yes is set with remote-protocol=udp, and UDP cannot queue to disk because it does not report delivery. |
| `E-LOG-3` | error | Two disk actions use the same disk-file-name, or one uses the other's name plus a rotation number, including the built-in disk action's log. |
| `E-LOG-4` | error | A logging rule names an action that does not exist, so its messages would go nowhere. |
| `E-LOG-5` | error | A logging action is being deleted while a rule still uses it, so remove or change that rule first. |
| `E-LOG-6` | error | The ca-certificate of a logging action names a certificate that is missing, disabled or not marked trusted. |
| `E-LOG-7` | error | The requested operation can only be done on one logging action at a time, and more than one was selected. |
| `E-LOG-8` | error | The limit of a log read must be a whole number, and the value given is not. |
| `E-LOG-9` | error | The log service (logd) is not answering because it is not running; the request can be tried again shortly. |
| `E-LOOKUP-1` | error | The name to look up is not a valid DNS name: a label is over 63 bytes, it is over 254 in all, or it has a space or control character. |
| `E-LOOKUP-2` | error | A DNS lookup over tls or https to a server given by address needs a tls-name when tls-verify=yes, so the certificate can be checked. |
| `E-LOOKUP-3` | error | A DNS lookup to a link-local server needs an interface, because a link-local address is only meaningful on one link. |
| `E-LOOKUP-4` | error | A DNS lookup was given both interface and table, and the table decides the path, so give only one of them. |
| `E-LOOKUP-5` | error | A https lookup with a url and no server was refused because the URL's host is this box's own address or cannot be checked; give server to say it is meant. |
| `E-MANAGED` | error | This field is managed by another part of the system, such as an addon or the platform, and cannot be changed by hand. |
| `E-MASTERKEY-1` | error | A master key request was refused because of an argument it names, and the message says which argument is wrong. |
| `E-MASTERKEY-2` | error | A master key request was refused because of the state of the key store, and the message says what state blocks it. |
| `E-MAXPUB` | error | An addon has already published as many rows as it is allowed, so it cannot publish another. |
| `E-MDNS-1` | error | An interface is listed in both from and to of one mDNS relay rule, so the relay would repeat to where it came from. |
| `E-MDNS-2` | error | A service type is not of the form _name._tcp or _name._udp with a name of 1 to 15 letters, digits and dashes. |
| `E-MDNS-3` | error | A from-address names an alias that does not exist or is not a host or network alias. |
| `E-MDNS-4` | error | An instance-name pattern is longer than 63 bytes, which is the most a DNS label can hold. |
| `E-MDNS-5` | error | An mDNS relay action was refused because of an argument it names, such as an invalid wait time. |
| `E-MDNS-6` | error | The mDNS relay rule named in the action is disabled, so it cannot be used until it is enabled. |
| `E-METHOD` | error | The HTTP method used is not supported on this path. |
| `E-METRICS-1` | error | The traffic history was asked for an object that is not an interface type; it is kept for interfaces only. |
| `E-METRICS-2` | error | The traffic history of an interface type was asked for by a user who may not read that type. |
| `E-METRICS-3` | error | The traffic history was asked for an interface the running configuration does not have under that type. |
| `E-METRICS-4` | error | The traffic history was asked for by a path or a range the core does not keep: the ranges are 1h, 24h, 7d and 30d. |
| `E-METRICS-5` | error | This core keeps no traffic history, so there is none to give. |
| `E-ND-1` | error | Two IPv6 router advertisement entries advertise on the same interface, and each interface can have only one. |
| `E-ND-2` | error | ra-interval is not in the form min-max in seconds, such as 198-600, or its bounds are not allowed. |
| `E-ND-3` | error | ra-lifetime must be 0, or at least the maximum ra-interval, and at most 9000 seconds. |
| `E-ND-4` | error | IPv6 needs an MTU of at least 1280, so the advertised mtu is too small. |
| `E-ND-5` | error | A route to advertise names an /ipv6/pool that does not exist. |
| `E-ND-6` | error | The dns setting names an /ipv6/pool that does not exist, or an interface with more than one global address and no way to pick one. |
| `E-ND-7` | error | pref64 must be an IPv6 prefix of length 32, 40, 48, 56, 64 or 96. |
| `E-ND-8` | error | The captive portal API setting must be an https:// URL. |
| `E-ND-9` | error | ra-src-address must be a non-empty list of link-local addresses, because hosts drop an advertisement from any other kind. |
| `E-NDP-1` | error | A prefix to advertise needs exactly one of prefix or from-pool, and this has neither or both. |
| `E-NDP-2` | error | preferred-lifetime is above valid-lifetime, and a prefix cannot be preferred for longer than it is valid. |
| `E-NDP-3` | error | The same prefix is already advertised on this interface, so it cannot be listed twice. |
| `E-NDP-4` | error | from-pool names an /ipv6/pool that does not exist, or subnet-id is set without a from-pool to pick a piece of. |
| `E-NDP-5` | error | An advertised prefix must be an IPv6 prefix, and this one is not. |
| `E-NEIGH-DUP` | error | This interface already has a static neighbour entry for this address, so a second cannot be added. |
| `E-NEIGH-MAC` | error | A neighbour entry needs a MAC address, unless it is published or managed, or the device has no ARP. |
| `E-NEIGH-MANAGED` | error | A managed neighbour entry is resolved by the kernel, so it takes no MAC address and cannot be a proxy entry. |
| `E-NET-1` | error | The network action needs a table, route or row to act on and was given none. |
| `E-NET-2` | error | The network action names an interface that does not exist. |
| `E-NET-3` | error | Pairing only applies to a USB tether row, and the row given is of another kind. |
| `E-NET-4` | error | The action cannot run yet because something it needs is not there, such as a plugged-in device, a tunnel key or a running check. |
| `E-NET-5` | error | The action cannot be done on this device, for example it is not an iPhone to pair, or a port has no permanent address or cannot blink. |
| `E-NET-6` | error | This is a static entry that belongs to the configuration, so change the configuration instead of removing it here. |
| `E-NET-7` | error | The destination or source given for the route query must be an IP address, and it is not. |
| `E-NET-8` | error | The interface named is not a member of this bond, so the action cannot be done on it. |
| `E-NH-FAMILY` | error | A nexthop's address family has to be the same as its gateway's. |
| `E-NH-FDB` | error | The kernel takes an fdb nexthop with a gateway and nothing else, so other fields cannot be set on it. |
| `E-NH-GROUP` | error | A group-only setting such as the weight list is used on a nexthop that is not a group and has no members. |
| `E-NH-GW` | error | A nexthop gateway cannot be an IPv4-mapped IPv6 address, so give a plain IPv4 or IPv6 address. |
| `E-NH-ID` | error | Another nexthop already has this nexthop-id, and each must be unique (auto takes the next free number from 1000). |
| `E-NH-KIND` | error | A nexthop group takes nothing but its members, so it cannot also have a gateway, interface or blackhole. |
| `E-NH-MEMBER` | error | A nexthop group lists the same member more than once, and the kernel takes a member only once in a group. |
| `E-NH-ONLINK` | error | The setting onlink needs both a gateway and an interface, and one of them is missing. |
| `E-NH-WEIGHT` | error | A weight list needs exactly one value for each member of the group. |
| `E-NOT-YET` | error | This feature is not built yet, such as VRFs (only main can be named) or an arp or BFD route check, so it would do nothing. |
| `E-NOTIFY-1` | error | The to or from setting is not a valid email address. |
| `E-NOTIFY-2` | error | The src-address is of a different address family than the mail server's address, so it could not connect from it. |
| `E-NOTIFY-3` | error | The sources list includes a source that no alarm comes from, so it would never match. |
| `E-NOTIFY-4` | error | The test notification names a destination that is not enabled in the running configuration. |
| `E-NOTIFY-5` | error | A test notification was asked for but no destination is enabled in the running configuration to send it to. |
| `E-NTP-1` | error | The time daemon's own check rejected the configuration generated from these settings, so it was not applied. |
| `E-NTP-10` | error | A time source has both nts and a symmetric key, and only one kind of authentication can be used. |
| `E-NTP-11` | error | key-id and key must be set together on a time source, and only one of them is. |
| `E-NTP-12` | error | Two time sources use the same key-id with a different key type or secret, so the id is ambiguous. |
| `E-NTP-13` | error | An AES key for a time source is the wrong length for its type. |
| `E-NTP-2` | error | The setting minpoll is above maxpoll on a time source, so the polling range is empty. |
| `E-NTP-3` | error | The setting maxsources is set on a time source that is not a pool, and only pools use it. |
| `E-NTP-4` | error | The NTP server has two listen-address values of the same family, and each family allows only one. |
| `E-NTP-5` | error | The certificate the NTS server names is disabled or has no private key, so NTS key exchange cannot be served. |
| `E-NTP-6` | error | The source-address setting has two addresses of the same family, and each family allows only one. |
| `E-NTP-7` | error | A time source's family setting is not the family of its literal address. |
| `E-NTP-8` | error | A time source with nts has a family set, which is not allowed with nts. |
| `E-NTP-9` | error | The time daemon is not running, so there is no source to step the clock to. |
| `E-OFFLOAD-NEEDS` | error | An offload is set to yes while another one it needs is set to no, which the kernel would silently undo. |
| `E-OSPF-AREA` | error | An OSPF area setting does not fit its type, for example the backbone is a stub or NSSA, or a stub-only or NSSA-only option is on the wrong type. |
| `E-OSPF-AREA-DUP` | error | Another area of this OSPF instance already has this area-id, and each must be unique. |
| `E-OSPF-AUTH` | error | OSPF authentication is set up wrongly, such as auth without an auth-key, a key with auth=none, a duplicate key-id or key times out of order. |
| `E-OSPF-DUP` | error | Another OSPF instance has the same version, address family, routing table and instance id, so the two would clash. |
| `E-OSPF-FAMILY` | error | The OSPF version and address family do not fit: OSPFv2 is IPv4 only, so use version 3 for IPv6 or for IPv4 with rfc5838. |
| `E-OSPF-IF` | error | An OSPF interface row names interfaces or is a virtual link, but not both, and must include at least one interface pattern. |
| `E-OSPF-INSTANCE-ID` | error | With rfc5838, OSPFv3's instance-id must be 0 to 31 for IPv6 and 64 to 95 for IPv4. |
| `E-OSPF-NEIGHBORS` | error | This OSPF network type needs a neighbors list, or its neighbors are not valid addresses or mix link-local and global ones. |
| `E-OSPF-NO-AREA` | error | An OSPF instance has no area, and the routing daemon refuses one, so add an /routing/ospf/area for it. |
| `E-OSPF-TABLE` | error | The routing-table chosen for OSPF is one that Flintwall keeps for itself, so use another table. |
| `E-OSPF-TIMERS` | error | The OSPF dead-interval has to be above the hello-interval, or neighbours would be declared dead between hellos. |
| `E-OSPF-V2-ONLY` | error | This OSPF interface setting, such as real-broadcast, only exists in OSPFv2, and the instance runs OSPFv3. |
| `E-OSPF-V3` | error | This OSPF interface setting does not fit OSPFv3: it runs per link and takes no networks, only HMAC authentication, and a v3-only option needs v3. |
| `E-OSPF-VLINK` | error | A virtual link is set up wrongly: it must be in the backbone area and cross a non-backbone transit area, and OSPFv3 carrying IPv4 has none. |
| `E-OWNER` | error | Only the addon or subsystem that owns managed state can write it, so this write by someone else was refused. |
| `E-PAGE-1` | error | A paging parameter such as limit, offset or cursor is not valid. |
| `E-PASSPHRASE` | error | A backup is sealed under a passphrase, which must be at least 12 bytes, or the passphrase given for opening it is wrong. |
| `E-PATH` | error | There is no such configuration or API path on this box. |
| `E-PERM` | error | This user does not have the permission needed to read or change what the request names. |
| `E-PERSONAL` | error | A personal object is the user's own and is written at once, so it takes no candidate and cannot be staged. |
| `E-PLACE` | error | The row placement is invalid: give before or after, not both, and name a row that exists. |
| `E-POOL-1` | error | A pool's prefix must be an IPv6 prefix, and its prefix-length cannot be shorter than that prefix. |
| `E-POOL-2` | error | The pool's prefix overlaps another pool's, so addresses from the two could clash. |
| `E-POOL-3` | error | A subnet-id on an address is used by two addresses, or is outside the pool's /length, so the pool cannot give out that piece. |
| `E-POOL-4` | error | A DHCPv6 client feeds this pool, so it cannot also have a prefix of its own, and only one client can feed it. |
| `E-POOL-5` | error | generate-ula fills a candidate's prefix, so it needs a candidate and the pool to fill. |
| `E-PORT-1` | error | Two enabled services bind the same port and protocol on overlapping addresses, so one of them could not start. |
| `E-PORT-BACKUP` | error | A bridge port's backup-port is itself or is not a port of the same bridge. |
| `E-PORT-BRIDGE` | error | A bridge cannot be a port of another bridge. |
| `E-PORT-FWDMASK` | error | The group-fwd-mask has bit 1 set, but the kernel will not forward pause frames, so that bit is not allowed. |
| `E-PORT-LO` | error | A loopback device cannot be a bridge port. |
| `E-PORT-MAB` | error | The setting mab (MAC authentication bypass) needs both locked and learn turned on for the port. |
| `E-PORT-MASTER` | error | The interface is already a member of a bond, so it cannot also be a bridge port. |
| `E-PORT-PRIO` | error | A bridge port's priority must be a multiple of 16. |
| `E-PORT-TYPE` | error | A bridge port has to be an Ethernet-type interface with a MAC address, and this one is not. |
| `E-PPP-1` | error | A PPP session setting does not fit the address families in use, such as use-ipv4 and use-ipv6 both no, or an IPv4 option with use-ipv4 off. |
| `E-PPP-10` | error | A PPP MTU needs a parent MTU at least 8 bytes larger, so a PPP MTU of 1500 needs a parent of 1508. |
| `E-PPP-11` | error | The PPP action needs a client to act on, and none was named. |
| `E-PPP-12` | error | A PPP client action was refused because the interface has no Ethernet address to send PPPoE discovery on, or the client is not running because it is disabled or its commit has not applied. |
| `E-PPP-2` | error | A PPPoE client sets a multilink option (short sequence numbers or an endpoint discriminator) without mrru, which multilink needs; set mrru or clear the option. |
| `E-PPP-3` | error | A PPPoE client sets a VLAN priority but its parent interface is not a VLAN, or the parent's egress-qos-map does not map that priority to the matching PCP. |
| `E-PPP-5` | error | A PPP client's name is already used by another interface or by another PPPoE or L2TP client, so each client needs a name of its own. |
| `E-PPP-6` | error | A PPP client sets only one of lcp-echo-interval and lcp-echo-failure; set both, or neither so that keepalive-timeout decides. |
| `E-PPP-7` | error | A PPP client's allow list is empty; it must name at least one authentication method. |
| `E-PPP-8` | error | A PPP client names a routing table (its table or its underlay-table) that has no row in /routing/table. |
| `E-PPP-9` | error | A PPPoE client's parent interface is not in the configuration, so there is no link to run the session over. |
| `E-PREFIX-LIST-ALIAS` | error | A prefix list's alias settings are invalid: a length range is not valid for its address family or does not fit the alias entries, or the alias is not of type network, url-import or url-refresh. |
| `E-QOS-01` | error | Two shapers share one interface and direction, or two HTB roots share one interface and direction, and only one may own it. |
| `E-QOS-02` | error | A shaper sets overhead-scheme=raw, which compensates nothing, together with an overhead or ether-vlan value that contradicts it. |
| `E-QOS-03` | error | A shaper's atm setting conflicts with its overhead-scheme, because that scheme fixes atm to one value (for example pppoe-ptm with atm=atm). |
| `E-QOS-04` | error | A queue interface row names an IFB device that the core manages for another row's ingress shaping. |
| `E-QOS-05` | error | A shaper's ifb-name is already the IFB of another shaper or already names another interface, so it cannot be used. |
| `E-QOS-06` | error | A /queue/interface row is on an interface whose egress already has a shaper or an HTB root, which owns the root qdisc. |
| `E-QOS-07` | error | A queue setting belongs to a different qdisc type than the one chosen, such as fq-maxrate with type=fq_codel, or a limit on a type that takes none. |
| `E-QOS-11` | error | An HTB class sets ceil below its rate, but a class cannot be capped lower than its guaranteed rate. |
| `E-QOS-12` | error | A shaper and an HTB root are both set on one interface and direction, and both want the root qdisc, so only one may. |
| `E-QOS-13` | error | An HTB row's parent is wrong: following parent loops back, it names no row of /queue/htb, or there are several roots and it does not say which. |
| `E-QOS-14` | error | A shaper sets attach-to-lower on an interface that is not a PPPoE or VLAN interface in the configuration, so there is no lower device to attach to. |
| `E-QOS-15` | error | A shaper's rate-by-check names a check that is not in /routing/check. |
| `E-QOS-16` | error | A queue list or size is the wrong shape: fq-priomap needs 16 entries, fq-weights needs 3, and fq-buckets and sfq-divisor must be powers of 2. |
| `E-QOS-17` | error | A queue interface row sets tx-queue-len to a different value than the interface's own row does, so the two disagree. |
| `E-QOS-18` | error | An HTB root has no interface, so there is nothing for it to shape. |
| `E-QOS-19` | error | An HTB class has no rate or no parent; a class needs both a rate and a parent (another class's name, or root). |
| `E-QOS-20` | error | An HTB root's default-class names a class that does not exist under that root. |
| `E-QOS-21` | error | An HTB setting is on the wrong kind of row: a class-only setting on a root, a root-only setting on a class, or a leaf-only setting on a class that has classes under it. |
| `E-QOS-22` | error | A cake setting is on a leaf whose leaf-qdisc is not cake, so nothing would read it. |
| `E-QOS-23` | error | A shaper's rate-by-check entry is not a check name, an equals sign and a rate from 1 kbit to 1 Tbit, such as wan1=10M. |
| `E-QOS-24` | error | An HTB class's burst or cburst is more than 270 seconds' worth of its rate or ceil, which is the most HTB can keep; the message names the limit in bytes. |
| `E-QOS-25` | error | A queue action was given a name that is an action on one row, but the call did not select a row to act on. |
| `E-QOS-26` | error | A queue action was refused because the row is not carried out: it is disabled or the configuration refuses it. |
| `E-QUERY` | error | An argument of a query is not valid, and the message says which argument and why. |
| `E-QUIET` | error | The box refused the request for now and says why; try again later. |
| `E-RA-1` | error | A router advertisement action was refused because radvd is not running, so nothing is being advertised. |
| `E-RA-2` | error | The remove-now action needs a prefix row to be selected, and none was given. |
| `E-RA-3` | error | The remove-now action was refused because the chosen prefix is not deprecating, so there is no remaining lifetime to cut short. |
| `E-RATE` | error | A call was refused for going over a rate limit, such as an addon's call, log or write rate, or another password check already running; try again in a moment. |
| `E-READONLY` | error | A write was sent to a read-only view; write to the type's own path instead. |
| `E-REBASE` | error | A candidate rebase was given a resolve value other than ours or theirs. |
| `E-REBOOT-1` | error | A reboot was refused while a timed commit confirmation is pending, because the reboot would revert that commit; confirm or cancel it first, or use force. |
| `E-REBOOT-2` | error | A reboot was refused because an update trial is running, and the message says what the trial is waiting for. |
| `E-REBOOT-3` | error | A reboot or power action was refused because this box has no way to carry it out as configured. |
| `E-REF` | error | A row refers to a zone or another row that does not exist, such as a NAT rule naming an unknown zone. |
| `E-REFERENCED` | error | A row cannot be removed because other rows still refer to it; the message lists them. |
| `E-RELAY-1` | error | A DHCP relay is already relaying this interface, so each interface may be relayed by only one relay row. |
| `E-RELAY-2` | error | A DHCPv6 relay has no upstream-interface, which it needs to know where to send. |
| `E-RELAY-3` | error | A DHCP relay's servers include its own link address, so it would relay to itself. |
| `E-RELAY-4` | error | A DHCPv6 relay with link-address :: has no interface-id, so the server cannot tell which link a request came from. |
| `E-RELAY-5` | error | A DHCPv6 relay's upstream-interface is the clients' own interface, which would loop requests back to them. |
| `E-RELAY-6` | error | A DHCP relay's servers include an address that is not unicast. |
| `E-RELAY-7` | error | A DHCPv6 relay's delegation-min-length is longer than its delegation-max-length, so no delegation could have a route. |
| `E-REQUIRED` | error | A required value was not given, such as the rollback target, a group's path or permission, or a user's password. |
| `E-RET-MAX` | error | More interfaces have a default route than the return path can pin, so some replies could leave by the wrong interface. |
| `E-REV` | error | A revision argument is not a valid revision number, or no such revision exists in the history. |
| `E-REVISION` | error | An if-revision value is not a number, or the record is no longer at the revision given. |
| `E-ROA-LENGTH` | error | A static RPKI ROA's max-length is outside the range from its prefix length to its address family's width. |
| `E-ROLLBACK-SESSION` | error | A rollback was refused because it would undo changes made by another session. |
| `E-ROUTE-CHECK` | error | A route's check-gateway is set on a route whose gateway is only an interface or that has no gateway, so there is no address to test. |
| `E-ROUTE-DUP` | error | Another route has the same table, destination, distance and type (or gateway), so this one would be a duplicate. |
| `E-ROUTE-GW` | error | A route's gateway is wrong for its type: a route type that takes none has one, a unicast route has neither a gateway nor a nexthop-group, or the gateway is IPv4-mapped. |
| `E-ROUTE-MAPPED` | error | A route's destination is an IPv4-mapped IPv6 prefix, which cannot be routed. |
| `E-ROUTE-MERGE` | error | Another route has the same table, destination and distance but differs in type or in how it sends, and the kernel keeps only one of them. |
| `E-ROUTE-MULTIPATH` | error | An IPv6 multipath route has a gateway that is only an interface; IPv6 can multipath only between gateways that have addresses. |
| `E-ROUTE-NH` | error | A route that uses a nexthop-group also sets a gateway, onlink or another setting that the nexthop supplies, or has a type that takes no nexthop. |
| `E-ROUTE-ONLINK` | error | A route sets onlink, but its gateway is only an interface, or has no interface to mark the address on-link. |
| `E-ROUTE-REALM` | error | A route's realm is not a valid number from 0 to 65535. |
| `E-ROUTE-SRC` | error | A route's pref-src is invalid: an interface at pool on an IPv4 route, a pool that does not give exactly one address, or a family that differs from dst-address. |
| `E-ROUTE-TOS` | error | A route's tos is not a DS field with the two ECN bits clear, such as 16, which is all the kernel accepts. |
| `E-ROUTE-WEIGHT` | error | A route's weight list does not have one value per gateway. |
| `E-ROW` | error | The row named in the request does not exist. |
| `E-RPKI-AUTH` | error | An RPKI cache sets authentication=md5 without a password. |
| `E-RPKI-VERSION` | error | An RPKI cache's min-version is above its max-version, so no protocol version could be used. |
| `E-RULE-DSCP` | error | A routing rule sets both dscp and tos, which are the same field, or a dscp or mask outside 0 to 63. |
| `E-RULE-FAMILY` | error | A routing rule's addresses and family disagree: src-address and dst-address are of different families, or the family is both with an address set. |
| `E-RULE-FLOWLABEL` | error | A routing rule's flow-label is used on a non-IPv6 rule or is outside the 20-bit range, 0 to 0xfffff. |
| `E-RULE-GOTO` | error | A routing rule's goto is used wrongly: it needs action lookup with no table, and must jump to a later rule because the kernel refuses a jump back. |
| `E-RULE-MARK` | error | A routing rule's marks conflict: routing-mark and fwmark are both set, fwmask is set without fwmark, or fwmark uses the bits reserved for named routing marks. |
| `E-RULE-PORT` | error | A routing rule's port is outside 0 to 65535, the range is not lowest first, or the protocol has no ports. |
| `E-RULE-REALM` | error | A routing rule's realm is outside 0 to 65535, or is set on an IPv6 rule, since realms are IPv4 only. |
| `E-RULE-SERVICE` | error | A routing rule uses dst-service or src-service together with a port or protocol setting, or names a service with ICMP types, which a routing rule cannot match. |
| `E-RULE-SUPPRESS` | error | A routing rule's suppression would be unsafe: the terminal route is a /0 so the lookup could miss, or suppress-prefixlength is used on an IPv4 rule beyond 32. |
| `E-RULE-TABLE` | error | A routing rule's action and table disagree: it needs a table, the action ends the search and takes none, or a built-in table is used as a fail-closed table. |
| `E-RULE-TOS` | error | A routing rule's tos has the two lowest ECN bits set, or on IPv4 is outside the 0x04 to 0x1c bits the kernel accepts. |
| `E-RULE-UID` | error | A routing rule's uid-range is outside 0 to 4294967294 or does not go lowest first. |
| `E-SECOND-FACTOR` | error | A second authentication factor is needed to go on, and none or a wrong one was given. |
| `E-SECRET` | error | A field refers to a secret that is not in the store, so its value needs entering again. |
| `E-SECRET-1` | error | A stored secret can be reused only by the field it was written for; give the value itself or name a /system/secret. |
| `E-SECRET-2` | error | A field names a secret that does not exist or has no value yet, or a secret still used by fields is being removed. |
| `E-SECRET-3` | error | A secret is used by a field outside its usable-by list, or its usable-by list is empty. |
| `E-SECRET-4` | error | The named secret cannot be read now, for example because the master key is locked or the file is damaged, so it cannot be used or checked. |
| `E-SECRET-5` | error | A named secret's value fails the referring field's own check, such as a WireGuard key of the wrong length. |
| `E-SECRET-6` | error | A hashed field such as a password was given a secret name, but a hashed field takes the value itself. |
| `E-SECRET-7` | error | A secret's value holds characters the routing daemon's configuration cannot carry, such as a double quote, control character or line break. |
| `E-SESSION` | error | The session in the request does not exist for this user. |
| `E-SET-FRAG` | error | The setting frag-high-thresh is below the kernel's low threshold of 3145728 bytes, which the kernel would refuse at commit. |
| `E-SET-GC` | error | The settings neighbor-gc-thresh1, thresh2 and thresh3 are not in ascending order. |
| `E-SET-PORTS` | error | The setting local-port-range does not list the lowest port first. |
| `E-SET-RACHECK` | error | An interface uses ra-default-check together with accept-ra-defrtr, or is a PPP session whose IPv6 default has its own check, so the check cannot control the default route. |
| `E-SET-RAMTU` | error | The setting mtu is set together with accept-ra-mtu=yes; the first pins the IPv6 MTU and the second lets advertisements set it, so choose one. |
| `E-SET-ROUTED` | error | A routed-prefix is a /0 that covers every address, or overlaps another enabled interface's routed-prefix; a source address can leave by one interface only. |
| `E-SETTINGS-1` | error | The setting smt=no was set on a daemon with no fw-platform, which cannot put nosmt on the kernel command line, so it would never take effect. |
| `E-SETTINGS-2` | error | A system setting that takes a duration is outside its allowed range. |
| `E-SETTINGS-3` | error | The setting history-retention is not a valid commit count (100 to 1000000) or duration (1d to 3650d). |
| `E-SHELL` | error | The shell relay failed because this connection cannot carry a terminal, or the start of the shell could not be put on the audit record. |
| `E-SINGLETON` | error | The object has only one row, so it cannot be added to or removed; change it with set. |
| `E-SNAP-1` | error | A snapshot name is not allowed: it contains @ or /, starts with fw-, update- or pre-, or is over 64 characters. |
| `E-SNAP-10` | error | A snapshot name is not one of the listed snapshots in dataset@snapshot form. |
| `E-SNAP-2` | error | A snapshot cannot be removed because it belongs to a boot environment, is held, or has clones that depend on it. |
| `E-SNAP-3` | error | A snapshot restore was refused: the dataset is not restorable, newer snapshots exist and ack=destroy-newer was not given, or it was taken under a different version. |
| `E-SNAP-4` | error | A configuration restore was refused because the snapshot's configuration cannot be read or was written by a newer schema. |
| `E-SNAP-5` | error | A configuration restore needs a secret whose value is gone from both the store and the snapshot's store. |
| `E-SNAP-6` | error | A snapshot request was refused because the named snapshot does not exist; the message says which argument. |
| `E-SNAP-7` | error | Restoring an addon or container dataset needs its host to stop and start it, and this daemon has none. |
| `E-SNAP-8` | error | The snapshot's boot environment is not mounted, so its snapshots cannot be read; only the running boot environment's configuration can be restored. |
| `E-SNAP-9` | error | A snapshot dataset is not config, state, log, metrics, addon with a name or container with a name, or the named container has no datasets. |
| `E-SNMP-1` | error | The SNMP agent is enabled with no listen-address, and it is never on every address by default. |
| `E-SNMP-11` | error | A trap target's src-address is of the other family from its address, or is not one of the box's addresses in /ip/address. |
| `E-SNMP-12` | error | The setting engine-id-type is set to something other than generated while engine-id is also set, so there is nothing to build; clear one of them. |
| `E-SNMP-13` | error | The setting engine-id-interface is set with engine-id-type=generated or with engine-id, but it is only for an engine id snmpd builds from a MAC address. |
| `E-SNMP-14` | error | An SNMP user action was refused because snmpd is not running. |
| `E-SNMP-2` | error | The SNMP agent is enabled but no /system/snmp/user is enabled, so nothing could query it. |
| `E-SNMP-3` | error | The SNMP agent is enabled but no zone lists snmp in its management, so nothing could reach it. |
| `E-SNMP-4` | error | An SNMP user's community does not match its version: v2c needs a community and v3 must not have one. |
| `E-SNMP-5` | error | An SNMP password or community is under 8 characters or holds whitespace, a control character, a quote, a backslash or a hash sign. |
| `E-SNMP-6` | error | An SNMP v3 user is missing a password: security=priv needs an encryption password, and any level above noauth needs an authentication password. |
| `E-SNMP-7` | error | An SNMP user has no allowed-from; name at least one source, or 0.0.0.0/0 or ::/0 for any. |
| `E-SNMP-8` | error | An SNMP trap target names a user that does not exist or is disabled. |
| `E-SNMP-9` | error | An SNMP listen-address is not an address with an optional port, or an interface with no address in /ip/address to listen on. |
| `E-SOURCE-1` | error | A web session was used from an address other than the one it was created for. |
| `E-SSH-1` | error | The SSH service has password-auth=no and pubkey-auth=no, so nobody could log in. |
| `E-SSH-2` | error | The setting per-source-netblock-size is outside 1 to 32 bits for IPv4 or 1 to 128 for IPv6. |
| `E-SSH-3` | error | A key revocation list is given along with other revoked-keys items, but it must be the only item. |
| `E-SSH-4` | error | The setting host-certificate certifies a host key whose type is not in host-key-types. |
| `E-SSH-5` | error | The SSH service has password-auth=no but no enabled administrator has a key or a CA, so only the console could log in. |
| `E-SSH-6` | error | The SSH settings allowed-from, password-auth-from and per-source-penalty-exempt name an alias that does not exist. |
| `E-SSH-7` | error | A change to the SSH service could not be applied because there is no way to reload sshd. |
| `E-STREAM` | error | The event stream could not start because this connection cannot carry a relay. |
| `E-STREAM-2` | error | No run of this session has the name an interrupt gave: it has ended, or it was started by another session. |
| `E-STREAM-3` | error | A streamed run's name is not 16 to 64 letters, digits, - or _, or a run of this session already has it. |
| `E-SYSTEM-COMMIT` | error | A commit made by the system rather than by a person did not apply; the message gives its status and problems. |
| `E-TABLE-BUILTIN` | error | A routing table is named like a built-in table, which already shows in the kernel view. |
| `E-TABLE-FIB` | error | A routing table has fib=no but a rule uses it, so nothing could be forwarded by it. |
| `E-TABLE-ID` | error | A routing table's table-id is reserved (253 to 255 are default, main and local) or another table already has that number. |
| `E-TABLE-MANAGED` | error | A routing table's name starts with a prefix kept for the tables Flintwall manages itself. |
| `E-TABLE-TERMINAL` | error | A rule that looks up only in this table would fall through, because the table has no terminal route for its family. |
| `E-TERM-1` | error | A terminal was requested without a WebSocket upgrade, or by a user not allowed a terminal. |
| `E-TERM-2` | error | Safe mode belongs to the web UI and cannot be used from a terminal. |
| `E-TERM-3` | error | This session already has the most terminals it may have open; close one first. |
| `E-TETHER-NCM` | error | A USB tether row sets an NCM option but its protocol never matches an NCM device, or ncm-tx-timer is not 0 or 5 microseconds and up. |
| `E-TOKEN-1` | error | An API token's user is not a Flintwall user of this box. |
| `E-TOKEN-10` | error | An API token is over the API service's token-request-rate, so the request was refused with 429; wait the seconds Retry-After gives and try again. |
| `E-TOKEN-2` | error | An API token's scope includes a rule beyond what the user's group allows, and a token is never narrowed silently. |
| `E-TOKEN-3` | error | An API token's allowed-from is empty or outside the user's allowed-address, so the token could be used from where its user cannot log in. |
| `E-TOKEN-4` | error | An API token's permissions include one that the user's group does not hold. |
| `E-TOKEN-5` | error | An API token's permissions include shell or dns-raw, which are never allowed on a token so that a leaked token is not root on the box. |
| `E-TOKEN-6` | error | An API token's user belongs to a group that does not allow the api channel, so the token could never be used. |
| `E-TOKEN-8` | error | An API token row has an id but no secret, as after a restore from a plain export; restore from show-secrets or a backup with secrets to keep its secret, or set secret=auto, or remove it. |
| `E-TOKEN-9` | error | Rotating or revoking an API token could not write the retired set, so the old secret still works. |
| `E-TOOL-1` | error | Two tool options that exclude each other were given together, such as src-address and interface for iperf3, or arp-ping and nd-ping. |
| `E-TOOL-10` | error | A bandwidth server could not work out which zones the port would be open to because the running configuration is unavailable; give zone, in-interface or source. |
| `E-TOOL-2` | error | A tool option was given for a protocol it does not apply to, such as mss or window on UDP, or url without protocol https. |
| `E-TOOL-3` | error | A capture's duration is outside 1 second to 1 hour, or its size-limit or filter value is invalid. |
| `E-TOOL-4` | error | A tool's host or URL cannot be resolved, or has no address of the requested IP family. |
| `E-TOOL-5` | error | A tool was given a service name that does not exist, or a port that something else on the box already uses. |
| `E-TOOL-6` | error | A tool's program is not installed on this box. |
| `E-TOOL-7` | error | A tool run was refused because a limit was reached: one bandwidth server at a time, four table probes, or the most tool runs allowed; wait for one to finish. |
| `E-TOOL-8` | error | A tool run could last longer than an unwatched run may, which is an hour at most; lower tries, interval, timeout or count, or give a count. |
| `E-TOOL-9` | error | A bandwidth server was refused because the chosen service has no protocol or port, or the zone is disabled or has no interfaces. |
| `E-TRAFFIC-1` | error | A traffic run names an interface that does not exist. |
| `E-TRAFFIC-2` | error | A traffic run's address filters cannot match any packet, because they mix families or contradict the family. |
| `E-TRAFFIC-3` | error | A traffic run was refused because the user already has one running, or the box already has two, since each costs CPU on a busy interface. |
| `E-TRAFFIC-4` | error | A traffic run was refused because there is no capture user or helper, so it cannot run with less than the core's rights. |
| `E-TRIG-1` | error | A trigger action needs a trigger to be named, and none was given. |
| `E-TRIG-2` | error | A trigger action was refused because the trigger engine is not running yet. |
| `E-TRIG-3` | error | A trigger action names a trigger that is not loaded. |
| `E-TRIG-4` | error | A trigger action names a one-shot action that the trigger does not have. |
| `E-TRIG-CYCLE` | error | A trigger's actions and conditions form a cycle, so it could keep setting itself off. |
| `E-TRIG-EMPTY` | error | A trigger has no condition or no action; it needs at least one of each. |
| `E-TRIG-HTTP` | error | A trigger action uses an http:// URL without allow-http=yes, which would send the body and any token unencrypted. |
| `E-TRIG-MATCH` | error | A trigger condition's match is inconsistent: it needs state or above, state cannot be mixed with above or below, and clear-above needs above. |
| `E-TRIG-OBJECT` | error | A trigger action's enable or disable object is not one of the paths a trigger may hold. |
| `E-TRIG-OPPOSED` | error | Two triggers hold the same object in opposite states, so they would fight over it. |
| `E-TRIG-ROUTE` | error | A trigger condition's dst-address and via-interface are used on something other than /ip/route or /ipv6/route, or a route condition lacks them or names a destination of the other family. |
| `E-TRIG-WATCH` | error | A trigger condition watches an object or field that does not exist or cannot be watched. |
| `E-TRIG-WHEN` | error | A trigger action's when is wrong for its kind: enable and disable are while-active, and every other action is on-activate or on-clear. |
| `E-TUN-DF` | error | A tunnel's dont-fragment or ignore-df setting conflicts: the kernel refuses dont-fragment off with a fixed ttl, and ignore-df with path MTU discovery on. |
| `E-TUN-FAMILY` | error | A GRE tunnel's local and remote addresses are of different families. |
| `E-TUN-LOOP` | error | A route through a tunnel covers the tunnel's far end and nothing more specific sends it another way, so the tunnel's own packets would go back into it. |
| `E-TYPE` | error | A value is not of the type the field needs, such as a duration for a confirm timeout or one of a fixed list of words. |
| `E-UISTATE-1` | error | The web UI state is larger than the most it may hold. |
| `E-UNIQUE` | error | A value that must be unique is already used by another row. |
| `E-UNKNOWN` | error | The request names a key, object or field that does not exist. |
| `E-UPDATE-1` | error | An update action was refused because this daemon has no fw-update, so it cannot do this. |
| `E-UPDATE-10` | error | An update action names a boot environment that does not exist. |
| `E-UPDATE-11` | error | A boot environment cannot be removed or reused because it is the running or the default one. |
| `E-UPDATE-12` | error | An update self-test or accept was given a wrong confirm: self-test reboots the box and needs confirm=yes, and accept takes only a driver. |
| `E-UPDATE-13` | error | An update action's name is not a staged file's name, or the file is not staged. |
| `E-UPDATE-14` | error | An update download's version is not a valid version such as 1.1.0. |
| `E-UPDATE-15` | error | An update check or download was refused because the channel is none; set it to testing or stable, or stage a file and use file=. |
| `E-UPDATE-2` | error | An update file argument is not a valid staged file name, such as one ending in .fwi, or the staged index with its signature. |
| `E-UPDATE-3` | error | An update ack argument is not a list of known acknowledgement names such as no-watchdog, or has more than 16. |
| `E-UPDATE-4` | error | An update file argument names a file that is not staged or is not a regular file. |
| `E-UPDATE-5` | error | An update name argument uses characters other than letters, digits, dots, hyphen and underscore. |
| `E-UPDATE-6` | error | An update id argument is not a key id of 16 hex digits. |
| `E-UPDATE-7` | error | An update at time is not a valid time or duration, is not in the future, or is more than 30 days away. |
| `E-UPDATE-8` | error | An update's check, prepare and at options conflict: check=yes cannot be given with prepare=yes or at, and check=yes needs a staged file. |
| `E-UPDATE-9` | error | An update boot environment name is not a valid name such as fw-1.1.0. |
| `E-UPDATE-ARCH` | error | The release is for another machine architecture than this box, so it cannot be installed. |
| `E-UPDATE-AUTH` | error | Activating that version would bring back the access settings of an older revision, and needs an acknowledgement with ack=auth. |
| `E-UPDATE-BUSY` | error | An update action was refused because another is in progress, such as an install, a verify, or a commit while an update holds the configuration. |
| `E-UPDATE-DOWNLOAD` | error | An update download was refused because this daemon cannot run the updater as its own user or manages no rules for download-via; stage a file and use file=. |
| `E-UPDATE-ESP` | error | The update preflight found no usable boot partition (ESP) on every disk, or one that is missing, not FAT or without the menu. |
| `E-UPDATE-FLOOR` | error | A release or retained version is older than security-floor and is refused, whatever is acknowledged. |
| `E-UPDATE-FORMAT` | error | A release file is not in the expected release format, so it cannot be read as an update. |
| `E-UPDATE-HEALTH` | error | An update's health-timeout is shorter than health-grace, so the core checks could be given up on before the links that were up have had their grace. |
| `E-UPDATE-INDEX-CONFIG` | error | The update settings are not usable for a check or download, for example source-ca names a disabled or untrusted certificate. |
| `E-UPDATE-INDEX-EXPIRED` | error | The newest valid release index is past its expiry, so it offers nothing and the check fails. |
| `E-UPDATE-INDEX-FETCH` | error | The release index could not be fetched from any source, or is not staged. |
| `E-UPDATE-INDEX-MATCH` | error | The release file is not the one the update index offered for that version, so it is refused before it is installed. |
| `E-UPDATE-INDEX-OLD` | error | The update index is older than the newest one this box has already accepted, so it is refused to stop a rollback to stale offers. |
| `E-UPDATE-INDEX-SIG` | error | The update index is not signed by a key this box trusts, so nothing it offers is used. |
| `E-UPDATE-INDEX-STATE` | error | The box's record of the last update index it accepted cannot be read or written, so the index's freshness cannot be checked. |
| `E-UPDATE-KEEPAUTH` | error | Activating a version with keep-auth=yes is refused when its config schema is older than this one's, this core cannot carry users and keys over, or the carry-over itself failed. |
| `E-UPDATE-KEY` | error | A signing key given is not a valid public key, or a channel named is not testing or stable. |
| `E-UPDATE-MANIFEST` | error | The manifest inside the release file is missing or not valid, so the release is refused. |
| `E-UPDATE-MEMORY` | error | The box has too little free memory to unpack and install the release. |
| `E-UPDATE-MIGRATION` | error | The running config cannot be migrated to the config schema of the release, so the update could not load it. |
| `E-UPDATE-NO-TRIAL` | error | The release cannot be tried before it is kept, because this firmware ignored the one-time boot request that a trial depends on. |
| `E-UPDATE-PAYLOAD` | error | The release file's payload is damaged or does not match its checksums, so it is refused. |
| `E-UPDATE-POOL` | error | The storage pool is not healthy enough to take an update, so the preflight check fails until the pool is repaired. |
| `E-UPDATE-POOL-COMPAT` | error | The release needs storage pool features that this pool does not have enabled, so the new version could not boot from it. |
| `E-UPDATE-PREFLIGHT` | error | A check made before an update failed, such as a module the new image lacks; the check's row shows the value read and the threshold it missed. |
| `E-UPDATE-SELFTEST-ACCEPT` | error | Accepting the result of a new version's self-test was refused, so the version is not recorded as having passed it. |
| `E-UPDATE-SIG` | error | The release file is not signed by a key this box trusts, so it is refused. |
| `E-UPDATE-SPACE` | error | There is not enough free disk space to install the release. |
| `E-UPDATE-STATE` | error | The update action is not allowed in the update's current state, such as cancel with nothing waiting or an install with nothing prepared; the message names the state. |
| `E-UPDATE-STEP` | error | This box runs a version older than the release's minimum previous version, so the release cannot be installed directly; install the named stepping-stone version first. |
| `E-UPDATE-UNBUILT` | error | A setting of the updater is not built yet, so it is refused rather than accepted and ignored. |
| `E-UPDATE-UPLOAD` | error | The uploaded file is not a release file that this box can stage. |
| `E-UPDATE-USB` | error | The file argument is not of the form usb:device/release-file, such as usb:sdb1/flintwall-1.1.0-x86_64.fwi; the scan-usb action lists the choices. |
| `E-UPDATE-VERIFY` | error | Verifying a staged release file or the running version failed; the message gives the reason, such as a damaged file or files that differ from the release's list. |
| `E-UPDATE-VIA` | error | The setting download-via names a routing table that is no /routing/table row, so the updater would have no route at all. |
| `E-USER-1` | error | The user name is the name of a system account, which is reserved and cannot be used for a login user. |
| `E-USER-10` | error | The unlock action needs to be told which user to unlock. |
| `E-USER-11` | error | The request was refused for an argument or state the message names, such as an SSH key line that cannot be read or an import with no keys. |
| `E-USER-2` | error | A user must name at least one allowed-address prefix, so that a login cannot come from anywhere by default. |
| `E-USER-4` | error | The change would leave no enabled user in the full group, so no one could administer the box. |
| `E-USER-5` | error | The user's group is neither a built-in group (full or read) nor a group in /system/user/group; add the group first. |
| `E-USER-6` | error | A session held to a password change, because its password has expired, may do nothing except set-password on its own user. |
| `E-USER-7` | error | An API token tried an action that changes how a user logs in, such as a TOTP action or a token rotation; these can only be run from a session. |
| `E-USER-8` | error | A person changing their own password or second factor gave no current-password, gave a wrong one, or the source is locked out after too many failures. |
| `E-USER-9` | error | A person with a second factor but no password changed their own login without a current code from their authenticator app, or gave a wrong code. |
| `E-VETH-PEER` | error | The two ends of a veth pair need different names, so peer-name cannot be the same as name. |
| `E-VIEW` | error | A status view was asked for something other than the running config, because status shows the running config and not a candidate. |
| `E-VIEW-CHANGING` | error | The kernel's table kept changing while it was read, so no consistent view could be returned; try the request again. |
| `E-VIEW-KERNEL` | error | The kernel's own table was asked of a menu that has none, a singleton or one row; only tables the kernel keeps, such as routes, addresses and neighbours, have one, read from the list. |
| `E-VIEW-SIZE` | error | The size or limit asked for a view is out of range; ask for a smaller or valid size or limit. |
| `E-VIEW-UNKNOWN` | error | A view the menu does not have was asked for; a list answers status, effective and, where the kernel keeps the table, kernel, and a singleton or one row answers effective. |
| `E-VLAN-DUP` | error | The parent interface already has a VLAN with this id, on the VLAN interface the message names. |
| `E-VLAN-MEMBER` | error | The VLAN's parent is a member of a bond, so stack the VLAN on the bond instead. |
| `E-VLAN-MTU` | error | The VLAN's mtu is above the effective MTU of its parent interface. |
| `E-VLAN-NOROW` | error | No interface row brings the VLAN's parent up, so the VLAN cannot come up; add the parent's interface row first. |
| `E-VLAN-PARENT` | error | The VLAN's parent has to be an Ethernet-type interface. |
| `E-VX-DUP` | error | Another VXLAN tunnel has the same vni, port and local address, so the kernel could not tell them apart. |
| `E-VX-FAMILY` | error | The vtep addresses must be of the same address family as local-address. |
| `E-VX-GROUP` | error | A VXLAN segment's group and vtep cannot both be set, and a group needs an interface and must be a multicast address. |
| `E-VX-PORTS` | error | The source port range is written backwards: the lowest port must come first. |
| `E-VX-V6` | error | A setting that only applies to an IPv6 outer header was set on a VXLAN segment whose outer header is IPv4. |
| `E-VX-V6LOCAL` | error | A VXLAN segment with IPv6 vteps and no group needs a local-address, which must be one of this box's IPv6 addresses. |
| `E-WEB-1` | error | The web service is enabled while no zone's management names it, so nothing could reach it; name it on a zone, or set force. |
| `E-WEB-10` | error | A commit made from a web session or an API token tried to turn web-shell on, which can only be done from SSH or the console. |
| `E-WEB-11` | error | The web process is not running, so the action cannot be carried out; enable the web or api service first. |
| `E-WEB-12` | error | The mcp setting is on while the api service is disabled, so the MCP endpoint has no listener; enable the api service first, or turn mcp off. |
| `E-WEB-13` | error | Web and api share a port, where one TLS handshake serves both before the path is known, but their certificate or TLS settings differ; set the same on both, or give them separate ports. |
| `E-WEB-2` | error | A tls-ciphers entry is unknown or is a suite Go lists as insecure, or a tls-curves entry is not a key exchange group Go knows. |
| `E-WEB-3` | error | The certificate named for the web service does not exist, is disabled, has no private key, or is a trusted CA that cannot be served. |
| `E-WEB-4` | error | An allowed-from entry names an alias that does not exist. |
| `E-WEB-5` | error | Web and api share a port, and so its sockets, so their listen address and address family must agree. |
| `E-WEB-6` | error | With http-redirect on, http-port is the same as port, so the redirect would listen where the service does; use another port. |
| `E-WEB-7` | error | An allowed-hosts entry is neither a DNS name nor an IP address. |
| `E-WEB-8` | error | The api service is enabled while no API token exists to authenticate it; create one in /system/user/api-token first. |
| `E-WEB-9` | error | Web and api share a port, but an enabled zone's management names only one of them; name the same zones for both, or give them separate ports. |
| `E-WG-ALLOWED` | error | An allowed-address is on another peer of the same tunnel, and the kernel would silently move it to whichever peer was written last. |
| `E-WG-DUP` | error | Another peer on this tunnel already has this public-key. |
| `E-WG-EP` | error | A peer's endpoint-address needs an endpoint-port as well. |
| `E-WG-LOOP` | error | A route through the tunnel covers a peer's endpoint, so its encrypted packets would go back into the tunnel; add a route for the endpoint by the WAN. |
| `E-WG-PORT` | error | Another WireGuard tunnel already uses this listen-port. |
| `E-WHEN` | error | A setting was given that only applies when another setting has a particular value, such as to-ports on no-nat or hairpin on a rule that is not dest-nat. |
| `E-WOL-1` | error | The mac must be a unicast MAC address, such as 02:00:00:00:00:01. |
| `E-WOL-2` | error | The wake-on-LAN interface does not exist, is down, or (with method ethernet) has no hardware address. |
| `E-WOL-3` | error | The wake-on-LAN password must be 4 or 6 bytes, written as 8 or 12 hex digits. |
| `E-WOL-4` | error | The address to send to is of a family that the interface has no address in, so the packet cannot leave it. |
| `N-ACME-1` | notice | An ACME account has not agreed to the certificate authority's terms, so it cannot register and nothing can be ordered with it until terms-agreed is yes. |
| `N-ADDON-VALIDATE` | notice | An addon that is not running could not check this config, so its own checks run when it starts. |
| `N-BAK-1` | notice | Scheduled and on-change backups are set to leave out secrets, so a restore needs every secret entered again. |
| `N-BAK-2` | notice | A backup target logs in with an sftp password and no key, and a key is safer, which sftp-key auto makes. |
| `N-BAK-3` | notice | An s3 backup target uses a plain http endpoint, so the backup is sealed but its requests and the bucket's listing are open to anyone on the path. |
| `N-BFD-FAST` | notice | A BFD min-tx or min-rx is below 100 ms, when BIRD says tens of milliseconds is practical and tunnels are usually slower. |
| `N-BFD-MULTIHOP-AUTH` | notice | A multihop BFD block has no authentication, though RFC 5883 says multihop sessions should authenticate and meticulous-keyed-sha1 is the strongest BIRD has. |
| `N-BGP-GTSM` | notice | A direct eBGP peer has ttl-security off, which RFC 7454 recommends turning on, and both sides must agree. |
| `N-BGP-TEMPLATE-UNUSED` | notice | A BGP template is named by no peer, so it has no effect yet. |
| `N-BIRD-ROV-STATIC` | notice | With static ROAs and no RPKI cache, only the static ROAs are checked, and routes they make invalid are rejected on eBGP import unless a peer has rov off. |
| `N-CERT-1` | notice | A certificate's chain does not end at a root the box holds or a trusted row, so its peers need that root already. |
| `N-CERT-2` | notice | A certificate has no private key, so nothing can serve with it and it can only be trusted. |
| `N-DHCP-1` | notice | A relayed DHCP server allows dynamic BOOTP, whose lease never ends, so its address is gone from the pool for good. |
| `N-DHCP-2` | notice | A DHCP network's netmask differs from the network's own prefix, so clients are told a different mask from the one the network has. |
| `N-DHCP-3` | notice | A DHCP lease's address is inside the pool, which then looks bigger than it is, because reserved addresses are skipped. |
| `N-DHCP-4` | notice | A DHCPv6 server has rapid-commit on, so a client that commits to the first answer takes this server's even if another is meant to serve it. |
| `N-FW-1` | notice | A rule, NAT or mangle row was disabled when the box was upgraded, as a condition it had could never be true; its comment says which and why. |
| `N-FW-2` | notice | A rule, NAT or mangle row was made from, or disabled for, the removed port match when the box was upgraded: it is now a row for the source port and a row for the destination port, and its comment says which. |
| `N-HELD` | notice | Something else holds this field at the moment, so a change to it takes effect once that ends. |
| `N-IMPORT-1` | notice | Secrets in an imported file were already in the store under the same reference, and were left as they are. |
| `N-IMPORT-2` | notice | An imported file names a user's password that isn't on this box, and the box has a user of the same name with a password of its own, so that user keeps it. |
| `N-IP-1` | notice | An address or neighbour row had a setting of the other family taken off when the box was upgraded and IPv4 and IPv6 got tables of their own; its comment says which. |
| `N-LOG-1` | notice | A remote log action checks certificates over TLS to an IP address with no tls-server-name, so the collector's certificate has to carry that address. |
| `N-NOTIFY-1` | notice | The notification settings give a user and no password, so the mail server will be asked to log in with an empty one. |
| `N-NTP-1` | notice | The NTP client is on with no source, so the clock runs free and DNSSEC, NTS and certificates can fail until one is added. |
| `N-OSPF-PRIORITY` | notice | Priority is 0 on every router of a broadcast OSPF link, so none of them can become the designated router. |
| `N-PORTMAP-1` | notice | A commit makes the box listen on a port that an addon had a port map entry for, so the entry is ended and the device must map another port. |
| `N-QOS-01` | notice | A shaper on an interface leaves the devices beneath it out of the flowtable under automatic offload, so a VLAN's flows are not offloaded and a PPP session's are offloaded on its own interface. |
| `N-RPKI-ONE` | notice | Only one RPKI cache is configured, so losing it leaves only stale data and then none. |
| `N-SECRET-1` | notice | A setting uses a named secret whose value this commit changes, so that setting gets the new value too. |
| `N-SSH-1` | notice | Password login is on for SSH although an administrator now has a key, and turning passwords off is the advice. |
| `N-SSH-2` | notice | Root login over SSH by key is on, so root can log in from each key's allowed-from, an alarm says so and each root login is audited. |
| `N-SSH-3` | notice | Root has SSH keys while root-login is no, so the keys do nothing. |
| `N-UPDATE-OFF` | notice | The update channel is none while a source is set, so no check runs and the source is not used. |
| `N-USER-1` | notice | A rollback left the credentials of users that still exist as they are now, and the notice names whose. |
| `W-ADDON-1` | warning | A running addon serves a zone whose rpf is no, so a host there can send with another's address and an addon that trusts a request's source may act for the wrong device. |
| `W-ADDON-2` | warning | An enabled addon's outbound-interfaces lists an interface that is in none of its outbound-zones, so nothing the addon sends leaves by it. |
| `W-ADDR-1` | warning | A literal address or prefix is inside a delegated prefix, or is an address a client holds now, so it will go stale when that changes. |
| `W-ADDR-DISABLED` | warning | The address is on an interface that has IPv6 disabled, so an IPv6 address there will not be applied. |
| `W-ADDR-IFACE` | warning | No interface row defines the address's interface; the address is saved and applied if a port or tunnel of that name appears. |
| `W-ADDR-MTU` | warning | The address is IPv6 on an interface whose MTU is under 1280, so the kernel removes IPv6 from it. |
| `W-ADDR-NOROUTE` | warning | With noprefixroute set and no route covering the address's prefix, nothing on that prefix is reachable. |
| `W-ADDR-PEER` | warning | The setting network is used together with a prefix shorter than the address, so the prefix is not used; peer-prefix sets the peer's length. |
| `W-ADDR-SHARED` | warning | The same address is also on another interface, which affects source address selection and ARP. |
| `W-AUDIT-1` | warning | Nothing is sent off the box, so an audit chain kept only here cannot survive someone with root on it; this is a notice and does not stop a commit. |
| `W-AUDIT-2` | warning | The audit forward-action sends over UDP, which has no delivery, so a record can be lost without either side knowing; use tcp or tls. |
| `W-BAK-1` | warning | Backups are kept only on this box, so a dead disk loses them along with the configuration; add a target. |
| `W-BGP-ALLOW-AS` | warning | With allow-as-in any, the AS loop check is off for this peer, so a route carrying this box's own AS is accepted. |
| `W-BGP-EXPORT-LIMIT` | warning | BIRD marks the export limit as experimental, so the count can overrun during a reload. |
| `W-BGP-FIRST-AS` | warning | With enforce-first-as on an internal peer, the setting is not written to the BIRD config, as it is for external BGP only. |
| `W-BGP-GUARD` | warning | A part of the inbound route guard that BGP operations guidance recommends is turned off for this peer. |
| `W-BGP-HOSTNAME` | warning | With advertise-hostname on an external peer, the peer is told this box's hostname, which may not be something you want to share. |
| `W-BGP-KEEPALIVE` | warning | With keepalive-time above half of hold-time, one lost keepalive can drop the session. |
| `W-BGP-NETWORK-ROUTE` | warning | A network to announce has no route here, neither a static route nor a connected network, so it stays unannounced until one appears. |
| `W-BGP-NO-LIMIT` | warning | The peer has no prefix limit, so a peer that sends a full table by mistake can fill this box's memory. |
| `W-BGP-ROV` | warning | Route origin validation does not protect this peer: rov is yes with no RPKI cache or static ROA to check against, or a cache exists and rov is off so invalid routes are accepted. |
| `W-BIRD-ROV` | warning | An RPKI cache or a static ROA is configured but rov is off, so invalid routes will be accepted. |
| `W-BIRD-WATCHDOG` | warning | With no watchdog-timeout set, a stuck BIRD keeps stale sessions until someone notices. |
| `W-BOND-ADDR` | warning | A member of the bond has an address of its own, which it should not have while it is a bond member. |
| `W-BOND-DELAY` | warning | The settings up-delay and down-delay need miimon, and a value that is not a multiple of miimon is rounded down by the kernel. |
| `W-BOND-HASH` | warning | A router talking to one peer MAC puts nearly everything on one link with the layer2 hash; use layer2+3 or layer3+4 on a routed trunk. |
| `W-BOND-MON` | warning | With link-monitoring=mii and miimon 0 nothing is watched, so a dead member stays in use; set miimon, or choose arp or none on purpose. |
| `W-BOND-ONE` | warning | The bond has a single member, which works but gives no redundancy. |
| `W-BOND-RR` | warning | With balance-rr mode, packets are reordered across the links, which can slow TCP connections. |
| `W-BR-LOOP` | warning | With no spanning tree, a cabling loop between the bridge's ports will not be caught. |
| `W-BR-MTU` | warning | The bridge's mtu is above the MTU of one of its ports, so larger frames are dropped there. |
| `W-BR-PRIO` | warning | The bridge priority is not a multiple of 4096, which standard spanning tree peers may not accept. |
| `W-BR-SNOOP` | warning | IGMP snooping is on, and with no querier on the segment, multicast stops after the membership timeout. |
| `W-BRV-OFF` | warning | With vlan-filtering off on the bridge this table is for, the table has no effect until filtering is turned on. |
| `W-CERT-1` | warning | The certificate chain ends within the expiry-warning period, so it needs renewing soon. |
| `W-CERT-2` | warning | The ACME http-01 challenge needs port 80 on the box reachable from the CA, which is opened to acme-http-zones while a challenge is open. |
| `W-CERT-3` | warning | An Ed25519 key is used for tls-server, and browsers do not accept an Ed25519 TLS server certificate. |
| `W-CERT-4` | warning | A row marked trusted is not a CA, so it is trusted only as itself. |
| `W-CERT-5` | warning | With name-constraints off, a browser that trusts this CA trusts anything it signs, for any site. |
| `W-CERT-6` | warning | A disabled certificate is still named as a trusted CA by an ACME account, the update source, a container registry, the resolver or NTS, so what they connect to will fail. |
| `W-CHECK-BOUND` | warning | The check is bound to the interface of a route it withdraws, with no gateway, so once the route is out a far target cannot be reached and the check cannot recover; set gateway. |
| `W-CHECK-DISABLED` | warning | A route depends on this disabled check, so the route stays in whatever state the check last left it. |
| `W-CHECK-HOP` | warning | A check's target is the gateway, so it only tests that first hop and not the path beyond it. |
| `W-CHECK-INITIAL` | warning | The check drives a default route, and initial-state=up starts traffic on a path nobody has proved. |
| `W-CHECK-SHARED` | warning | Another check has this target and, like this one, goes down on one failing target, so its failure moves both uplinks; use own targets, or a down-when of 2. |
| `W-CHECK-TLS` | warning | With http-tls-verify off, the check accepts any certificate. |
| `W-CLOCK-1` | warning | The clock was set while NTP is on, so the time client will overwrite it once it has a source. |
| `W-CLOCK-2` | warning | The clock was set backwards, so WireGuard peers refuse a handshake older than the last they saw from this box until the clock passes it, and leases and logs see the jump. |
| `W-CONSOLE-1` | warning | With serial and display both off, the box has no local console, so a network mistake has no way back but a boot USB. |
| `W-CONSOLE-2` | warning | With boot-menu off, the default boot environment boots at once and no other can be picked from the console. |
| `W-CONSOLE-3` | warning | With primary set to display while the display is off, the boot menu and the kernel's own messages go to serial. |
| `W-CONSOLE-4` | warning | With serial-port a USB port, only the login is on it: the boot menu and kernel messages stay on the display if it is on, and are nowhere if it is off. |
| `W-CONSOLE-5` | warning | The console is a USB serial port with the display off, boot-menu-timeout is -1 and the boot menu is on, so the menu waits for a key for ever and the box never boots unattended. |
| `W-CONSOLE-6` | warning | The serial-port setting names a port this box does not have, so there is no login on it until it appears, and the boot menu stays on the display. |
| `W-CPU-1` | warning | A CPU frequency setting is set on a machine with no cpufreq support, so it has no effect. |
| `W-CPU-2` | warning | With min-frequency set while the governor is performance, min-frequency is ignored. |
| `W-CT-1` | warning | With total-quota none for the OS pool, containers can fill the pool the system itself runs from. |
| `W-CT-10` | warning | With allow-root and userns=none, uid 0 inside the container is the host's root. |
| `W-CT-11` | warning | The capabilities setting contains CAP_NET_ADMIN or CAP_NET_RAW, which lets the container craft packets; the container-source row keeps it to its own addresses. |
| `W-CT-12` | warning | With read-only-root off, a writable root lets the container change its own binaries. |
| `W-CT-13` | warning | With restart-max 0, a failing container is restarted for ever. |
| `W-CT-14` | warning | A capability is forced, or seccomp is unconfined, which lets the container reach past its own namespaces or make every system call. |
| `W-CT-15` | warning | The container's zone has no /firewall/policy row, so the container has no network path. |
| `W-CT-16` | warning | On an HA pair, a container with a dataset mount is not in active-only, but its data is not replicated between the two boxes. |
| `W-CT-17` | warning | With userns=none the container's user ids are the host's, shared with Flintwall's users and addons. |
| `W-CT-18` | warning | The product of log-buffer and log-max-line is above 32 MiB, so a flood of long lines could pass the container manager's memory limit. |
| `W-CT-2` | warning | The box has 2 or fewer CPUs, so containers may take what forwarding needs. |
| `W-CT-3` | warning | The memory-max of the enabled containers adds up to more than total-memory-max. |
| `W-CT-30` | warning | An image follows a mutable tag such as latest while update-policy=auto, so the image can change under a running container. |
| `W-CT-40` | warning | With isolate=no, containers on the same network reach each other with no zone rule. |
| `W-CT-41` | warning | With force-physical-port yes, traffic leaves on that port at layer 2, past the firewall. |
| `W-CT-42` | warning | The network's zone has an accepting policy to a zone with management, so containers can reach the box's management services. |
| `W-CT-43` | warning | The network's zone has a pair to a WAN zone and no source NAT row covers the network's IPv4 subnet, so private sources would leave unchanged. |
| `W-CT-44` | warning | /ip/dns/access does not allow the zone that the containers' resolver is reached from, so their DNS queries are refused. |
| `W-CT-50` | warning | The quotas of the container mounts add up to more than total-quota. |
| `W-CT-51` | warning | With noexec off, a writable and executable path undermines read-only-root. |
| `W-CT-60` | warning | A secret delivered in the environment can be read through /proc and by child processes. |
| `W-CT-70` | warning | With signature-policy warn or none, images from this registry may run unsigned or wrongly signed. |
| `W-CT-71` | warning | The pool-dataset is a place the box itself uses, which an older version accepted and which stands; set it to an allowed place. |
| `W-DHCP-1` | warning | No /ip/dhcp-server/network covers the server's pool, its interface's addresses or its relays, so the server serves nothing until one does. |
| `W-DHCP-10` | warning | With gateway self, the box's address on the interface is not in the network, so no router is sent for it and the clients behind the relay get none from it; name the relay's address. |
| `W-DHCP-11` | warning | The interface has a static IPv4 address as well as a DHCP client, and the kernel uses both. |
| `W-DHCP-12` | warning | The DHCP client's interface is not in the config, so the client waits for it to appear. |
| `W-DHCP-13` | warning | With anonymous yes, a host-name, vendor-class or user-class that is set is left out of what the client sends. |
| `W-DHCP-14` | warning | The setting fqdn sends option 81 with the host name, and no host name is set. |
| `W-DHCP-2` | warning | Clients ignore option 3 when option 121 is sent, so with no 0.0.0.0/0 in routes they lose their default route. |
| `W-DHCP-3` | warning | Another static lease on the same server has the same host-name. |
| `W-DHCP-4` | warning | The lease is disabled, so its address stays out of its aliases. |
| `W-DHCP-5` | warning | Option 43's sub-options are sent to every client that asks, whatever its vendor, because no vendor-class is set. |
| `W-DHCP-6` | warning | The option is also what a network's own setting sends, and where both are set this option wins. |
| `W-DHCP-7` | warning | An address range includes the network's own address, its broadcast address or an address of the box. |
| `W-DHCP-8` | warning | A delegated prefix length is not on a nibble boundary, so its reverse DNS cannot be delegated simply. |
| `W-DHCP-9` | warning | A lease that no longer fits its network is deleted when Kea starts, so its client loses it at once. |
| `W-DHCP6-1` | warning | The prefix-length asked for is longer than the pool's length, so it holds no whole piece of the pool's prefix. |
| `W-DHCP6-2` | warning | With rapid-commit on, a server that does not support it does no harm, as the client falls back to the normal exchange. |
| `W-DISK-1` | warning | The setting error-recovery-time is set on a disk that is not present or is not ATA, so it has no effect. |
| `W-DISK-2` | warning | A dataset quota is being set below what the dataset already uses, so it is refused; free the space or raise the quota. |
| `W-DNS-1` | warning | With use-tls no and dnssec no, DNS answers are neither private nor authenticated. |
| `W-DNS-10` | warning | With doh-upstream set, the root is forwarded to the DoH forwarder alone, so servers and learned servers are not used. |
| `W-DNS-11` | warning | Neither dot-server nor doh-server has a listen address, so only loopback has the encrypted service. |
| `W-DNS-12` | warning | An /ip/dns/access entry names a zone a view answers, so the main resolver refuses that zone whatever the entry says. |
| `W-DNS-13` | warning | A view's zone gets IPv6 on an interface that has no IPv6 address in the config, so the zone's IPv6 has no way out. |
| `W-DNS-14` | warning | A rebind exemption is set while rebind-protection is off, so it does nothing. |
| `W-DNS-15` | warning | A name is exempt from rebinding protection and may answer with an address in the box's own networks, which are stripped for every other name. |
| `W-DNS-16` | warning | With num-threads above 1, each thread has its own request list and sockets, so memory and open files grow with it; one thread serves a home or small office. |
| `W-DNS-17` | warning | With serve-expired-ttl set while serve-expired is off, serve-expired-ttl does nothing. |
| `W-DNS-18` | warning | The settings custom-server or custom-toplevel are set, which is written into the resolver config as it is and can undo the hardening defaults and other settings. |
| `W-DNS-19` | warning | A literal listen-address is not the address of any enabled address row, so the resolver may not start on it until the box holds it. |
| `W-DNS-2` | warning | Either ratelimit or ip-ratelimit is set, and the resolver marks its rate limits experimental. |
| `W-DNS-3` | warning | With listen-address set and no allow entries in /ip/dns/access, every client is refused. |
| `W-DNS-4` | warning | A static record's name is inside a forwarded /ip/dns/forward zone, and the record answers before the forward does. |
| `W-DNS-5` | warning | An access entry with action allow on 0.0.0.0/0 or ::/0 makes an open resolver if the firewall lets the world reach it. |
| `W-DNS-6` | warning | An access entry allows a zone to query the resolver, but no firewall rule accepts DNS to the router from it, so its queries time out. |
| `W-DNS-7` | warning | A firewall rule accepts DNS to the router from a zone, but an access entry refuses that zone. |
| `W-DNS-8` | warning | A dnssec-insecure-domains entry is for a domain with a trust anchor of its own, which wins, so the exception does nothing. |
| `W-DNS-9` | warning | Both use-tls and use-dynamic-servers are on while a WAN client has use-peer-dns on, and learned servers have no TLS name, so they are not used. |
| `W-ETH-1G` | warning | A forced 1000 Mbit/s speed is set, but 1000BASE-T needs negotiation and some drivers will not take it forced. |
| `W-ETH-FORCED` | warning | With a forced speed or duplex, the far end must be forced to match, or a duplex mismatch follows. |
| `W-ETH-L2MTU` | warning | With l2mtu set on a port that has an address, Linux has only one device MTU, so IP on this port uses the larger value. |
| `W-ETH-LRO` | warning | With lro on, the kernel turns it off again on a forwarding box. |
| `W-ETH-RFS` | warning | With rps-cpus 0, a rps-flow-count setting does nothing, because flow steering has no CPUs to steer to. |
| `W-FILTER-RAW` | warning | A raw filter row is checked only by BIRD's own config check, and may need changing when BIRD's version changes. |
| `W-FW-01` | warning | An existing interface is in no zone, so all traffic through it is denied. |
| `W-FW-02` | warning | A zone has no interfaces, so its rules match nothing. |
| `W-FW-03` | warning | The zone pair is stateless in one direction and stateful in the other, so replies are tracked as new connections. |
| `W-FW-04` | warning | The zone pair is stateless and the reverse pair has no accept rule, so replies will be denied. |
| `W-FW-05` | warning | A rule in a stateless pair selects on something the stateless classifier cannot see, so some traffic may be denied. |
| `W-FW-06` | warning | A NAT rule matches a destination that routes into a stateless pair, where the classifier sees the address before NAT, so these packets get no tracking and NAT will not apply. |
| `W-FW-07` | warning | A zone pair has offload and established-pin both on, but offloaded packets skip the pin check, so it is not a strict kill switch. |
| `W-FW-08` | warning | An implicit row is turned off, which has a consequence the message names, such as IPv6 stopping on the router when neighbour discovery is dropped. |
| `W-FW-09` | warning | A rule with track=yes has no track=yes rule in the reverse pair, so replies are not tracked and the flow breaks. |
| `W-FW-10` | warning | An alias has no entries of one address family, so a rule that blocks its hosts on the other family is followed by a rule that passes the missing family to anyone. |
| `W-FW-11` | warning | A service listens on an interface whose zone's pair to the box does not allow it, so clients there cannot reach it. |
| `W-FW-12` | warning | A rule after an earlier rule in the same pair that already covers it can never match. |
| `W-FW-13` | warning | A rule has hairpin=auto but its inside zone's pair with itself does not allow the translated traffic, so hairpinned connections are dropped. |
| `W-FW-14` | warning | A dest-nat has no destination or interface match, so it applies to all routed traffic on the port. |
| `W-FW-15` | warning | A row has companion-accept but its derived pair already defaults to accept, so the row is redundant. |
| `W-FW-16` | warning | A mangle row that sets a routing mark outside raw-prerouting overlaps a stateless pair, and the classifier runs first, so some traffic may be denied. |
| `W-FW-18` | warning | An alias holds a hostname while the resolver is off with no servers listed, so the name can only resolve if a WAN supplies servers. |
| `W-FW-19` | warning | A rule adds to an alias that has an alias-timeout of 0, so the set grows until its limit. |
| `W-FW-20` | warning | A dynamic service's dst-port overlaps a static NAT or to=self rule; set-ports reports it in its response. |
| `W-FW-21` | warning | With max-entries much greater than buckets, long hash chains slow every lookup. |
| `W-FW-22` | warning | Either acct or timestamp is off in the connection tracking settings, so bytes, packets or age disappear from /firewall/connection. |
| `W-FW-23` | warning | A helper is new in this commit, and it opens expected connections from what the traffic says, to the addresses and ports it names. |
| `W-FW-24` | warning | With liberal-tcp-tracking on, only out-of-window resets are invalid, which is for troubleshooting. |
| `W-FW-25` | warning | The purge-zone action with from-zone or to-zone was run while no flow has recorded zones, so it reports a count of 0. |
| `W-FW-26` | warning | A pair has offload yes but flow-offload is no in the firewall settings, or implicit-established is no, so the offload does nothing. |
| `W-FW-27` | warning | Hardware flow offload is chosen, but it is not built, so it behaves as software offload. |
| `W-FW-28` | warning | An alias used by a rule, NAT or mangle row has no entries and no owner has registered one, or is disabled, so the rules that use it match nothing or stop matching. |
| `W-FW-31` | warning | An alias has outside data that is not available yet, so until it is, drop and reject rules using it match everything and accept rules match nothing. |
| `W-FW-32` | warning | A rule accepts traffic from an alias whose contents are downloaded from a feed, so whoever controls that source can open the firewall. |
| `W-FW-33` | warning | A rule matches on country or AS number for private addresses, which have neither, so it may not match what you expect. |
| `W-FW-34` | warning | A dynamic-ipv6-host entry has a host part that is zero or longer than a /64 leaves room for, so the address may be left out. |
| `W-FW-35` | warning | MSS clamping to the path MTU has no clamp-interface while policy routing is in use, so replies on a link in another routing table are not clamped. |
| `W-FW-36` | warning | A stateless zone pair carries traffic arriving on an interface with return-path in effect, so replies cannot be pinned and follow the routes instead. |
| `W-FW-37` | warning | A port forward from a WAN into a zone behind a VPN kill switch sends its replies out by that WAN, as the forward asks, not through the VPN. |
| `W-FW-38` | warning | This commit may block the session making it from reaching the box, so it is accepted only under commit-confirm, which restores access if it times out. |
| `W-FW-39` | warning | A WireGuard interface listens on a port that no zone allows in, so no peer can reach it until allow-from is set or a rule accepts it. |
| `W-FW-40` | warning | An interface in a stateless zone pair has strict rp-filter, which drops the asymmetric paths such pairs often have; use loose. |
| `W-FW-41` | warning | A destination NAT rule has no accept path: the translated address has no accept rule and companion-accept is off, so the traffic is dropped. |
| `W-FW-42` | warning | A rule accepts from an alias that holds addresses of only one family, so the rule applies to that family alone. |
| `W-FW-43` | warning | A routing rule matches a routing mark that no mangle row sets, so the rule never matches. |
| `W-FW-44` | warning | Strict rp-filter on an interface drops a connection first packet when the main table points at another WAN, so return-path cannot work; use loose. |
| `W-FW-45` | warning | A logging rule sends the connection topic to a UDP action, which can lose records without saying so; tcp or tls with queue-to-disk keeps them. |
| `W-FW-46` | warning | A release added a built-in service with the same name as one of yours, which stays as it is and keeps hiding the built-in. |
| `W-FW-47` | warning | A rule that matches on connection state or original-direction fields sits above a track=no rule in the same stateful pair, so it cannot apply to that untracked traffic. |
| `W-FW-48` | warning | A source NAT to-addresses value lies in a subnet connected to out-interface but is not an address of the box, so nothing answers for it and replies will not arrive. |
| `W-FW-49` | warning | An IPv4 CIDR in to-addresses shorter than /31 includes its network and broadcast addresses, which should not be used for translated traffic. |
| `W-FW-50` | warning | The setting static-port is set on a destination NAT, redirect or netmap row, where it does nothing because it applies only to source-nat and masquerade. |
| `W-FW-51` | warning | The setting log-level or log-flags is set while log-target is nflog, and those settings belong to the kernel log, so they do nothing. |
| `W-FW-52` | warning | A rule names a ct-timeout-policy that is disabled, so the rule sets no timeouts. |
| `W-FW-53` | warning | A rule names a ct-timeout-policy for a different protocol or address family from what the rule matches, so the policy does nothing for it. |
| `W-FW-54` | warning | A feed url-auth, or the IP database licence key, is sent over plain HTTP, where anyone on the path can read it; use https. |
| `W-FW-55` | warning | An nptv6 outside prefix lies on the out-interface own subnet with proxy-ndp off, so nothing answers neighbour discovery for it and replies will not arrive. |
| `W-FW-56` | warning | A rule names a helper that is disabled, so it attaches nothing and the related traffic it would let in is denied. |
| `W-FW-57` | warning | A sip, h323, snmp or snmp-trap helper parses and, through NAT, rewrites payloads in the kernel, which is fragile; most clients do better with their own NAT traversal. |
| `W-FW-58` | warning | No rule attaches this helper, so it does nothing. |
| `W-FW-59` | warning | A rule attaches a helper made for another address family or protocol than the rule matches, so the helper attaches to nothing. |
| `W-FW-60` | warning | A helper row sets connection-type to a helper type that no rule attaches, so it matches nothing. |
| `W-FW-61` | warning | A destination NAT uses a dynamic service whose ports an addon sets, with no in-interface or in-zone, so those ports are open on every interface. |
| `W-FW-62` | warning | A zone looks like a WAN but its role is left at the default, internal; set role=wan so no addon listens on it and it gets the WAN limits. |
| `W-FW-63` | warning | A destination NAT or redirect with no companion sits ahead of one for the same target with companion-accept, whose companion accepts only what that earlier rule translates. |
| `W-FW-64` | warning | The source-connection-limit of a pair is more than a sixteenth of conntrack max-entries, so that few sources could fill the table and refuse the box own new connections. |
| `W-FW-65` | warning | The setting source-connection-limit is none on a stateful pair from a wan zone, so one source can fill the conntrack table and refuse the box own new connections. |
| `W-FW-66` | warning | The source-connection-rate of a pair lets one source leave closed connections in the table above a sixteenth of max-entries, so a few sources could fill it. |
| `W-FW-67` | warning | The setting source-connection-rate is none on a stateful pair from a wan zone, so one source opening and closing connections quickly can fill the conntrack table. |
| `W-FW-68` | warning | A pair from a wan zone to a management zone accepts traffic, through its default-action or a rule, which exposes the management side to the internet. |
| `W-FW-69` | warning | A masquerade row that covers IPv6 leaves by a PPP client whose IPv6 is delegation-only, with no SLAAC or delegated address to translate to. |
| `W-FW-70` | warning | A source-nat to-addresses value is held on one interface while the rule can translate traffic leaving by another, so after a WAN failover its flows leave with that address. |
| `W-FW-71` | warning | Setting unresolved-hostname=match-everything has no effect on this rule, as it only changes a drop or reject on an alias that is not negated; set it back to match-nothing. |
| `W-FW-72` | warning | The rules are estimated to compile to more than 50,000 lines of nft text, and past the limit a commit is refused. |
| `W-FW-73` | warning | A masquerade or dest-nat row translates IPv4 only on an interface that carries IPv6 addresses, with no IPv6 row of the same kind beside it, so its IPv6 connections are not translated. |
| `W-FW-74` | warning | A rule or a pair sets reject-with while its action (or default-action) is not reject, so the setting is stored and does nothing. |
| `W-GROUP-1` | warning | A path rule gives write on /system/user without the user-admin permission, which a path rule cannot grant, so it has no effect. |
| `W-GROUP-2` | warning | The group has the shell permission, which is root on the box whatever the path rules say. |
| `W-GROUP-3` | warning | The group has the capture permission, which exposes the contents of traffic. |
| `W-GROUP-4` | warning | The group allows the api login channel but no rule gives read anywhere, so a token for this group could do nothing. |
| `W-GROUP-5` | warning | The group has the dns-raw permission, which is root on the box through the resolver custom text, whatever the path rules say. |
| `W-HA-1` | warning | With a PPP WAN held active-only, every failback re-dials it, so preempt=no is recommended. |
| `W-HA-10` | warning | The ha-router-id is also the router id of this box own BIRD, BGP instance or OSPF instance, so once the other box is active both boxes speak with it. |
| `W-HA-11` | warning | Setting track-check-mode=absolute faults an instance on any local check failure, so both boxes can fault together and the LAN loses its gateway. |
| `W-HA-12` | warning | Setting keep-vip-on-stop=yes lets a box whose keepalived stops keep answering on the VIPs, so the peer may take over beside it and both answer. |
| `W-HA-2` | warning | A routing check is bound to an interface held active-only, so on the standby box the interface is held off and the check reads not-applicable. |
| `W-HA-20` | warning | An instance has the same priority on both boxes, which works by address tie-break but makes the outcome hard to read; detected when the pair connects. |
| `W-HA-21` | warning | An advert-interval under 100ms risks a false failover on a loaded box. |
| `W-HA-22` | warning | VRRP runs on fewer than two interfaces, so a partition of that one segment makes both boxes active. |
| `W-HA-23` | warning | Setting preempt=yes with preempt-delay=0 takes the role back the moment a box returns, before its state is resynced. |
| `W-HA-24` | warning | The setting preempt-delay is set while preempt=no, so the delay does nothing. |
| `W-HA-3` | warning | A WireGuard tunnel reaches its endpoint from an interface with a shared address and no route to it sets pref-src to that address, so its packets may leave from the wrong source. |
| `W-HA-4` | warning | Flow offload is on with HA, and offloaded flows across a failover are unverified until a failover with offloaded flows has been tested. |
| `W-HA-40` | warning | The sync interface is a VLAN, a bridge or a bond rather than a direct link, and conntrackd needs a dedicated direct link. |
| `W-HA-41` | warning | The setting commit-timeout is below 180 s, and a low value can hang idle TCP, such as SSH without keepalives, after a failover. |
| `W-HA-42` | warning | Setting expectation-sync=no is set while a firewall helper is in use, so a data channel being set up at failover is refused on the new active box. |
| `W-HA-43` | warning | A VRRP instance interface is in no zone, so the firewall drops its adverts both ways and both boxes go active; put it in a zone. |
| `W-HA-44` | warning | A routing rule with invert=yes names the parent of a use-vmac instance, so traffic to the virtual MAC arrives on the macvlan and the inverted rule matches it. |
| `W-HA-5` | warning | HA is enabled with no NTP client, so clock skew between the boxes can break WireGuard handshakes after a failover. |
| `W-HA-6` | warning | A DHCP server on a VIP interface hands out a gateway or server address that is not a VIP, so after a failover clients would still be sent to the old box; use self. |
| `W-HA-7` | warning | A NAT66 row exists while HA is enabled, and its flows do not survive a failover because conntrackd carries IPv4 NAT attributes only. |
| `W-HA-8` | warning | A BGP peer that runs on both boxes announces routes whose next hop is each box own address, so the neighbour may send traffic to the standby, which drops it. |
| `W-HA-9` | warning | An active-only BGP peer has a different router id on each box, so its neighbour sees another BGP identifier after a failover; detected when the pair connects. |
| `W-IF-AUTO` | warning | A setting such as irq-affinity is put back to auto after it had a value, and the kernel keeps the old value until the interface is made again. |
| `W-IF-VMAC` | warning | An interface is named fwv followed by a number and -4 or -6, the name keepalived gives a VRRP virtual MAC, so with use-vmac it cannot be made; pick another name. |
| `W-KEY-1` | warning | A root key has allowed-from of 0.0.0.0/0 or ::/0, so root can log in with it from anywhere the SSH service allows. |
| `W-L2TP-1` | warning | A default route in main through the tunnel can take the tunnel own packets, as there is no underlay route to the server. |
| `W-L2TP-2` | warning | No /ip/address puts the configured src-address on the box, so dialling waits until it is local. |
| `W-L2TP-3` | warning | The setting pap is allowed, so the password can cross the underlay in the clear because L2TP has no encryption. |
| `W-L2TP-4` | warning | With no hellos or LCP echoes, NAT mappings on the underlay can expire and a dead tunnel goes unnoticed until nothing finds it. |
| `W-L2TP-5` | warning | An MTU is too big for an IPv6 underlay of 1500, whose tunnel overhead is about 60 bytes. |
| `W-L2TP-6` | warning | With underlay-fallback=no the host route goes in the client own table, so the underlay-table setting is not used. |
| `W-LLDP-1` | warning | A port sends LLDP (tx-only or tx-and-rx) while all its zones are wan or vpn, so it discloses the system name there. |
| `W-LLDP-2` | warning | The port or its bridge forwards LLDP frames (group-fwd-mask bit 14), so a switch also hears the far side frames as if they were this box neighbours. |
| `W-LOG-1` | warning | Setting check-certificate=no, so anyone in the path can read or take these logs. |
| `W-LOG-2` | warning | The setting remote-protocol is udp or tcp, so logs are sent unencrypted; use tls. |
| `W-LOG-3` | warning | Setting remote-protocol=udp with remote-log-format=cef cuts long CEF lines at udp-max-size. |
| `W-LOG-4` | warning | An enabled logging rule sends to an action that is disabled, so it sends nothing. |
| `W-LOG-5` | warning | No enabled rule sends the auth or commit topic anywhere durable: to a disk action, or over tcp or tls. |
| `W-LOG-6` | warning | The firewall topic goes to a disk action with no rate-limit, so a port scan could fill the log dataset. |
| `W-LOG-7` | warning | Full remote and memory queues could hold more than half of the memory the logging worker may use, which would stop it and lose the queued lines; lower queue-size. |
| `W-LOG-8` | warning | The setting ca-certificate is set but is used only with tls and check-certificate=yes. |
| `W-MDNS-1` | warning | An interface in the relay rule is in no zone, or its zone does not allow mdns to the box, so the rule hears nothing there. |
| `W-MDNS-2` | warning | The from or to interface looks like a WAN, as a NAT row or a default route goes out of it, so mDNS would cross to the internet side. |
| `W-MDNS-3` | warning | Setting services=any relays every service type, so the to side learns everything the from side has. |
| `W-MDNS-4` | warning | Two relay rules send the same service type into one interface from different sources, which a client there sees as one list. |
| `W-MDNS-5` | warning | A from-address alias lists a hostname, which the relay cannot look up and leaves out, so devices named only that way are not relayed from. |
| `W-MGMT-1` | warning | A checked default out of a management zone's interface is the only one of its family in its table, so while the check is down management beyond the gateway has no way back. |
| `W-ND-1` | warning | The setting ra-lifetime or a related timer is below 3 times the maximum ra-interval, which RFC 8106 asks for. |
| `W-ND-2` | warning | Managed address configuration is on but no /ipv6/dhcp-server row serves the interface, so hosts need a DHCPv6 server elsewhere. |
| `W-ND-3` | warning | The setting ra-lifetime is 0, so hosts on this interface get no default router from this box. |
| `W-ND-4` | warning | Hosts using SLAAC on this interface get no IPv6 DNS server; set dns, or serve one by DHCPv6. |
| `W-ND-5` | warning | A pref64 prefix is advertised, but Flintwall does no NAT64, so something on the path has to translate for it. |
| `W-ND-6` | warning | The advertised mtu is above the interface own MTU, so hosts would send packets the interface cannot take. |
| `W-ND-7` | warning | The setting unrestricted-unicast is set, but it only changes anything when clients are listed to restrict solicitation answers. |
| `W-ND-8` | warning | This setting needs radvd to send a last RA on exit, which it does only with remove-adv-on-exit on, so it does nothing here. |
| `W-NDP-1` | warning | No address on the interface lies in the advertised prefix. |
| `W-NDP-2` | warning | The setting autonomous is set on a prefix that is not a /64, and hosts only make addresses in a /64, so it does nothing. |
| `W-NDP-3` | warning | There is no enabled /ipv6/nd entry on the interface, so nothing advertises this prefix. |
| `W-NDP-4` | warning | The setting dhcp6-pd-preferred asks hosts for prefix delegation, but no /ipv6/dhcp-server row delegates a prefix on the interface. |
| `W-NDP-5` | warning | The setting deprecate-on-exit needs radvd to send a last RA, which it does only with remove-adv-on-exit on the interface /ipv6/nd entry, so it does nothing. |
| `W-NEIGH-LOCAL` | warning | The neighbour entry address is local on the same interface, so the box would be told its own address is elsewhere. |
| `W-NEIGH-PROXY` | warning | A published IPv6 neighbour entry needs proxy-ndp on its interface, which is off, so it is not answered. |
| `W-NH-ID` | warning | The nexthop-id is inside the range that automatic ids are handed out from, so it may be refused later if an automatic one has that number. |
| `W-NH-IFACE` | warning | No row defines the nexthop interface, so it is saved and goes in when an interface of that name appears. |
| `W-NH-RESOLVE` | warning | No address on the interface has the gateway in its network, so the nexthop waits until one does. |
| `W-NOTIFY-1` | warning | Setting security=none, so the mail and the password, if there is one, cross the network unencrypted. |
| `W-NTP-10` | warning | A zone in allowed-zones does not allow the NTS-KE TCP port to the box, so its clients cannot set up NTS. |
| `W-NTP-11` | warning | The setting maxchange-offset is set, so chronyd exits when a source moves the clock by more than it allows, more often than maxchange-ignore allows, and restarts with the clock as it was. |
| `W-NTP-12` | warning | The setting local-distance or local-orphan is set while local-clock is off, so they do nothing. |
| `W-NTP-13` | warning | A source key is an MD5 key, and MD5 is broken as a hash; use SHA256 or another unless the server offers nothing else. |
| `W-NTP-2` | warning | An NTS source is configured with nocerttimecheck=0, so a box with no RTC cannot check the server certificate until its clock is set. |
| `W-NTP-3` | warning | Every time source is a hostname, so the clock cannot start without working DNS; add one by address. |
| `W-NTP-4` | warning | An authenticated source is used with authselectmode=mix, so a plain source can still steer the clock; prefer stops that. |
| `W-NTP-5` | warning | Setting nts=yes with the address given as an IP literal, but the NTS certificate names the server, so an address rarely matches. |
| `W-NTP-7` | warning | A zone in allowed-zones does not allow ntp to the box, so its clients cannot reach the server. |
| `W-NTP-8` | warning | The server is enabled with no allowed zone, network or prefix, so nothing can be served. |
| `W-NTP-9` | warning | Setting local-clock=yes with local-stratum below 5 lets clients prefer an unsynchronised clock over real sources. |
| `W-OSPF-IFACE-PATTERN` | warning | An interfaces pattern cannot be matched exactly by the firewall rows, so OSPF or BFD is accepted on more interfaces than BIRD runs on. |
| `W-OSPF-REDIST-BGP` | warning | Redistributing BGP into OSPF with no out-filter may put a full routing table into OSPF. |
| `W-OSPF-REPLAY` | warning | A hello-interval below 5 s leaves cryptographic authentication on OSPFv2 open to replay, as BIRD warns. |
| `W-POOL-1` | warning | The pool has no prefix and no /ipv6/dhcp-client has this pool-name, so whatever takes from it waits. |
| `W-PORT-ADDR` | warning | The interface being made a bridge port has an address, which stops working once it is a port; move it to the bridge. |
| `W-PORT-FLOOD` | warning | The setting unknown-unicast-flood is off, so on the only path to a host this can blackhole it until the bridge learns it. |
| `W-PPP-1` | warning | A PPP client has no LCP echoes, so a session whose far end silently dies is not noticed. |
| `W-PPP-2` | warning | Only pap and mschap1 are allowed, which are weak, and the segment may be shared. |
| `W-PPP-3` | warning | The setting max-mtu and max-mru differ, and the interface MTU is the smaller of the two. |
| `W-PPP-4` | warning | The MTU is below 1280 with IPv6 on, and IPv6 needs 1280, so the kernel takes IPv6 off the interface. |
| `W-PPP-5` | warning | The PPPoE parent interface is a bridge port, so PPPoE on the port itself usually will not see the frames. |
| `W-PPP-6` | warning | Another client on the same parent asks for the same service and concentrator, so both would take the same offer. |
| `W-PPP-7` | warning | The setting active-filter only says what counts as traffic for idle-timeout, which is off, so it does nothing. |
| `W-PPP-8` | warning | With pap allowed, a concentrator, or anything on the segment that answers first, can ask for the password and receive it in clear. |
| `W-PPP-9` | warning | The PPPoE parent interface is of a kind that does not carry Ethernet frames, so PPPoE cannot run over it. |
| `W-QOS-01` | warning | A shaper has no bandwidth set, so it does not shape and the queue builds in the upstream device instead. |
| `W-QOS-02` | warning | The setting autorate-ingress is set on an egress shaper, which cannot see the arriving traffic it estimates from. |
| `W-QOS-03` | warning | Setting nat=yes is set with a flow-mode that is not host-aware, or on zone pairs that are all stateless, so there is nothing for it to look up. |
| `W-QOS-04` | warning | The setting fwmark is set where the mark is not there when CAKE reads it: on an ingress shaper, or with flow offload on. |
| `W-QOS-05` | warning | Setting wash=yes on an egress shaper with a diffserv mode other than besteffort clears DSCP after queuing, so what is downstream loses the markings. |
| `W-QOS-06` | warning | An ingress shaper with ingress-mode=no counts what it drops as not sent, so it shapes below the line rate. |
| `W-QOS-07` | warning | Hardware flow offload is on, so a flow handled in hardware never reaches the host queues and is not shaped. |
| `W-QOS-10` | warning | An HTB has no default-class, so traffic no filter classifies goes to the direct queue, unshaped. |
| `W-QOS-12` | warning | The classes under a parent are guaranteed more between them than the parent own rate, so the guarantee is not real. |
| `W-QOS-13` | warning | The queue type is noqueue on a device with a transmit queue, so packets cannot wait and a busy link drops rather than queues. |
| `W-QOS-14` | warning | Setting multiqueue=no on a device with many transmit queues makes one qdisc serve every CPU traffic, which can cost throughput. |
| `W-RELAY-1` | warning | The setting remote-id-enterprise is 0, but option 37 carries an enterprise number and 0 is reserved. |
| `W-ROUTE-ADVMSS` | warning | The setting advmss only affects TCP from this box, as forwarded traffic is clamped by the firewall. |
| `W-ROUTE-ARP` | warning | The route interface has no address of its own and arp-ignore stops the gateway being answered from another address of the box. |
| `W-ROUTE-CONNECTED` | warning | The route destination overlaps a connected network, so it may take traffic meant for it. |
| `W-ROUTE-FLUSH` | warning | The setting flush-on-withdraw is set but nothing withdraws this route, as it acts only when a check or check-gateway takes the route out. |
| `W-ROUTE-IFACE` | warning | No row defines the interface the gateway is on, so the route is saved and shows interface-missing until one appears. |
| `W-ROUTE-LOOPBACK` | warning | The route sends traffic out a loopback interface, where it is discarded. |
| `W-ROUTE-RESOLVE` | warning | Nothing configured reaches this gateway, so the route waits with gateway-unresolved. |
| `W-ROUTE-SHADOW` | warning | A source-specific route to this destination makes the kernel stop using the one without a source, so traffic from elsewhere takes a less specific route such as the default. |
| `W-ROUTE-SRC` | warning | No row puts the pref-src address on the box, so the route waits until it is local. |
| `W-RULE-BEFORE` | warning | This rule runs ahead of the other rules, and a wide match can capture traffic meant for what they steer. |
| `W-RULE-FAILOPEN` | warning | The routing table this rule looks up has a default through a tunnel, so if the tunnel goes the lookup falls through; lookup-only-in-table would not. |
| `W-RULE-LOCAL` | warning | The setting uid-range and oif only match this box own sockets, and this rule also asks for an arriving interface, so it can never match. |
| `W-RULE-RP` | warning | The rule matches an arriving interface that has rp-filter=strict, which can drop the traffic this rule steers. |
| `W-RULE-UNREACHABLE` | warning | An earlier rule ends the search for everything this one matches, so this rule is never reached. |
| `W-SET-PMTU` | warning | The setting no-pmtu-disc is set to mode 3, which the kernel documentation warns not to enable globally. |
| `W-SET-RA` | warning | The setting accept-ra is set while disable-ipv6 is on, so router advertisements do nothing. |
| `W-SET-RA1` | warning | Setting accept-ra=1 is ignored by the kernel while forwarding is on, so a SLAAC uplink needs accept-ra=2. |
| `W-SET-RANDOM` | warning | The setting addr-gen-mode is a random mode with no stable-secret, so addresses change on every reboot. |
| `W-SET-ROUTED` | warning | A routed-prefix covers a network connected on an interface, so that network traffic would be sent out the uplink as if it were the provider own. |
| `W-SET-SECRET` | warning | The setting stable-secret is written but not used while addr-gen-mode is eui64 or none. |
| `W-SETTINGS-1` | warning | A configured interface kind needs a kernel module that is not loaded while the kernel is sealed, so making it would fail; set preload-modules=all or module-lock=no and restart once. |
| `W-SNAP-1` | warning | A config restore changes users, passwords, keys or tokens, so it is held until you acknowledge it with ack=auth. |
| `W-SNMP-1` | warning | Enabled users have different allowed-from values, and the firewall cannot tell users apart, so each can try to log in from any user sources. |
| `W-SNMP-2` | warning | Setting version=v2c sends the community and the data in the clear. |
| `W-SNMP-3` | warning | The authentication-protocol is MD5 or SHA, or the encryption-protocol is DES, all of which are weak; use a 256-bit SHA or better, and AES. |
| `W-SNMP-4` | warning | The setting allowed-from lists a catch-all address, so any source may try to reach the agent. |
| `W-SNMP-5` | warning | The engine-id changed, so v3 clients that cached the old one have to discover it again. |
| `W-SNMP-6` | warning | Setting security=noauth, so anyone who knows the user name can read the agent. |
| `W-SNMP-7` | warning | A view includes hrSWRun, hrSWRunPerf or hrSWInstalled, so the user can read every process arguments or the installed software. |
| `W-SNMP-8` | warning | There is a trap target but traps is empty, so nothing is sent. |
| `W-SSH-1` | warning | The setting kex-algorithms leaves out every post-quantum hybrid, such as mlkem768x25519-sha256. |
| `W-SSH-2` | warning | The setting allowed-from lists a catch-all address, which does nothing beyond what the zone already allows. |
| `W-SSH-3` | warning | The setting listen-address names an interface no row defines, so sshd listens there only once an interface of that name has addresses. |
| `W-SSH-4` | warning | Setting root-login=key but /system/user/root-key has no enabled key, so root cannot log in yet. |
| `W-SSH-5` | warning | Setting root-login=key but pubkey-auth=no, so root cannot log in. |
| `W-TABLE-ID` | warning | The table-id is inside the range that automatic ids are handed out from, so it may be refused later if an automatic one has that number. |
| `W-TOKEN-1` | warning | Setting expires=unlimited, so the token never expires and a leaked one works for ever. |
| `W-TOKEN-2` | warning | The token holds backup-secrets, so it may take secrets off the box under a passphrase. |
| `W-TRIG-OPEN` | warning | A trigger can open an object, such as a firewall rule or interface, when its conditions are true. |
| `W-TUN-LOCAL` | warning | A tunnel local-address is not one of the addresses configured on this box. |
| `W-UPDATE-HTTP` | warning | An update source is plain http, so the signature gives integrity but nothing is private. |
| `W-UPDATE-PAIR` | warning | This box is one of an HA pair and its peer answers, so update-pair is advised: it updates the standby first, fails over, and updates this box last; ack=pair installs here alone. |
| `W-UPDATE-TRIAL` | warning | A trial install is lost if the box reverts, and installing on one box of an HA pair that can reach its peer needs ack=pair. |
| `W-USER-1` | warning | The setting allowed-address includes a catch-all address, so this account can log in from anywhere. |
| `W-USER-2` | warning | A rollback changes who can log in (users, keys or password hashes come back or go); the preview lists them and they must be acknowledged. |
| `W-USER-3` | warning | The setting lockout-threshold is 0, so with no lockout passwords can be guessed for as long as anyone likes. |
| `W-VETH-DOWN` | warning | The veth is disabled, so both ends go down, the peer has no carrier and nothing on it works. |
| `W-VETH-LOOP` | warning | Both ends of the veth are ports of the same bridge, which makes a loop. |
| `W-VLAN-1` | warning | VLAN 1 is often a peer native VLAN, where tagging may not behave as intended. |
| `W-VLAN-BINDING` | warning | The setting bridge-binding is set on a VLAN whose parent is not a bridge, where it does nothing. |
| `W-VLAN-MVRP` | warning | The setting mvrp is set on an 802.1ad VLAN, but the kernel only registers 802.1Q VLANs, so it sends nothing. |
| `W-VLAN-PARENT-DOWN` | warning | The VLAN's parent interface is disabled, so the VLAN is left down. |
| `W-VLAN-QINQ` | warning | A VLAN stacked on another VLAN needs room for both tags on the parent, so the parent MTU must allow it. |
| `W-VX-ALONE` | warning | The VXLAN has no group, no vtep and no learning, so this interface cannot reach anyone. |
| `W-VX-MTU` | warning | The VXLAN mtu plus its overhead does not fit the underlay MTU. |
| `W-WEB-1` | warning | Setting tls-version=1.2 with a non-AEAD suite in tls-ciphers; prefer GCM or ChaCha20. |
| `W-WEB-2` | warning | An allowed zone is a wan zone, so the internet can reach the web service. |
| `W-WEB-3` | warning | Setting hsts=yes with the box CA certificate, which browsers do not trust until the CA is installed, so they then refuse the page outright. |
| `W-WEB-4` | warning | The setting listen-address names an interface no row defines, so it listens there only once an interface of that name has addresses. |
| `W-WEB-5` | warning | The setting tls-curves is set and leaves out every post-quantum hybrid, such as X25519MLKEM768. |
| `W-WEB-6` | warning | The setting allowed-from for the web service lists a catch-all address, which does nothing beyond what the zone already allows. |
| `W-WEB-7` | warning | The setting listen-address holds an address on no interface in the allowed zones, so nothing can reach it. |
| `W-WEB-8` | warning | Web and api share a port, and one of their connection limits, login-rate or request-log differs, so the shared socket takes the larger limits at accept and holds each request to its own service's. |
| `W-WG-EMPTY` | warning | The peer has no allowed-address, which is valid, but it cannot carry any traffic. |
| `W-WG-MARK` | warning | The tunnel fwmark is set but no routing rule refers to it, so it does nothing. |
| `W-WG-NOPEER` | warning | A route out a WireGuard interface is not allowed by any enabled peer, so the kernel would drop it, reporting Required key not available. |
| `W-WG-OVERLAP` | warning | A peer allowed-address nests with another peer prefix; the kernel uses longest match, but it is often a mistake. |
| `W-WG-PATHMTU` | warning | The tunnel MTU plus 80 bytes of overhead is above what the path to a peer endpoint carries. |
| `W-WG-RESP` | warning | A responder peer endpoint is stored but not programmed, so it has no effect. |
| `W-WG-STALE` | warning | The setting endpoint-stale-after is under the rekey time, so a working tunnel can look stale and a roamed endpoint could be overwritten by what DNS says. |
