# Scaling round 2: commits under load, a full conntrack table, port forwards, a soak, per-source limits, and the rest

Asked for after the first scaling round ([throughput baseline, step 12](throughput-baseline.md#scaling-rule-counts-and-the-rest-of-the-firewall-2026-11-12), A-767 to A-773): what a commit and a reconcile cost while the box forwards and while the connection log runs at 50,000 new connections a second; what the box does when conntrack is full; port forwards at 10, 100 and 250; and a soak of at least two hours.

**In short.** A commit doesn't disturb forwarded traffic: no ping lost in any commit's window, iperf3 steady, every held connection and its conntrack entry kept, every flood connection answered, on both families. Two two-hour soaks found nothing growing and nothing lost that wasn't counted. But the run found four defects, each since fixed (the fourth, 250 port forwards walked line by line, A-819, in [section 3](#3-port-forwards-at-10-100-and-250)):

- **Every commit that changed a pair read the whole conntrack table into the core** to find offloaded flows, flowtable or not (A-816): with 890,000 entries a commit took 3.3 s instead of 0.16 s and the core's memory went from 124 MB to 1.9 GB; under a 50,000-a-second flood, 4.5 to 5.8 s a commit. Now nothing is read without a flowtable, and with one only the offloaded entries: 0.33 to 0.49 s under the same flood.
- **`/firewall/connection print` held the whole table, and a row for each, in the core** (A-817): 131,072 entries took it from 70 MB to 1.8 GB for 5 s, and 1.58 million had it killed by the kernel for memory. Now the table is walked a batch at a time, at most 10,000 rows are answered, and more than that with no `limit` is refused with the count: 0.66 s and 177 MB at 131,072 entries.
- **A full table was silent** (A-818): the image's kernel has no `/proc/net/stat/nf_conntrack`, which was the only place the core read conntrack's counters, so every `stats-` field read 0 and `conntrack-early-drop` could never be raised; and a table full of established connections refuses new ones without moving `early_drop` anyway. Now the counters come from ctnetlink, and the new `conntrack-full` alarm follows `drop`.

**Part B** (sections 6 to 11): A-835's per-source new-connection rate, built and measured, with a WAN default of 25/second:1000 from what busy clients and a fast open/close flood do; what a source refused at its limit costs (the rate as cheap as a drop, the count walking its list: 9 µs at 1,024, up to 55 at 10,000); IPv4 fragments and IPv6 extension headers (no bypass, unreadable ones dropped); floods at the box itself (management reachable throughout, the WAN defaults stopping the SYN flood from one /64 that unlimited put a CPU at 100%); long-lived flows (timers on time, nothing lost; the core's memory rose over half an hour, SCALE-1); DNS bursts (30,000 a second through the box with nothing lost); and the spread of repeated runs. **Part C** (sections 12 to 19): the WireGuard, PPPoE and L2TP paths, both families: a tunnel costs its encapsulation (3 to 15 µs a new connection, bulk throughput a quarter to a half of plain Ethernet's here), and the WAN defaults, NAT, forwards and path MTU discovery work on each as on Ethernet. It found and fixed L2TP flows broken by flow offload (A-842), shapers on WireGuard and PPP sessions reverting their commits (A-843) and a false W-ROUTE-IFACE, and measured that a shaper on a PPPoE session with `auto` offload holds both ways, while listing the port beneath it bypasses its ingress (E-FW-13 stands).

A full table refuses every new connection, the box's own too: a new SSH session to it timed out, and its own pings failed. What it had kept going, an SSH session opened before included. That's the kernel's behaviour, not changed here; how a box could keep its management reachable then is decided as CT-2 (A-821), built and measured in [section 5](#5-per-source-connection-limits-a-821).

## Method

The setup of the first round: three test VMs on one host, the client and server at 6 vCPUs and 4 queues, the router at **4 vCPUs and 4 queues** per virtio port, each network its own VLAN, linux-lts 6.18.60. The core, `flintwall-connlog` and `flintwall-logd` as `run.sh` runs them, the connection log on. *Before* is the build before this round; *after* is the build with its changes. New in [test/lab/throughput/](../../test/lab/throughput/):

- **`hold.c`**: real TCP connections from the many clients behind the client (256 addresses on IPv4, 65,536 on IPv6) to a server process that echoes, held open and checked every few seconds (a byte each way): established and assured on the router, which the kernel's early drop can't take. It counts connects refused or timed out (15 s), connections that died, and echoes missed.
- **`commit.sh`** on the router: timed changes through `flint`, each line the router's clock: a rule added on LAN to WAN and committed, a reconcile (`/system/drift repair`, the periodic pass's own path), the rule removed, a change outside every forwarding pair (the management zone's ping rule's comment), in a loop.
- **`scale2.sh commitload`**: per family, 20,000 held connections; a ping every 2 ms and iperf3 at 2 Gb/s (4 streams of 500 Mb/s) through the router; 15 s quiet, then two rounds of the five changes 4 s apart, then a 0.2 s outage (a table of its own dropping every forwarded packet), which the probes must see: the positive control, and how the router's and client's clocks are lined up. Once alone (*steady*), once with `flood.c` making 50,000 new connections a second through the same router (*flood*); the flood run alone for 30 s first is the reference. `scale2probe.py` counts lost pings and the worst round trip inside each change's window (its start to its end, plus 50 ms) and outside.
- **`scale2.sh ctfull`**: fill conntrack past its maximum with held connections, both families, and look at the box while full and as it drains: new connections through it (1,000 SYNs a family), a new SSH session to it, the held connections and an SSH session opened before, its own new connections (a ping a family from the router), the alarms, the daemons, and the connection view. Nothing is asked of the router over SSH while it's full, as a new session is one of the things refused: `ctmon.sh`, started before, writes a line every 2 s.
- **`scale2.sh dnat`** and **`scale2.sh soak`**: see their sections.

## 1. Commits and reconciles under load

`gen-n100+hold+ct4000000`: 100 filler rules on LAN to WAN and the test's (A-769 folds them into a map), conntrack's maximum 4,000,000. Times are each change's wall time through `flint` on the router, which includes the CLI's own start (about 50 ms). Under the flood conntrack holds 450,000 to 650,000 entries, each closed connection kept 10 s.

| IPv4 / IPv6 | Before: rule added or removed | Before: reconcile | Before: other change | After: rule added or removed | After: reconcile | After: other change |
|---|---|---|---|---|---|---|
| Steady (20,000 held) | 285 to 1,942 / 417 to 2,779 ms\* | 113 to 119 / 111 to 206 | 151 to 152 / 153 to 155 | 192 to 220 / 195 to 312 | 110 to 210 / 111 to 156 | 151 to 167 / 143 to 165 |
| With 50,000 new connections a second | **4,538 to 4,964 / 5,371 to 5,753** | 111 to 334 / 101 to 324 | 141 to 262 / 140 to 486 | **343 to 489 / 329 to 350** | 191 to 333 / 192 to 309 | 248 to 266 / 297 to 380 |

\* The first commit of the steady run came with the reference flood's 590,000 to 660,000 entries still closing: 1.9 and 2.8 s.

What the probes saw, IPv4 / IPv6 (after; before was the same within its spread, its flood runs without the outage, as the slow commits ran past the probes):

| | Pings lost in the changes' windows | Elsewhere | In the 0.2 s outage (the control) | Round trip p99 / max in the windows | Elsewhere | iperf3's slowest second | Held connections lost, echoes missed | Flood answered |
|---|---|---|---|---|---|---|---|---|
| Steady | 0 / 0 | 0 / 0 | 21 / 21 | 1.7 / 8.5, 1.5 / 3.4 ms | 1.1 / 5.7, 0.9 / 14.6 ms | 2,000 Mb/s, every second | 0 of 20,000, 0 | |
| Flood | 1 / 0 | 5 / 5 | 21 / 21 | 3.5 / 44, 3.7 / 32 ms | 4.3 / 105, 4.6 / 57 ms | 1,980 / 2,000 Mb/s | 0 of 20,000, 0 | 99.86 / 99.83% |

- **Nothing a commit does reaches the packet path.** The table is changed chain by chain in one transaction, so established traffic keeps its entries and lines, and the probes saw no more in the windows than outside. The ESTABLISHED entries to the held connections' port were 20,000 before and after every run, and every held connection answered every check. The flood's 0.14 to 0.17% unanswered is the outage's: 0.2 s of 50,000 a second is 10,000 of 6.75 million.
- **The connection log kept up through the commits**: no lost log messages, events or starts, and logd took every record (6,616,010 and 6,737,327 in the flood runs). Its `late-messages` (a second message for a connection already recorded) were 121,000 on IPv4 and 423 on IPv6: the flood's 256 IPv4 sources reuse a tuple of a connection still closing, which IPv6's 65,536 sources don't; the reference flood with no commits had the same rate.
- **The ping was iputils' at 2 ms**, which held back while echoes were outstanding, so the 0.2 s outage lost 21, not 100: a loss of 0.04 s or more shows. The round trip is the client's to the server, so its worst cases include the client's own scheduling.
- **A reconcile is 0.1 to 0.3 s** at 100 rules, under load or not, both builds. It reads the kernel's table (`nft -j`), compares and changes nothing when nothing drifted.

**The defect (A-816).** On every apply that changed a chain of a pair, the firewall subsystem read every conntrack entry into the core (ctnetlink, then a struct each, then sorted) to find offloaded flows in the changed pairs, which a commit has to end as they skip every rule. Without a flowtable nothing can be offloaded, so all of it was for nothing in the usual case. By hand, on the router before the runs, 887,343 unanswered SYN entries: a rule added and committed in 3,388 ms where it took 160 with none, the core from 124 MB to 1.87 GB (high water 2.05 GB), and the same again for the removal; a commit changing no pair, 118 ms. On a box sized as the core sizes conntrack (RAM / 16 KiB) a full table is RAM / 16 KiB entries, so the read's 2 KB each is an eighth of the box's memory again on every commit. The fix reads nothing where the table had no flowtable before the apply, and where it had one, only the offloaded entries, with the kernel filtering the dump on the offload bit (`CTA_STATUS`, Linux 5.15 and later), deleting each by its tuples without a second read. `flush-flowtable` and `offloaded-flows` read the same way.

## 2. A full conntrack table

Two sizes, both families at once, 5,000 held connections a family as the ones the box already had: the configured maximum, `max-entries=131072` (buckets 32,768), filled with 70,000 held connections a family; and the box's own maximum, no `max-entries`, which the core sets from RAM / 16 KiB: 1,538,391 on these 24 GB VMs, with the kernel's 262,144 buckets, filled with 800,000 a family.

**131,072 entries**, before and after (the same in both but for the alarm and the view):

| | Before | After |
|---|---|---|
| Filling: 140,000 connects at 20,000 a second a family | 121,074 held, 18,926 refused (timed out), in 21 s | the same: 121,071 held, 18,929 refused |
| New connections through the box while full, 1,000 a family | 0 answered, both families | 0, both families |
| A new SSH session to the box from the management network | timed out (15 s) | timed out |
| The box's own pings, each family, every 2 s | fail, but for a few that early drop made room for | the same |
| The 10,000 it already had, and an SSH session opened before | every one answered every check; the session carried on with no gap | the same |
| conntrack's counters | `drop` +150,000, `early_drop` +400 (from `conntrack -S`) | the same |
| Alarms | **none** | **`conntrack-full` and `conntrack-early-drop`**, from the next pass until 10 minutes after |
| `/firewall/connection print count-only` | **5.3 s, the core from 113 MB to 1.45 GB** (high water 1.81 GB), and 1 GB still held after | refused in 0.66 s, "131072 connections match, more than the 10000 listed at once", the core at 177 MB |
| `print where dst-port=5201 count-only` (none match) | 5.7 s, high water 1.81 GB | 0.59 s, 177 MB |
| The daemons | core, helper and logd up, the API answering in 3 to 5 ms throughout | the same (one answer in 76 ms) |
| After the 140,000 were closed | new connections answered again **119 s** later | 119 s |

- **A table full of established connections refuses everything new, the box's own included.** The kernel keeps no room for anyone: a SYN to the box's SSH port needs an entry like any other. It doesn't take entries from established connections to make room (`early_drop` skips assured ones), so `drop` counts each refusal, and the kernel's "table full, dropping packet" line is rate-limited. The core's own API, on its Unix socket, isn't tracked and answered throughout; so did an SSH session already open, and the console would have. How a box could keep its management port reachable through this is CT-2, decided in A-821.
- **It was silent before** (A-818): the core read conntrack's counters only from `/proc/net/stat/nf_conntrack`, which the image's kernel doesn't have (`CONFIG_NF_CONNTRACK_PROCFS` is off; `conntrack -S` reads them over ctnetlink), so the `stats-` fields were all 0 and `conntrack-early-drop` could never fire; and with a table of established connections it's `drop` that moves, which nothing watched.
- **Room comes back only as entries time out.** Closing the 140,000 sent each through FIN to `TIME_WAIT`, which holds its entry 120 s; the kernel's early drop doesn't take those either (they're assured), so new connections were refused for 119 s after the close. A shorter `tcp-time-wait-timeout` shortens that; the alarm's text says so now. DRAIN-1 asked whether the box should do it itself; it is left to the operator (A-823).
- **The view** (A-817) is the other half: before, the whole table and a 60-field row for each sat in the core at once, and the CLI filtered what came back. 131,072 entries cost 1.8 GB for 5 s, and the core kept a gigabyte of it; on a 4 GB box, whose default maximum is 262,144, that's most of its memory. Earlier the same day, by hand, `print where dst-port=5201` on 1.58 million unanswered entries ran 64 s and then the kernel killed the core for memory, at 16 GB resident.

**The box's own maximum, 1,538,391 entries**, after only (the view before would be the 1.58-million case above):

| | |
|---|---|
| Filling: 1.6 million connects at 20,000 a second a family | 469,136 IPv4 and 396,861 IPv6 held after 67 s; 320,583 and 398,699 timed out; the table at 1.41 to 1.44 million (94%) |
| conntrack's counters | `early_drop` +38,212 (the fill's own unanswered connects, replaced), `drop` +26 |
| New connections through the box, 1,000 a family | IPv4 1,000 answered, IPv6 524 |
| A new SSH session to the box | 287 ms, as before the fill |
| The 10,000 it already had | 12 of 10,000 died, and half missed a 2 s check while the fill ran, all answering again after |
| Alarms | `conntrack-early-drop` and `conntrack-full` |
| The connection log | 610,855 log messages and events lost during the fill, counted (`lost-log-messages`, `lost-events`) |
| `print count-only` / `print where dst-port=5201` | refused, "1176132 connections match", in 15.8 s; 791 rows in 5.7 s; the core 72 MB before the fill, 195 MB at most |
| After the close | new connections answered again 3 s later |

- **This lab can't hold 1.5 million connections steady.** The client and server held 866,000 sockets each, and checking them all every 10 s, with 40,000 more connects a second, held the router at its limit: a third of the connects timed out, `early_drop` replaced their unanswered entries, so the table never stayed at its maximum and some new connections got through. What it shows is that nothing in the core grew with the table: its memory stayed under 200 MB, the view refused in 16 s instead of being killed, the alarms came up. The connection log lost messages under this load and counted every one.
- **The first try left `buckets` at the previous case's 32,768** with `max-entries` back at its RAM rule: 47 entries a bucket. The router was slower still, and the connection log lost 886,000. A conntrack setting removed stays in the kernel until a reboot: CT-3, decided in A-822. The run above set the kernel's own 262,144 by hand first.

## 3. Port forwards at 10, 100 and 250

`scale2.sh dnat <n>`: on top of one rule, n port forwards a family on the WAN port (`scalegen.sh fwd<n>`), each a dest-nat row with its companion accept, TCP 20000+i on the router's WAN address to 30000+i on a host of its own behind the client (203.0.113.1+i%250 and 2001:db8:c::1+i, which the client answers on); conntrack's close timeout 1 s, so a flood from the server's one address finds its ports free. And the same 250 as one port map's entries, `pmap250`: 250 IPv4 mappings and 250 IPv6 pinholes behind one dest-nat row and one rule. Per case: the commit; one forward added and removed through `flint` over SSH (about 250 ms of it SSH); every forward end to end on both families (`fwdcheck.py`: the server connects to each and reads back the address and port that answered); the deny checks, a port nothing forwards and the first target reached directly, not through its forward, which must get no answer, with the forwards that answered as their positive control; new connections LAN to WAN past the rows (`connrate` at 25,000 and 75,000 a second, µs/conn from the router's busy share at 25,000); new connections through the last forward from the WAN side (a flood from the server at 10,000 and 25,000 a second); and iperf3 through it.

**Correct at every size**: every forward reached its own target and port, 1, 10, 100 and 250 a family, both families, and the IPv6 pinholes of the port map; in every case the unforwarded port and the target reached directly got no answer. iperf3 through the last forward: 20.1 to 22.1 Gb/s on IPv4 and 18.5 to 20.9 on IPv6 at every size, as established traffic walks no rule.

| Forwards a family | Commit (whole case) | One more added / removed | `nat_pre` lines, companion lines, table lines | Through the last forward, µs/conn at 25,000/s (IPv4 / IPv6) | Its setup p50 at 25,000/s (µs) | LAN to WAN, µs/conn at 25,000/s | Router at 75,000/s LAN to WAN |
|---|---|---|---|---|---|---|---|
| 0 | 0.2 s | 421 / 406 ms | 0, 0, 755 | | | 32.6 / 33.0 | 54.9 / 54.7% |
| 1 | 0.2 s | 449 / 418 ms | 2, 4, 777 | 35.5 / 37.0 | 1,745 / 1,778 | 33.3 / 33.6 | 55.1 / 55.2% |
| 10 | 0.2 s | 438 / 429 ms | 20, 40, 975 | 37.8 / 37.6 | 1,819 / 1,867 | 33.9 / 34.1 | 58.7 / 56.0% |
| 100 | 1.1 s | 554 / 557 ms | 200, 400, 2,955 | 54.2 / 58.4 | 3,136 / 3,415 | 37.1 / 38.4 | 64.0 / 64.1% |
| **250** | 3.2 s | 801 / 832 ms | 500, 1,000, 6,255 | **84.0 / 91.8** | **5,531 / 6,400** | **44.8 / 44.2** | **74.7 / 77.1%** |
| 250 as a port map | 2.2 s | 851 / 869 ms | 1, 1, 1,538 (one map) | 36.0 / (pinholes) | 1,736 | 33.1 / 34.1 | 54.4 / 57.1% |

At 10,000 a second through the last forward: 36.4 / 38.0, 39.6 / 39.2, 58.4 / 63.6 and 91.2 / 99.6 µs for 1, 10, 100 and 250, and 36.4 with the port map. Every rate answered 99.8%: the 0.2% is the flood's own, one source address reusing a port still closing.

- **Forwards were a walk, and Flintwall's shape tripled it.** A new connection through a forward walked every forward's `nat_pre` line ahead of its own, both families' (the IPv6 ones come after each IPv4 one, so IPv6 is the dearer), then every companion ahead of its own in the pair's chain, two lines each, the record line repeating the whole match as rule lines did before A-767: about 1,500 lines for the last of 250, 50 to 55 µs. Every other new connection through the box walks `nat_pre` too, to find no forward: 12 µs at 250, a fifth of the router at 75,000 a second. The port map, one lookup, costs nothing that shows at 250 entries.
- **Fixed** (A-819): a run of forwards that match an interface, protocols and ports alone is one map in `nat_pre` and one a family in the pair, as port rules are (A-769), each element going to a chain of the row's own with its lines.
- **The commit** grows with the forwards' rows, 3.2 s for 500 rows with their companions through `flint` from a script, a command a row: the CLI's cost, as the first round found for rules. An incremental commit with 250 there: 0.8 s.

**After the fold** (A-819), the same cases on the final build, with 250 on the build before it run again in the same session as the reference:

| Forwards a family | `nat_pre` lines, WAN to LAN lines, table lines | Through the last forward, µs/conn at 25,000/s (IPv4 / IPv6) | Its setup p50 at 25,000/s (µs) | LAN to WAN, µs/conn at 25,000/s | Router at 75,000/s LAN to WAN | One more added / removed |
|---|---|---|---|---|---|---|
| 250, before (reference) | 501, 1,013, 6,255 | 86.4 / 88.5 | 5,633 / 6,286 | 44.3 / 43.4 | 74.2 / 76.7% | 790 / 800 ms |
| 1 (not folded: fewer than 4) | 3, 17, 777 | 35.2 / 35.2 | 1,745 / 1,757 | 33.0 / 33.3 | 55.8 / 55.6% | 420 / 422 ms |
| 10 | 2, 15, 1,098 | 35.5 / 35.7 | 1,732 / 1,797 | 32.6 / 33.4 | 53.5 / 54.7% | 437 / 429 ms |
| 100 | 2, 15, 4,158 | 36.2 / 35.8 | 1,738 / 1,773 | 32.8 / 33.3 | 54.0 / 54.9% | 520 / 586 ms |
| **250** | 2, 15, 9,258 | **35.0 / 35.7** | **1,703 / 1,729** | **32.8 / 33.9** | **55.7 / 57.7%** | 701 / 744 ms |

- **A new connection through the last of 250 forwards costs what one through a single forward does**, 35 µs of the router's CPU on both families, from 86 and 89, and is set up in 1.7 ms, from 5.6 and 6.3. Every other new connection through the box is back to what it costs with no forwards (32.6 / 33.0 µs, 54.9 / 54.7% at 75,000 a second); at 250 forwards it had cost 12 µs more and 20 points of the router at that rate.
- **Still correct at every size**: every forward reached its own target and port, 1, 10, 100 and 250 a family on both families, and the port nothing forwards and the first target reached directly got no answer. iperf3 through the last forward 20.3 to 22.7 Gb/s, as before.
- `nat_pre` is the map's line and the chain's own; the pair keeps one line a family for every companion. The table grows by a chain a row (9,258 lines at 250, from 6,255), which costs the commit nothing measurable: 3.0 s for the case, as before, the CLI's.
- **The kernel lists the companion map's line without its `meta nfproto`**, which `ip daddr` implies; reconcile compares chains by their lines' comments and the kernel's own hash after the apply, so this isn't drift: the second soak's 120 reconciles with the forwards folded raised no drift alarm.
- The net test `TestForwardsFoldedIntoMaps` checks the same on real traffic, both families: five forwards a family folded, each to its own port, the first of two rows for a port winning, a forward with no companion to a host another forward's companion lets in getting nothing, and one removed from the middle stopping alone. It reads the kernel's table, so it fails with the fold taken out.

## 4. Soak

`scale2.sh soak 7200 gen-n100+hold+fwd10+ct4000000`: two hours of mixed traffic through 100 rules and 10 port forwards a family, conntrack's close timeout 10 s, and through it all: 10,000 held connections a family, checked every 10 s; iperf3 at 500 Mb/s a family; a ping a family every 200 ms; new connections at 5,000 a second, a minute on each family in turn (`soakclient.sh`); and `commit.sh`'s loop, a change every 24 s: a rule added and committed, a reconcile, the rule removed, a reconcile, a change outside every pair. `ctmon.sh` sampled the box every 30 s: conntrack, each daemon's resident memory and open files, the core's API, the alarms, the connection log's counts, and the box's own pings. Run twice: first on the build with A-816 to A-818 (the alarm not yet gated, the forwards not yet folded), then on the final build.

**First soak** (two hours):

| | |
|---|---|
| Commits | 300, none failed: a rule added 199 to 318 ms (mean 223 in the first 12 minutes, 220 in the last), removed 203 to 274, a reconcile 126 / 131 ms (max 180), the other change 164 / 160 (max 230) |
| Held connections | 10,000 a family, every one up and answering every check at the end, none died |
| New connections | 118 one-minute floods, 35,403,519 answered of 35,403,776 sent; setup p99 1.4 to 2.0 ms in every minute |
| Pings | 34,621 a family, none lost; round trip 0.14 / 0.15 ms mean, 4.9 / 10.4 ms worst |
| iperf3 | 500 Mb/s a family in every minute |
| conntrack | 101,000 to 225,000 entries, up and down with the floods' minutes |
| The core | 121 to 148 MB, flat (a quarter-hour mean 133 MB in the first quarter, 136 to 138 after); 22 open files, 21 to 27 when a commit was under way |
| The helper | 20 MB at the start, 279 MB within 3 minutes of the floods' start and 278 to 283 MB after, its high water held (as the first round found, 265 to 333 MB at 50,000 a second); 9 open files |
| logd | 13.9 MB to 15.2 MB over the first half hour, then 15.1 to 15.3 MB; 14 open files |
| The API | answered in 3 to 12 ms |
| The connection log | 35,304,819 records, logd received all but those in flight at the end (305); `lost-log-messages` 0, `lost-starts` 0, `lost-events` 1 (once, 44 minutes in, counted); `late-messages` 98,657: the IPv4 flood's 256 sources reuse the tuple of a connection still closing, which joins the old record, and records plus late messages are every flood connection answered |
| The box's own pings | every one answered, both families |
| Alarms | **`conntrack-full` from the first minute to the end**, with the table at 3 to 6% of its maximum: a false alarm |

- **Nothing grew.** Memory and open files were flat after the first minutes in every daemon, commit and reconcile times the same in the last 12 minutes as in the first, and nothing was lost that wasn't counted.
- **The false alarm** is the first build's: `drop` moved by 48 in the two hours, 1 to 7 every 10 minutes, with the table at 3 to 6%, which the kernel counts when two CPUs race to make one entry, not only when the table is full. A-818 now raises `conntrack-full` only while the table holds 90% of its maximum or more; the full-table case was run again on the final build to show it still fires (below).

**Second soak, the final build** (two hours), the 10 forwards a family folded into maps (A-819) and the alarm gated (A-818):

| | |
|---|---|
| Commits | 300, none failed: a rule added 182 to 272 ms (mean 208 in the first 12 minutes, 218 in the last), removed 199 to 304, a reconcile 109 to 167 (128 / 121), the other change 146 to 208 (159 / 162); no drift alarm with the forwards folded |
| Held connections | 10,000 a family, every one up and answering every check at the end, none died |
| New connections | 118 one-minute floods, 35,403,492 answered of 35,403,776 sent; setup p99 1.3 to 4.0 ms |
| Pings | 34,622 a family, none lost; round trip 0.15 / 0.16 ms mean, 10.7 / 10.2 ms worst |
| iperf3 | 500 Mb/s a family in every minute |
| conntrack | 75,000 to 226,000 entries |
| The core | 121 to 150 MB: 10-minute means 129 MB in the first, then 136 to 142 to the end; 22 open files, 24 to 38 while a commit or the end's reads were under way |
| The helper | 151 MB at the first sample, 270 to 281 MB quarter by quarter after; 9 open files |
| logd | 14.0 to 15.3 MB, quarter means 14.8, 15.0, 15.1, 15.2, 15.1; 14 open files |
| The API | answered in 3 to 11 ms |
| The connection log | 35,302,517 records, logd received all but 512 in flight at the end; `lost-log-messages` 0, `lost-starts` 0, `lost-events` 1 (once, 1 h 31 min in, counted); `late-messages` 101,024, which with the records make up every flood connection answered |
| The box's own pings | every one answered, both families |
| Alarms | **none**, all two hours: `drop` moved by 55 with the table at 2 to 6%, and the gated `conntrack-full` stayed quiet |

- **Nothing grew in either soak.** The core's memory settles within 20 minutes, the helper's at its high water, logd's at about 15 MB; open files are constant; commit and reconcile times are the same in the last 12 minutes as in the first; the API answers as fast at the end.
- **One lost event a soak** in 35 million, counted in `lost-events` both times, so said, not silent. Its cause wasn't chased.
- The soak's forwards were configured and folded but carried no traffic of their own: the port-forward runs above are where traffic went through them.

**`conntrack-full` on the final build, the table full** (`ctfull gen-n10+hold+ct131072 70000` again): raised with `conntrack-early-drop` by the next pass and held while full; new connections, a new SSH session and the box's own pings refused, as before; the 5,000 a family it had all answered every check, and the session opened before carried on with no gap; `print count-only` refused with the count (and that `summary` counts the whole table) in 1.3 s with the core at 180 MB, `print where dst-port=5201` 0.6 s; new connections answered again 120 s after the close.

## 5. Per-source connection limits (A-821)

CT-2's answer: a pair's `source-connection-limit`, a `ct count` per source address or prefix (an IPv4 /32 and an IPv6 /64 by default), 1,024 by default on pairs from a zone with `role=wan`. Measured with the same three VMs, the router at **6 vCPUs and 4 queues** this time (the VMs' own size now; the earlier sections had 4 vCPUs), linux-lts 6.18.60. The fill comes from the client side, LAN to WAN, so the limit was set on that pair (`srclim<N>` in `scalegen.sh`); the WAN default would do the same for a fill from outside. Each case held 500 connections a family before the fill, from the many clients, and kept an SSH session open, as in section 2. `FILLBITS4` and `FILLBITS6` are new in `scale2.sh ctfull`: 0 fills from one address.

**Filling the table, one source and many** (both families at once; "box's pings" is `ctmon.sh`'s ping a family from the router every 2 s while full):

| Case | Fill held, IPv4 / IPv6 | Table at most | New SSH to the box while full | Box's pings while full | New connections through, IPv4 / IPv6 (1,000 SYNs) | Held and the open session | Answered again after the close |
|---|---|---|---|---|---|---|---|
| `max-entries` 32,768, one address a family, 27,000 each, **no limit** | 15,882 / 15,885 (the rest refused, timed out) | 32,768, full | **timed out** (15 s) | failed, both families, but for 2 lucky ones in 40 | 0 / 0 | every one answered, no gap | 118 s |
| The same, **limit 1,024** | 1,022 / 524 | 3,587 | 284 ms | every one answered | 995 / 0\* | every one answered, no gap | 3 s |
| `max-entries` 131,072, the many clients (256 IPv4 addresses, 65,536 IPv6 in one /64), 70,000 each, **no limit** | 65,039 / 65,027 | 131,072, full | answered once in 296 ms (early drop had room from the fill's own timed-out connects) | failed, both families, but for 4 IPv4 of 42 | 0 / 0 | every one answered | 119 s |
| The same, **limit 1,024** | 70,000 / 524 | 73,756 | 297 ms | every one answered | 1,000 / 0\* | every one answered | 3 s |
| The same, **limit 1,024 with an IPv6 /128** (`source-connection-limit-ipv6-prefix=128`) | 65,066 / 65,065 | 131,072, full | **timed out** (15 s) | failed, both families, but for 2 of 46 | 0 / 0 | every one answered | 119 s |

\* The /64 the SYNs come from is the one at its limit: the limit refusing them, as it should, not the table.

- **From one place, the limit keeps the table from filling, and the box reachable.** One address a family filled a 32,768 table and refused the box's own SSH and pings for the two minutes the fill was held and the two after; with the limit, each address held 1,024 (less what it had: the 500 held before shared the /64 on IPv6), the table stayed under 3,600, and SSH, the box's pings and everyone else's new connections were answered throughout.
- **The IPv6 /64 is what makes it a limit on IPv6.** The 65,536 IPv6 clients are one /64, as one host's privacy addresses or one subscriber's network are: by /64 they held 1,024 in all, and the table stayed at 74,000 of 131,072. By address (/128) each held one or two, nothing was limited, and the table filled.
- **From many places, it doesn't help, as decided.** 256 IPv4 addresses at 273 connections each are all under 1,024, so the IPv4 fill held all 70,000 with the limit on; only the table's size bounds that. And with /128 on IPv6, 65,536 sources filled it. A flood from more sources than `max-entries` / limit fills the table whatever the limit, and then the console is the way in (A-821).
- **What it had kept going in every case**, the SSH session opened before included; the alarms were as in section 2.

**What it costs a new connection** (`run.sh connrate`, 10 s a rate, the router's busy share of 6 CPUs, as µs of CPU a connection: busy × 6 / rate; one run a case, ±5%):

| | IPv4 25,000/s | IPv4 50,000/s | IPv6 25,000/s | IPv6 50,000/s | Answered |
|---|---|---|---|---|---|
| No limit | 37.0 µs | 33.1 | 38.2 | 33.4 | 100% |
| Limit 1,024 (/32, /64) | 37.0 | 34.1 | 38.9 | 34.3 | 100%, but IPv6 at 50,000/s 99.80% |
| Limit 1,000,000 (counting, never refusing) | 37.4 | 34.0 | 38.9 | 34.6 | 100% |
| Limit 1,024, IPv6 /128 | 37.4 | 33.8 | 44.4 | 35.9 | 100% |

- **The count costs about 1 µs a new connection**, 0 to 3%, within a run's spread: one set lookup and a walk of the source's own list. Setup p50 1.40 to 1.51 ms with the limit, 1.34 to 1.43 without. Established traffic doesn't reach the line.
- **At 50,000 a second from one /64, 0.2% were refused (981 of 500,000)**: the whole IPv6 flood is one source by /64, and its count, the connections in flight plus closed ones not yet taken off (the kernel takes off at most 8 at each add), went past 1,024 at moments, though fewer than that were open. That's the limit doing what it says for a source with that rate of new connections; a real network that busy from one /64 needs a higher limit.
- **IPv6 by /128** was the dearest, 44 µs at 25,000/s: 65,536 sources are 65,536 set elements made and dropped. Not measured: the cost of a source at its limit being refused many times a second, where each refusal walks that source's whole list (nf_conncount checks each entry against the table); it's bounded by the limit, 1,024 entries by default.

The lab's WAN zone has `role=wan`, so the WAN to LAN pair had the default 1,024 in every case here, and will in any rerun of the sections above. Nothing here comes from that side but replies. Section 3's floods through a forward do, from the server's one address, but each connection closes at once, and closed connections aren't counted, so its count stays near zero.

## 6. A per-source new-connection rate (A-835)

CT-4's answer: a pair's `source-connection-rate`, `ct state new update @set { <source> limit rate over <n>/second burst <b> packets }` in a timed set of its own, with the count's prefixes, family, action, log, size and full-set settings, ahead of the count. Measured on the same three VMs, the router at 6 vCPUs and 4 queues, linux-lts 6.18.60. The rate is set on LAN to WAN (`srcrate<N>s<B>` in `scalegen.sh`), as the floods come from the client's side; the WAN default does the same for a source outside. New in [test/lab/throughput/](../../test/lab/throughput/): **`occ.py`**, whole TCP connections from one address, SYN to FIN both ways, so the router keeps each in `TIME_WAIT` as a real client's would (flood.c's are reset, `CLOSE`, 10 s), paced (`flood`), as pages of objects fetched without keep-alive (`page`), or all at once (`burst`); and **`scale2b.sh`**, which runs this section's and the next ones' cases.

**What a legitimate busy client does, and what the rate does to it** (`scale2b.sh ratelegit`, from one address a family, to an echo server, each connection a request and its answer; refused is what occ.py counted and the router's refusal counter agreed with):

| One source, IPv4 and IPv6 the same | Connections | Fastest | At 50/second:500 | At 25/second:1000 (the default) |
|---|---|---|---|---|
| A page of 100 objects, no keep-alive, 6 at a time | 100 | all in 10 ms | 0 refused | 0 refused |
| The same, 100 at a time | 100 | all in 10 ms | 0 refused | 0 refused |
| A NAT'd office: 30 such pages, one every 4 s (26 a second) | 3,000 in 116 s | 100 in one 100 ms | 0 refused | 0 refused |
| The same, one every 2 s (52 a second) | 3,000 in 58 s | 100 in one 100 ms | 0 refused | **473 / 475 refused** (16%), all after its burst was spent |
| 500 at once | 500 | in 20 ms | 0 refused | 0 refused |

**A fast open/close flood from one address** (`scale2b.sh rateflood`, occ.py at 1,000 connections a second for 130 s, to four ports, conntrack's maximum 1,000,000, its `TIME_WAIT` 120 s):

| | Opened | Refused | Table at most (that source's, all but a handful `TIME_WAIT`) | At the end |
|---|---|---|---|---|
| No rate, IPv4 | 89,994\* | 0 | **77,585** | 60,907 |
| No rate, IPv6 | 116,370\* | 0 | **80,242** | 78,813 |
| 25/second:1000, IPv4 | 4,270 | 125,729 | **3,329** | 2,597 |
| 25/second:1000, IPv6 | 4,237 | 125,762 | **3,323** | 2,576 |

\* The generator kept 1,000 a second for the first 30 s, then slowed and caught up in bursts, its own ports and `TIME_WAIT` the limit (5,000 entries every 5 s while it kept up).

- **The count doesn't see this, and the rate does.** With no rate, one address opening and closing quickly held 78,000 to 80,000 of the table, every one closed: at 1,000 a second a source holds 120,000 for `tcp-time-wait-timeout`, past a 1 GiB box's whole 65,536. With the default it opened its burst and 25 a second after, 1,000 + 25 × 131 = 4,275 against 4,270 and 4,237 measured, and held at most 3,329: 25 a second for 120 s is 3,000, and the burst's own closed ones.
- **The default, 25/second:1000.** One source at it keeps at most 25 × 120 + 1,000 = 4,000 closed entries, under a sixteenth of the 65,536 a 1 GiB box's table holds, the line W-FW-64 draws for the count and W-FW-66 for the rate, so 16 sources at their rate, not one, could fill it. Everything a busy client did passed: a page of 100 objects without keep-alive opened in 10 ms, 500 at once, and an office's 30 pages every 4 s; a browser with keep-alive or HTTP/2 opens a few connections a page, far fewer. 50/second:500 also passed everything, but keeps 6,500 closed entries a source, a tenth of that table, and W-FW-66 would warn about its own default on a box with `max-entries=65536`. What 25 a second holds back is a source opening more than that for longer than its burst lasts, such as the office's pages every 2 s, 52 a second without keep-alive, held after 37 s; a site behind one address that busy, a large NAT or a resolver querying a DNS server here, needs a higher rate on its pair, which W-FW-66 checks against the table.
- **IPv6 by /64**: a household's or a site's devices share one /64's rate, as they share its count.
- **Reruns of the earlier sections meet the default**: the lab's WAN zone has `role=wan`, so its pairs now have 25/second:1000 too. Section 3's floods through a forward came from the server's one address at 10,000 and 25,000 a second, and would now be refused past the burst: a rerun sets `source-connection-rate=off` on WAN to LAN (and acknowledges W-FW-67), as a real port forward that one busy peer uses heavily would need a higher rate.

**What a refusal costs** (`scale2b.sh refusecost`: SYNs from one address at 25,000 and 50,000 a second for 12 s, the router's busy share of 6 CPUs as µs a packet; section 5 left this unmeasured):

| Each SYN, from one source | IPv4 25,000/s | IPv4 50,000/s | IPv6 25,000/s | IPv6 50,000/s |
|---|---|---|---|---|
| Dropped by the pair's default (the reference) | 3.8 µs | 3.7 | 3.6 | 4.0 |
| Accepted, a new connection (answered and reset) | 31.4 | 31.1 | 31.9 | 31.8 |
| Refused by the rate (10/second:10) | 3.8 | 3.7 | 3.6 | 4.0 |
| Refused by the count at its limit, 1,024 held | 9.1 | 8.9 | 8.6 | 8.3 |
| Refused by the count at its limit, 10,000 held | **55.2** | **45.8** | **50.2** | **45.5** |
| Both defaults, count 1,024 held and rate 25/second:1000 | 4.3 | 4.6 | 4.3 | 4.3 |

- **A refusal by the rate costs what a drop does**, about 4 µs: one lookup of the source's element and its bucket. Every refused SYN was counted (the refusal counter 299,903 of 300,032; the rest were the burst).
- **A refusal by the count walks the source's list**: nf_conncount checks each of the source's connections against the table before it can say the source is over, so a refused SYN costs about 8.5 µs at the default 1,024, and 45 to 50 µs at 10,000, more than accepting a new connection, with the busiest CPU at 56% at 50,000 a second from one IPv6 source. That's the cost section 5 couldn't put a number to, and it grows with the count, so a count set much higher than the default makes a source at its limit dear to refuse.
- **The rate ahead of the count is what keeps that cheap on the WAN pairs**: a source sending SYNs faster than 25 a second is refused by the rate before the count walks its list. With both defaults' shape, a count of 1,024 held and the rate at 25/second:1000, the same flood cost 4.3 to 4.6 µs a SYN: the rate refused 294,797 of 300,032, and the count the few hundred to 1,500 the burst let past it.
- **The count isn't exact at its limit**: of the SYNs from a source holding its whole count, the count refused 98.4% at 1,024 (295,331 of 300,032 on IPv4) and 84% at 10,000 (253,258), the rest answered. nf_conncount takes closed connections off a source's list as it walks it, and the flood's own answered connections close at once, so the source dips under its count for moments. A count bounds what a source holds, which these didn't change (its held connections stayed at the count, all answering); it isn't a rate. Not chased further. (The first IPv4 count runs flooded from another address than the holder's, as `hold` with no bits binds its address with the low bit set, and refused nothing: the IPv4 rows are the rerun from the holder's address; IPv6's /64 had made them one source anyway.)

**What it costs a new connection** (`run.sh connrate`, from the many clients, the router's busy share as µs of CPU a connection, one run a case):

| | IPv4 25,000/s | IPv4 50,000/s | IPv6 25,000/s | IPv6 50,000/s | Answered |
|---|---|---|---|---|---|
| No rate | 35.3 µs | 31.8 | 37.0 | 32.0 | 100% |
| Rate 1,000,000/second (counting, never refusing; IPv4 by address, IPv6 by /64) | 36.0 | 32.8 | 37.2 | 32.2 | 100% |
| The same, IPv6 by /128 (65,536 sources) | 36.5 | 32.5 | 49.7 | 35.8 | 100% |
| Rate and count together (1,000,000 each) | 36.5 | 32.9 | 38.4 | 33.0 | 100% |

- **The rate costs about 0.2 to 1 µs a new connection**, within a run's spread (section 5's count: about 1 µs). Setup p50 1.26 to 1.29 ms with it, 1.22 to 1.27 without. Established traffic doesn't reach the line.
- **IPv6 by /128 is the dear case again**: 65,536 sources are 65,536 elements made, each with a bucket, 13 µs more a connection at 25,000 a second; by /64, the default, they're one.

## 7. IPv4 fragments, IPv6 extension headers and fragments

`scale2b.sh frag`: **`frag.py`** on the client builds each case by hand and sends it through the router's LAN port (AF_PACKET, so the client's own stack doesn't touch it), 20 times a case; the server counts what arrives on UDP 7000, which a rule on LAN to WAN accepts (`fragok`), and 7100, which falls to the pair's default drop, by a tag in each datagram. Every case is sent once to each port: what must never happen is a datagram reaching 7100. The router is the WAN-default case with the rule (`gen-n10+hold+fragok`), conntrack on, so the kernel reassembles before the firewall sees a packet (nf_defrag) and fragments again on the way out.

| Case | To 7000 (accepted) | To 7100 (denied) |
|---|---|---|
| IPv4: whole; 2 fragments; 2 out of order; 8 bytes first (the UDP header alone); 9 fragments of 8 bytes | 20 of 20 each | 0 each |
| IPv4: overlapping, a second fragment at offset 0 with the other port's header | 20 of 20 (the first fragment's port) | 0 (both ways round) |
| IPv6: whole; hop-by-hop options; destination options; a type 0 routing header with no segments left; all three chained | 20 of 20 each | 0 each |
| IPv6: atomic fragment (offset 0, no more); 2 fragments; 2 out of order; destination options inside the fragmented part | 20 of 20 each | 0 each |
| IPv6: overlapping, as on IPv4 | 20 of 20 (the first fragment's port) | 0 |
| IPv6: the first fragment holds only destination options, the UDP header in the second (RFC 7112's case) | **0** | 0 |
| IPv6: an unknown extension header (253, experimental) before UDP | **0** | 0 |

- **No bypass.** Nothing reached the denied port in any shape, both families, and every shape the kernel reassembles got the accepted port's verdict. The verdict is on the reassembled datagram: an overlapping fragment that rewrote the port to the other one changed nothing either way round, as the kernel kept the first copy of offset 0 and dropped the duplicate, and the router sends on what it reassembled, so the server can't put it together differently.
- **Fail closed on what it can't read.** A first fragment without the upper-layer header (RFC 7112 says to drop it) and an extension header the kernel can't walk past (253) are dropped: the firewall can't see a port, so no port rule matches, and the pair's default drops it. An operator who needs such traffic writes a rule for that protocol number.
- **Not sent:** IPv4 options, and IPv6 routing headers with segments left. A router forwarding a packet not addressed to it doesn't act on either (a routing header is processed only at the address it's sent to, and the kernel refuses type 0 there), so the verdict is the same as for the shapes above; not measured here.

**What it costs** (`scale2b.sh fragcost`: 20,000 datagrams a second of one case for 14 s, over 4,000 flows the sender cycles through, so this is the cost of a flow's packets after its first, not of new connections; µs of the router's CPU a datagram):

| Case | IPv4 | IPv6 | Busiest CPU |
|---|---|---|---|
| Whole | 7.5 µs | 8.1 | 3.5 / 3.9% |
| 2 fragments | 6.9 | 6.6 | **11.3 / 11.5%** |
| 9 fragments (IPv4) | 15.6 | | **28.3%** |
| Hop-by-hop, destination options and routing headers (IPv6) | | 9.0 | 4.3% |
| Destination options inside 2 fragments (IPv6) | | 6.6 | 12.6% |

- **Reassembly costs little in all, but lands on one CPU.** Two fragments cost no more of the box than a whole datagram, and nine about twice. But the NIC's queues are chosen by a hash that has ports in it, and a fragment has none, so every fragment of these flows reached the same CPU: 11% of one CPU at 20,000 fragmented datagrams a second, 28% with nine fragments each, where whole ones spread at 4%. A fragment flood therefore fills one CPU long before the box: about 175,000 two-fragment datagrams a second on this router, from the share measured. It's the kernel's reassembly and RSS's, not Flintwall's, and the same with no firewall; noted, not changed.
- Extension headers the kernel walks (hop-by-hop, destination options, routing) cost about 1 µs more a packet than none.

## 8. A flood aimed at the box itself

`scale2b.sh selfflood`: from the server, on the WAN side, 50,000 packets a second for 20 s at the router's own WAN address, a family at a time: TCP SYNs to its SSH port, which a rule on WAN to self accepts (`selfssh`, as a box that offers SSH on its WAN might), UDP to the same port (no rule: the pair's default drops it) and ICMP echo requests (no rule: dropped). Each from one address, or spoofed: on IPv4 over 128 addresses of the server's /24 (its upper half), on IPv6 over 65,536 addresses of its /64. Meanwhile, every second, two probes: a TCP connection to the router's management SSH from the client, through the management port; and a TCP connection to its WAN SSH from another source (198.51.100.3, and on IPv6 2001:db8:b:1::3, another /64, routed through the server by `wanroute`). Once with the WAN defaults on the WAN to self pair (A-821's count of 1,024 and A-835's 25/second:1000, the pair having only the rule), once with both off (`selfoff`, a row that turns them off, with W-FW-65 and W-FW-67 acknowledged).

| Flood, 50,000/s for 20 s | With the defaults: the router's CPU a packet | Busiest CPU | Refused by the rate / the count / the default | Table after | Probes, 24 each (management SSH, WAN SSH from another source) | With both off: CPU a packet | Table after | Probes |
|---|---|---|---|---|---|---|---|---|
| SYN to its SSH, one address, IPv4 | 4.3 µs | 5% | 998,692 / 0 / 0 | 92 | 24 / 24 ok | 30.6 µs | 64,018 | 24 / 24 ok |
| The same, IPv6 | 4.7 | 6% | 998,691 / 0 / 0 | 83 | 24 / 24 ok | 31.6 | 64,017 | 24 / 24 ok |
| SYN to its SSH, 128 IPv4 addresses | **32.8** | 40% | 747,921 / 60,325 / 0 | 130,076 | 24 / 24 ok (5 and 60 ms at most) | 17.6 | **785,020** | 24 / 24 ok |
| SYN to its SSH, 65,536 IPv6 addresses in one /64 | **4.3** | 5% | 998,693 / 475 / 0 | **1,058** | 24 / 24 ok | **87.5** | **495,214** | management 24 / 24 (192 ms at most); WAN from another /64 **17 ok, 3 failed, 1.55 s at most** |
| UDP to that port (no rule), one address, IPv4 / IPv6 | 3.8 / 4.1 | 5% | 998,693 / 0 / 1,499 each | 31 / 20 | 24 / 24 ok | 3.8 / 4.0 | 28 / 31 | 24 / 24 ok |
| UDP, spoofed, IPv4 / IPv6 | 4.2 / 4.1 | 5% | 802,220 / 0 / 190,373; 998,693 / 0 / 1,499 | 34 / 32 | 24 / 24 ok | 3.7 / 4.0 | 31 / 24 | 24 / 24 ok |
| ICMP echo (no rule), one address, IPv4 / IPv6 | 2.5 / 2.9 | **11 / 13%** | 998,693 / 0 / 1,499 each | 29 / 31 | 24 / 24 ok | 2.5 / 2.6 | 32 / 34 | 24 / 24 ok |
| ICMP echo, spoofed, IPv4 / IPv6 | 4.0 / 4.2 | 6% | 802,041 / 0 / 190,372; 998,693 / 0 / 1,499 | 35 / 18 | 24 / 24 ok | 3.8 / 3.8 | 32 / 34 | 24 / 24 ok |

- **Management stayed reachable in every case.** The management port's SSH answered every probe, in 0 to 5 ms, but for the unlimited IPv6 SYN flood (192 ms at most); conntrack never filled (`drop` moved by 0 to 213, the early-drop counter by 0), as the largest table, 785,020 half-open entries, was under the box's own maximum (1,538,391 on these 24 GB VMs). On a smaller box the same flood fills the table, and section 2's full table then refuses a new management session too: what the defaults stop here is what keeps that from happening.
- **What the defaults change is the SYN flood at a port the box offers.** Unlimited, each SYN from one address reached sshd and cost 31 µs; from a /64's 65,536 addresses it cost 88 µs a SYN, put one CPU at 100%, left 495,214 half-open entries, and another source's connection to the same SSH failed 3 times in 20 and waited up to 1.55 s. With the defaults the /64 is one source: the rate refused all but its burst, at 4.3 µs a SYN, the table stayed at 1,058 and nothing else noticed. One address alone was refused the same way.
- **What they can't stop is many IPv4 sources**: 128 addresses at 390 SYNs a second each are each over the rate, but each gets its burst of 1,000 first, and the count of 1,024 each, so 190,000 SYNs reached sshd, the table held 130,076 half-open entries, and the router spent 33 µs a SYN, more than with no limits (17.6), as each refusal by the count walks a list of a thousand (section 6). Management and another source were still answered (60 ms at most). The unlimited IPv4 spoofed case was cheaper than the one-address case because sshd's SYN cookies took over and the SYN-ACKs to the spoofed addresses went unanswered, nothing to reset.
- **UDP and ICMP at ports and types nothing accepts cost about 4 µs a packet either way**: dropped by the pair's default with the limits off, refused by the rate (which counts every protocol's new connections) with them on. ICMP echoes from one address land on one CPU (11 to 13%), as the NIC hashes them without ports.
- The pair's default counted 1,499 packets a run with the defaults on: the rate's burst, 1,000, and 25 a second for the 20 s.

## 9. Long-lived flows

`scale2b.sh longlived gen-n10+hold+ct1000000+est120 20000 30`: hours of conntrack's timers compressed into half an hour by `tcp-established-timeout=120` (its default is 5 days): per family, 20,000 held connections that echo a byte every 10 s (*active*) and 20,000 that echo every 600 s (*idle*), from the many clients, for 30 minutes, with conntrack's table, the connection log's counters and each daemon's memory read every 30 s. Loose TCP tracking is on, the default, so a packet of a connection whose entry has gone is taken up again as a new one.

| | Start | After 2 min | 10 min (the idle ones' first echo) | 12 min | 20 / 22 min | 30 min |
|---|---|---|---|---|---|---|
| conntrack entries (ESTABLISHED) | 80,006 (80,001) | 40,004 | 80,003 | 40,001 | 80,004, then 40,001 | 80,003 |
| destroy events the connection log saw | 4 | 39,972 | 40,046 | 80,054 | 80,084, then 120,098 | 120,125 |
| connection records | 80,008 | 80,024 | 120,093 | 120,105 | 160,168 | 200,248 |
| lost events, lost log messages, late messages | 0 | 0 | 0 | 0 | 0 | 0 |
| the core / the helper (MB resident) | 103 / 75 | 134 / 78 | 143 / 90 | 136 / 100 | 155 / 96, then 153 / 105 | 161 / 97 |

- **conntrack's timers keep time, both families**: the 40,000 idle connections' entries went at 2 minutes, as set, and the active ones' never did. Each time the idle ones echoed, every 10 minutes, their entries came back (loose tracking takes up a connection mid-stream as a new one, which the pair's rule accepted) and went again 2 minutes later.
- **The connection log kept up and lost nothing**: a destroy event for every entry that timed out (120,125 at the end, 3 × 40,000 and a few others), a new record for every connection taken up again (200,248: 80,000, then 40,000 a cycle), logd received every record, and no event, message or start lost in the half hour.
- **Nothing died**: all 80,000 connections were up and answering at the end, the idle ones' echoes after each of their entries had gone included (`echo-ok=20000` a family, `dead=0`). With `loose-tcp-tracking=no` an idle one's next packet would be invalid and dropped, as an operator who shortens the timeout should know; not run here.
- **The core's memory rose** from 103 to 161 MB in the half hour, a step with each 40,000 connections taken up again (134, 143, 153, 161 MB), and hadn't settled when the run ended; the helper rose from 75 to about 100 MB and moved both ways after. The two-hour soaks (section 4), with 35 million new connections, held the core at 121 to 150 MB, so this is more likely the Go heap growing to its working size than a leak, but a half hour doesn't show it. Parked as SCALE-1, with a recommendation: run this case for two hours.

## 10. DNS bursts, through the box and to its resolver

`scale2b.sh dnsburst`: 10 s bursts of A (IPv4) or AAAA (IPv6) queries from the client, at 10,000 and 30,000 a second, each query on a socket and source port of its own (`dnsload -fresh`, new here), as a resolver's or a stub's are, 512 at a time. *Through*: to an unbound on the server (any name under the test zone answered from its own data, 4 threads), so every query is forwarded LAN to WAN with an entry of its own. *Box*: to the router's own resolver on its LAN address (`/ip/dns` with `listen-address` and an access row for the LAN, forwarding to the server's unbound, 1,000 names so mostly its cache), LAN to self. The connection log on, as everywhere in the round.

| | Answered | Lost | p50 / p99 / p999 | Router's CPU a query | Busiest CPU | Table at most | Connection records, lost |
|---|---|---|---|---|---|---|---|
| Through, IPv4, 10,000/s | 100,510 | 0 | 140 / 198 / 328 µs | 38.4 µs | 9.0% | 50,949 | 50,956, 0 |
| Through, IPv6, 10,000/s | 100,510 | 0 | 148 / 216 / 404 µs | 39.6 | 9.6% | 50,944 | 50,946, 0 |
| Through, IPv4, 30,000/s | 300,505 | 0 | 156 / 326 / 803 µs | 32.2 | 21.7% | 63,860 | 63,866, 0 |
| Through, IPv6, 30,000/s | 300,502 | 0 | 166 / 550 µs / 5.5 ms | 32.6 | 22.2% | 63,878 | 63,881, 0 |
| To the box, IPv4, 10,000/s | 100,503 | 0 | 114 / 230 / 374 µs | 29.4 | 7.9% | 51,959 | 51,965, 0 |
| To the box, IPv6, 10,000/s | 100,511 | 0 | 114 / 231 / 353 µs | 31.8 | 10.3% | 51,854 | 51,856, 0 |
| To the box, IPv4, 30,000/s | 300,169 | **339** | 67 / 233 µs / 14.6 ms | 23.6 | 19.2% | 64,913 | 64,918, 0 |
| To the box, IPv6, 30,000/s | 300,175 | **334** | 69 / 310 µs / 16.3 ms | 25.2 | 15.8% | 64,921 | 64,924, 0 |

- **Through the box, a burst of 30,000 queries a second, each a new connection, is answered whole on both families**, at about 32 µs of the router a query, what any new connection costs (section 11's 32 µs at 50,000 a second), and a quarter of the router.
- **The connection log kept up**: a record for every connection, logd received every one, nothing lost, no late messages. A record is a connection, not a query: the client's 64,000 source ports come round again inside UDP's 30 s timeout, so about half the queries at 10,000 a second, and most at 30,000, reuse a tuple whose entry is still there and join it. That bounds the table to the sender's ports, as it would be from one real resolver; queries from many hosts would make an entry each, 300,000 for a 10 s burst at 30,000, which section 2 sized against.
- **The box's own resolver answered 10,000 a second whole and lost 0.1% at 30,000**, with its p999 at 15 to 16 ms: its unbound runs one thread (step 13 of the baseline; `num-threads` is `Later`), and a burst at the queue depth overruns its socket, as step 13 measured at 512 in flight. Not a firewall cost: the router's CPU a query was lower than through it.
- The per-source rate (section 6) isn't on these pairs (LAN to WAN and LAN to self, from a zone without `role=wan`); a DNS server here answering a WAN-side resolver would meet the WAN default's 25 a second, so its pair needs a higher rate, as said there.
- **Two lab defects found and fixed in the harness on the way**: the first DNS run's IPv6 and box cases lost every query, as the server's unbound answered from another of its addresses and the router's resolver listened on loopback only (the case had no `listen-address` or access row, as `conf/realbox.flint`'s doesn't either, so the real-box run's resolver served no client). Rerun with both fixed; and `scale2b.sh` now stops a case whose commit was refused (a warning not acknowledged), which had left the router on its bootstrap table for one run, rather than measuring it.

## 11. Variance

The round's figures come from one run a case, read against a spread of about ±5% from the first round. Repeated here in one session, back to back, on the 6-vCPU router: `run.sh connrate gen-n10+hold` five times, and the `rules` case's iperf3 (8 TCP streams, 10 s) in two rounds of five.

| | Runs | Mean | Spread (standard deviation) | Lowest to highest |
|---|---|---|---|---|
| New connection, IPv4 at 25,000/s | 5 | 35.6 µs | 0.2 (0.6%) | 35.3 to 35.8 |
| IPv4 at 50,000/s | 5 | 32.2 µs | 0.1 (0.3%) | 32.2 to 32.4 |
| IPv6 at 25,000/s | 5 | 36.5 µs | 0.5 (1.4%) | 36.2 to 37.4 |
| IPv6 at 50,000/s | 5 | 32.0 µs | 0.2 (0.6%) | 31.7 to 32.3 |
| Setup p50, all of the above | 20 | 1.25 ms | | 1.21 to 1.31 ms |
| iperf3 through `rules`, IPv4 | 10 | 20,615 Mb/s | 553 (2.7%) | 19,867 to 21,834 |
| iperf3 through `rules`, IPv6 | 10 | 20,282 Mb/s | 469 (2.3%) | 19,190 to 20,919 |

- **Within one session a new connection's cost repeats to about 1%**, so the differences section 6 reads (0.2 to 1 µs for the rate) are at the edge of what one run can show, as said there, and the larger ones (13 µs for IPv6 by /128, 9 and 46 µs for a count's refusal) are well outside it.
- **Between sessions it moves more**: the same case measured 35.3 / 31.8 / 37.0 / 32.0 µs earlier in this session (section 6), and section 5's run of it, on another day's host load, 37.0 / 33.1 / 38.2 / 33.4. That's 3 to 5%, the ±5% the round has used; a comparison is only made within a session.
- Throughput through the typical rule set spreads by about 2.5% a run, both families.

## 12. WireGuard, PPPoE and L2TP paths: method

**Part C**: the same measurements as the plain Ethernet sections, with the router's WAN a WireGuard tunnel, a PPPoE session or an L2TP session, both families wherever the path carries both. The router at 6 vCPUs, linux-lts 6.18.60, virtio with 4 queues on both test ports for the runs (its own config, e1000 on `eth2` and no queues, put back after and read back from the guests); the client and the far end with 4 queues too. New in [test/lab/throughput/](../../test/lab/throughput/):

- **`scale2c.sh`**, the driver: `farup`/`fardown` (the path's far end), `pmtu`, `wandef`, `fwd`, `shaper`, `bypass` and `ctfull`, each below. `PATHKIND=wg|pppoe|l2tp|ipoe` picks the router's first fragment (`conf/base-wg.flint`, `base-pppoe`, `base-l2tp`, `base-ipoe`) and its WAN interface; `run.sh` takes `BASE`, `WAIT_WAN` (wait for the session, then the far end's routes back) and `scalegen.sh` takes `WANIF`, so `connrate` and `case` run unchanged over any path, and the NAT, forward and port-map words name the WAN's interface.
- **WireGuard** (`wgpeer.sh`): the server VM as a plain Linux peer. Its addresses 198.51.100.2 and 2001:db8:b::2 move into the tunnel, so everything run.sh sends crosses it; the cable keeps an underlay of its own (198.51.100.128/26, 2001:db8:d::/64), and the router's `wg0` is the `WAN` zone (`role=wan`) with the underlay port in a zone of its own. MTU 1420, keys made for the session on each VM and never kept.
- **PPPoE and L2TP** (`ispd.sh`): a test VM running a Linux accel-ppp server with 6 vCPUs on a VLAN shared with the router's WAN port alone, holding the server's addresses on a dummy behind its sessions, so run.sh's traffic ends there. Sessions from 198.51.100.200-250, a /64 each from 2001:db8:100::/48 by router advertisement; PPPoE on a 1500 port (session MTU 1492), L2TP over an underlay on the same VLAN (the server offered MRU 1420, which the session took). The router's clients are Flintwall's own (`/interface/pppoe-client`, `/interface/l2tp-client` with `underlay-interface`), with a throwaway lab account.
- **`pmtu.py` and `farhop.sh`**: past the far end, a router namespace on a link of a given MTU and a host behind it on 1500 that says MSS 1460, so the client's full-size packets meet the router's WAN MTU and, at 1400, a narrower hop beyond whose "too big" must come back through the router and its NAT. Each transfer is 20 MB, each way, both families, with nothing cached on the client or past the far end. The control drops ICMP "too big" in the router's forward path (a table of its own) and must stall a transfer that needs it.
- **`tunmon.sh`**: a line every 2 s on the router (conntrack, the WAN's addresses, the router's own ping each family), for a full table, when a new SSH session to the router can't be made.
- The plain Ethernet reference, `connrate` and iperf3 to the server VM, ran in the same session, and an IPoE reference through the test ISP VM (IPv4 only: its IPv6 routing back didn't come up in the time and wasn't chased).

## 13. What each path costs

**A new connection** (`run.sh connrate`, from the many clients, 10 s a rate; µs of the router's CPU a connection at 25,000 / 50,000 a second; *routed* is one rule, *NAT* adds a masquerade with `close1` so the ports toward the one server don't fill, as in the first round):

| Path | Routed, IPv4 | Routed, IPv6 | NAT, IPv4 | NAT, IPv6 | Answered |
|---|---|---|---|---|---|
| Plain Ethernet (reference) | 36.5 / 33.0 | 38.6 / 34.2 | 53.0 / 47.0 | 54.0 / 47.9 | 100%, NAT 99.99% at 50,000 |
| IPoE through the test ISP | 37.2 / 34.1 | | 49.9 / 46.8 | | the same |
| WireGuard | 45.4 / 43.0 | 47.3 / 42.2 | 55.2 / 51.1 | 58.6 / 54.6 | the same |
| PPPoE (MTU 1492) | 42.0 / 35.9 | 39.8 / 37.0 | 58.6 / 49.4 | 55.0 / 51.0 | the same |
| L2TP (MTU 1420) | 52.1 / 48.8 | 52.3 / 48.2 | 61.9 / 57.2 | 61.9 / 59.0 | 99.94% IPv4 routed at 50,000, else as above |

**Forwarded throughput** (iperf3, 8 streams, 10 s, mean of 3, Mb/s; the router's busy share and busiest CPU):

| Path, IPv4 / IPv6 | Routed | NAT | NAT with offload (`auto`) | Router busy, busiest CPU (routed) |
|---|---|---|---|---|
| Plain Ethernet | 18,724 / 19,399 | 19,031 / 18,274 | | 22 / 25%, 40 / 47% |
| IPoE through the test ISP | 20,813 / | 19,099 / | 20,029 / | 25%, 40% |
| WireGuard | 4,717 / 4,379 | 4,604 / 4,317 | 4,601 / 4,345, every flow offloaded | 33 / 31%, **83 / 78%** |
| PPPoE | 9,412 / 8,789 | 8,638 / 7,214 | 8,724 / 8,410, every flow offloaded (on `ppp0`) | 40 / 38%, 60 / 68% |
| L2TP | 4,433 / 4,020 | 4,245 / 4,091 | **1,112 / 0 before A-842**; 4,141 / 4,160 after, not offloaded | 28 / 27%, **100 / 85%** |

- **A new connection through a tunnel costs its encapsulation, 3 to 15 µs over plain Ethernet**: PPPoE least (3 µs at 50,000 a second), WireGuard 9 µs (its SYN, SYN-ACK and reset each encrypted or decrypted), L2TP 15 µs. Every path answered every connection at 50,000 a second, both families, so none is near the router's ceiling here; L2TP's 48 µs would put it at about 125,000 a second on 6 CPUs.
- **Bulk throughput is the encapsulation's, not the firewall's.** WireGuard runs at a quarter of plain Ethernet, with one CPU at 78 to 83% (one tunnel is one UDP flow, so one receive queue); L2TP likewise, its busiest CPU at 85 to 100%; PPPoE at half, as `ppp0` has no segmentation offload and carries 1492-byte packets one at a time. NAT and the rules cost what they cost on plain Ethernet, within the spread.
- **Flow offload doesn't speed a tunnel up** in these VMs (WireGuard 4.6 Gb/s either way, its busiest CPU 83 to 72%; PPPoE the same within the spread), as the crypto or the PPP device is the limit, not the forward path.
- **The connection log kept up on every path**: no lost log messages or starts in any run; `lost-events` (written from the log message, still recorded) at most 65 in a 500,000-connection NAT run, as on plain Ethernet in the same session (55 / 65); `late-messages` are the IPv4 generator's reused tuples, the same on every path.

## 14. MTU, MSS and path MTU discovery

`scale2c.sh pmtu`, NAT on (masquerade, both families), with no clamp and with `mss-clamp=pmtu` on the WAN's own interface. *Router's* is the router's own "too big" for its WAN's MTU; *far* is a 1400 hop past the far end, whose "too big" crosses the router and its NAT back to the client.

| Path (WAN MTU) | No clamp: the path MTU the client learned, and the MSS it then sent with (IPv4 / IPv6) | Far 1400 hop, no clamp | Clamped (`pmtu`), MSS both ways | Control: forwarded "too big" dropped |
|---|---|---|---|---|
| WireGuard (1420) | 1420, MSS 1368 / 1348 | 1400 learned, both families, every transfer finished | 1368 / 1348, no "too big" needed | upload to the far host **stalled**, both families (9 to 11 "too big" dropped a run; IPv4's in a rerun, after the client's cached path MTU had hidden it the first time); download finished |
| PPPoE (1492) | 1492, MSS 1440 / 1420 | 1400, both | 1440 / 1420 | stalled, both (17 to 19 dropped a run) |
| L2TP (1420) | 1420, MSS 1368 / 1348 | 1400, both | 1368 / 1348 | stalled, both (17 to 19 dropped a run) |

- **No black hole on any path.** Without a clamp every transfer finished both ways on both families, the client learning the WAN's MTU from the router's own "too big" and the far hop's 1400 from its "too big" through the router's NAT: RELATED ICMP errors are let through, NAT'd back, on IPv4 and IPv6 alike. The control shows the check can fail: with those forwarded errors dropped, the upload past the 1400 hop stalled for its 20 s on every path, both families, while the router's own errors (output, not forwarded) still passed.
- **`mss-clamp=pmtu` on a tunnel's or session's interface clamps both directions to that interface's MTU**, so nothing needs the router's own error; a narrower hop further on still needs path MTU discovery, which worked.
- **Not measured**: RFC 4638's 1500-byte PPPoE session on a 1508 port, as the lab's virtio NICs stop at 1500 and the script's MTU line matched no row without saying so (SCALE-2).

## 15. The WAN defaults, NAT and forwards on a tunnel's WAN

`scale2c.sh wandef` and `fwd`: the WAN zone is `wg0`, `ppp0` or `l2tp0` with `role=wan`, so A-821's count (1,024) and A-835's rate (25/second:1000) apply to WAN to self and WAN to LAN with no setting of their own.

| Path, IPv4 / IPv6 | One far address, 200 new connections a second for 20 s at the router's SSH (the rate) | Another far address, once a second | 1,100 held from one far address through a forward (the count) | Another address through it | 10 forwards a family, `fwdcheck.py` |
|---|---|---|---|---|---|
| WireGuard | opened 1,521 / 1,520, refused 2,478 / 2,479 | 24 of 24 / 24 of 24 | 1,024 up, 76 refused / the same | 3 of 3 / 3 of 3 | all correct, the unforwarded port and the target reached directly no answer, both |
| PPPoE | 1,524 / 1,519, refused 2,475 / 2,480 | 24 / 24 | 1,024, 76 / the same | 3 / 3 | the same |
| L2TP | 1,520 / 1,514, refused 2,479 / 2,485 | 24 / 24 | 1,024, 76 / the same | 3 / 3 | the same |

- **The defaults follow the WAN zone onto any interface**, the session's or the tunnel's: the rate let one address its burst and 25 a second (1,000 + 25 × 21 = 1,525, against 1,514 to 1,524 opened), the count held one address at 1,024, the refusals counted by the pair's counters, and another address, the positive control, was answered throughout. IPv6 by /64, as on Ethernet.
- **Forwards on a PPP session's address** follow it across reconnects (each case reconnected and got a new address of each family), folded into maps as on Ethernet (A-819). The first PPPoE run's IPv6 forwards answered none because the client had no route back to the ISP's end of the session, a lab fault; with it, all ten.

## 16. Shaping and flow offload on each path

`scale2c.sh shaper` (iperf3 out through the path, 4 streams, 20 s, a CAKE shaper on the WAN's interface) against [qos.md's "Shaping and flow offload"](../spec/settings/qos.md#shaping-and-flow-offload):

| Path, IPv4 / IPv6 (Mbit/s) | Shaper, offload off | Shaper, offload on, `flow-offload-devices=auto` | The same with the devices listed (`eth1,eth2`) | `attach-to-lower` (on `eth2`), listed |
|---|---|---|---|---|
| WireGuard, 500 | 481 / 475 | 481 / 474, flows offloaded, the flowtable holding `wg0` | | |
| PPPoE, 300 | 289 / 285 | 289 / 285, flows offloaded on `ppp0`, N-QOS-01 | **refused, E-FW-13** | 285 / 281, offloaded |
| L2TP, 300 | 289 / 285 | **10.9 to 39.5 before A-842**; 289 / 285 after, not offloaded | before: 16.5 / 36.6 | refused: no device beneath (right) |

- **WireGuard: the shaper holds with offload**, as qos.md said from the code: the flowtable transmits on `wg0` and its qdisc runs.
- **PPPoE: E-FW-13 and N-QOS-01 hold**, and the reading of the code was half right. With `auto` the flowtable holds `ppp0` itself (the code climbs only VLANs to their parent), its flows are offloaded on it, and both an egress CAKE and a 300 Mbit/s ingress policer on `ppp0` held (289 / 285 out, 206 / 217 in). With `eth2` listed, which E-FW-13 refuses beside a shaper, so set by hand: the egress CAKE on `ppp0` still held, on this kernel, but the ingress policer was **bypassed**, 5.8 / 7.1 Gb/s through a 300 Mbit/s limit that saw 9 packets. So the rule is needed, for the ingress side; qos.md now says what was measured, and N-QOS-01's text for a PPP session says its flows are offloaded on the session interface and stay shaped.
- **L2TP: offload broke the path, fixed (A-842).** With offload on a pair whose WAN was the L2TP session, the flows were marked `[OFFLOAD]` and lost most of their packets: 1.1 Gb/s on IPv4, nothing on IPv6, and a 300 Mbit/s shaper let 10 to 40 through. The compiler now keeps every L2TP session's flows off the flowtable (`TestL2TPFlowsStayOffTheFlowtable`, its control the same pair with no L2TP client); measured after: 4.1 / 4.2 Gb/s, no flow offloaded, the shaper at 289 / 285.
- **Found on the way and fixed (A-843):** a shaper on a WireGuard tunnel could never be committed (the QoS subsystem ran before the tunnel existed, found no `wg0`, and the commit's check then saw `wg0` without its qdisc and reverted it), and a shaper on a PPP session reverted its commit whenever the session came up between the apply and the check (one PPPoE run in two). The tunnel is now made before QoS runs (`TestTunnelIsMadeBeforeItsShaper`), and a session interface's qdisc drift at the check is reported, not reverted, as the session's own reconcile puts it on (`TestASessionsLateShaperDoesntRevert`). QOS-1's `TestQoSFollowsPPP` failure in the full suite, a first commit reported `reverted`, may be the same race.

## 17. A full table on a tunnel's or session's WAN

`scale2c.sh ctfull`: `max-entries` 16,384, filled with 10,000 held connections a family through the path (NAT on), then the tunnel or session ended from the far side while full, then the fill closed. The router's view from `tunmon.sh`:

| Path | While full | The far end ends it, the table full | After the fill closed |
|---|---|---|---|
| WireGuard (the peer removed and put back, a new handshake) | 16,384; the router's own pings fail, both families (as section 2) | the held connections all kept answering: the tunnel's UDP flow has its entry, and the handshake rides it | drained in 2 minutes |
| PPPoE (the server ends the session) | the same | back in 3 to 4 s with new addresses on both families: discovery, LCP and IPCP aren't IP, so need no entry. The masquerade's entries went with the old address (the table fell to 1), so the held connections died, as any would with a new address | normal |
| L2TP (the same) | the same | IPv4 back in 4 s, IPv6 in 7 s; the old session's NAT'd entries went with it (the table fell to 2), which made room for the tunnel's own new UDP entry | normal |

- **A full table didn't keep a PPP WAN down** here, but only because a masquerade's entries go with the session's address and empty the table. A routed WAN (no NAT) keeps its entries: an L2TP redial then needs a new UDP entry from a full table, which section 2 shows is refused until room comes back; not run. A-821's per-source limits are what keep one LAN source from filling it.

## 18. The independent peer: a functional pass

Flintwall's PPPoE and L2TP clients against an independent server implementation (a peer VM, 1 vCPU and speed-capped, so functional only), the router's WAN on the peer's VLAN, rolled back to its saved state afterwards:

- **PPPoE**: up; IPv4 192.0.2.50 from the peer's pool; IPv6CP up with link-local addresses; the peer sends no router advertisement, so `add-default-route6` made the default, and a `/ipv6/dhcp-client` on `ppp0` took a delegated /64 that went on the LAN (`from-pool`). The client reached the peer by IPv4 through the masquerade and by IPv6 from the delegated prefix, with no NAT66. With `masquerade family=both` IPv6 failed with nothing said, as the session had no global address to masquerade to (SCALE-3). Verdicts: the peer's ping of the router's WAN address and of a LAN host's delegated address both dropped by the pairs' defaults; with a rule on WAN to self and one on WAN to LAN, both answered (the positive control); the rules removed, both dropped again.
- **L2TP** (over an underlay address given to the peer for the pass): up; IPv4 192.0.2.49; IPv6CP link-local (no prefix offered on L2TP); MTU 1450, the client's `auto` over IPv4, which the peer took (accel-ppp had offered 1420); the client reached the peer through the masquerade; the peer's ping of the router dropped, then answered with the WAN to self rule.

## 19. Part C in short

Every path answered every new connection at 50,000 a second on both families, with the connection log losing nothing it didn't count; a tunnel costs its encapsulation, 3 µs a connection (PPPoE) to 15 (L2TP), and bulk throughput is the encapsulation's (WireGuard and L2TP about 4.5 Gb/s on one CPU, PPPoE 9). The WAN defaults, NAT and forwards work on a tunnel's or session's interface as on Ethernet, both families. Path MTU discovery works through every path and its NAT with or without a clamp, and its control stalls. Four defects found and fixed: L2TP flows through the flowtable (A-842), a shaper on a WireGuard tunnel never committing and one on a PPP session reverting at random (A-843), and W-ROUTE-IFACE calling a route through a PPP client's interface one through an undefined interface. Three parked (SCALE-2 to SCALE-4). The full sharded net suite on the fixes (4 VMs): 388 passed, 8 failed, 44 skipped; the failures the known ones (`TestRatesMatchWhatWasSent`, `TestEverySetting`, `TestDiskReadsTheRealDisks`, `TestCheckControlsItsRoute`, `TestAddonBindHook`, and `TestHACoreRestartKeepsRole` and `TestHAFailoverKeepsFlows` on VMs without the patched conntrack library) and `TestDHCPv4ClientOptions`, a `dhcpcd -k` that didn't exit in time, which passed 2 of 2 alone. `TestQoSFollowsPPP` and `TestQoSHTBPriorityUnderLoad` (QOS-1) passed in the full suite.

## Caveats

- **One run a case**, on a shared host, as in the first round: CPU figures move by about ±5% between runs. Before and after were measured in the same session where they're compared.
- **The lab's own limits.** The client and server are VMs on the same host as the router; at 1.6 million held connections they, not the router alone, set what got through (section 2). The floods come from one address on IPv4 (256 in the commit runs) and reuse tuples of connections still closing, which shows as the connection log's `late-messages` and as 0.2% unanswered through a forward.
- **The ping's 2 ms** was iputils' pacing, which holds back while echoes are outstanding: the 0.2 s outage lost 21 echoes, not 100, so a gap shorter than about 40 ms could go unseen. The flood and the held connections' checks would have seen one.
- **A conntrack setting removed stays in the kernel** until a reboot (CT-3, decided in A-822): each case here set the sizes and timeouts it needed, and the one run that didn't is said where it's reported.
- **Part C's far ends are VMs on the same host**: the WireGuard peer and the test ISP decrypt, decapsulate and answer on the same CPUs the router uses, so the tunnels' throughput is the pair's, and the router's busiest CPU (one tunnel is one flow) the clearer figure. One run a case, as above; the PPPoE and L2TP cases each reconnected their session, so each had a new address.

## How to run it

From the repo's top in Git Bash, as for the first round (`run.sh setup` first, which copies and builds `hold` and `flood`):

```sh
export CLIENT=root@<client> ROUTER=root@<router> SERVER=root@<server> FLINTWALLD=... FLINT=... CONNLOG_HELPER=... FLINTWALL_LOGD=...
OUT=<dir> bash test/lab/throughput/run.sh setup
# 1. commits and reconciles under load, both families
OUT=<dir> bash test/lab/throughput/scale2.sh commitload gen-n100+hold+ct4000000
# 2. a full table: max-entries 131,072, and the box's own maximum with the kernel's bucket count
OUT=<dir> bash test/lab/throughput/scale2.sh ctfull gen-n10+hold+ct131072 70000
OUT=<dir> FILLSECS=150 FULLHOLD=60 CTPREP='sysctl -w net.netfilter.nf_conntrack_buckets=262144' bash test/lab/throughput/scale2.sh ctfull gen-n10+hold 800000
# 3. port forwards, and the same as a port map
for n in 0 1 10 100 250; do OUT=<dir> bash test/lab/throughput/scale2.sh dnat $n; done
OUT=<dir> PMAP=1 bash test/lab/throughput/scale2.sh dnat 250
# 4. the soak
OUT=<dir> CTPREP='sysctl -w net.netfilter.nf_conntrack_tcp_timeout_close=10' bash test/lab/throughput/scale2.sh soak 7200 gen-n100+hold+fwd10+ct4000000
# 5. per-source limits (A-821): one source, then many, limit off and on; then the cost a connection
OUT=<dir> HOLDE=500 FILLBITS4=0 FILLBITS6=0 bash test/lab/throughput/scale2.sh ctfull gen-n10+hold+ct32768 27000
OUT=<dir> HOLDE=500 FILLBITS4=0 FILLBITS6=0 bash test/lab/throughput/scale2.sh ctfull gen-n10+hold+ct32768+srclim1024 27000
OUT=<dir> HOLDE=500 bash test/lab/throughput/scale2.sh ctfull gen-n10+hold+ct131072+srclim1024 70000
OUT=<dir> HOLDE=500 bash test/lab/throughput/scale2.sh ctfull gen-n10+hold+ct131072+srclim1024+srclimp6-128 70000
for c in gen-n10+hold gen-n10+hold+srclim1024 gen-n10+hold+srclim1000000 gen-n10+hold+srclim1024+srclimp6-128; do OUT=<dir> RATES="25000 50000" bash test/lab/throughput/run.sh connrate $c; done
# Part B (sections 6 to 11), after `scale2b.sh setup` (DNSLOAD names a linux/amd64 build of test/lab/throughput/dnsload)
# 6. the rate: busy clients and a flood from one address, what refusals cost, the cost a connection
OUT=<dir> bash test/lab/throughput/scale2b.sh ratelegit gen-n10+hold+srcrate25s1000
for c in gen-n10+hold+ct1000000 gen-n10+hold+ct1000000+srcrate25s1000; do OUT=<dir> bash test/lab/throughput/scale2b.sh rateflood $c 1000 130; done
OUT=<dir> bash test/lab/throughput/scale2b.sh refusecost gen-n10+hold 5310 0 25000,50000          # and 5301 0; srclim1024 5301 1024; srclim10000 5301 10000; srcrate10s10 5301 0
for c in gen-n10+hold gen-n10+hold+srcrate1000000s1000000 gen-n10+hold+srcrate1000000s1000000+srcratep6-128; do OUT=<dir> RATES="25000 50000" bash test/lab/throughput/run.sh connrate $c; done
# 7. fragments and extension headers
OUT=<dir> bash test/lab/throughput/scale2b.sh frag gen-n10+hold+fragok 20
OUT=<dir> bash test/lab/throughput/scale2b.sh fragcost gen-n10+hold+fragok 20000 14 v4-plain-ok,v4-frag-ok,v4-manyfrag-ok,v6-plain-ok,v6-frag-ok,v6-chain-ok,v6-dstfrag-ok
# 8. floods at the box, with the WAN defaults and with them off
for k in syn udp icmp; do for sp in 0 16; do
	OUT=<dir> bash test/lab/throughput/scale2b.sh selfflood gen-n10+hold+selfssh+wanroute $k $sp 50000 20
	ACK=W-FW-01,W-ADDR-IFACE,W-FW-65,W-FW-67 OUT=<dir> bash test/lab/throughput/scale2b.sh selfflood gen-n10+hold+selfssh+wanroute+selfoff $k $sp 50000 20
done; done
# 9. long-lived flows; 10. DNS bursts; 11. variance
OUT=<dir> bash test/lab/throughput/scale2b.sh longlived gen-n10+hold+ct1000000+est120 20000 30
for w in through box; do for r in 10000 30000; do ACK=W-FW-01,W-ADDR-IFACE,W-DNS-1 NODHCP=0 OUT=<dir> bash test/lab/throughput/scale2b.sh dnsburst gen-n10+hold+dns $w $r 10 512; done; done
for i in 1 2 3 4 5; do OUT=<dir> RATES="25000 50000" LABEL=var$i bash test/lab/throughput/run.sh connrate gen-n10+hold; done
# Part C (sections 12 to 19), after `run.sh setup`, with FLINTWALL_HOOK (a linux/amd64 flintwall-hook) and
# CORE_EXTRA="--hook /root/tp/flintwall-hook"; SERVER is the path's far end: the server VM for
# WireGuard, the test ISP VM (test/lab/make-isp-vm.sh) for the rest, whose harness files are copied as setup does
PATHKIND=wg OUT=<dir> bash test/lab/throughput/scale2c.sh farup
for k in wg pppoe l2tp; do   # each with its far end up (farup), BASE=base-$k (base-wg wgpeer for wg), WAIT_WAN and WANIF its interface
	OUT=<dir> RATES="10000 25000 50000" bash test/lab/throughput/run.sh connrate gen-n0+ct4000000 connrate gen-n0+nat1+close1+ct4000000
	OUT=<dir> RUNS=3 bash test/lab/throughput/run.sh case gen-n0+ct4000000 case gen-n0+nat1+ct4000000 case gen-n0+nat1+offload+ct4000000
	PATHKIND=$k OUT=<dir> bash test/lab/throughput/scale2c.sh pmtu gen-n0+nat1+pmtu pmtu gen-n0+nat1+pmtu+clamppmtu wandef gen-n0+nat1+selfssh+fwd1 fwd gen-n0+nat1+fwd10 10
	PATHKIND=$k OUT=<dir> bash test/lab/throughput/scale2c.sh shaper gen-n0+nat1+shape300 20 shaper gen-n0+nat1+offload+shape300 20 shaper gen-n0+nat1+offload+ftlist+shape300 20
	ACK=W-FW-01,W-ADDR-IFACE,W-FW-64,W-FW-66 PATHKIND=$k OUT=<dir> bash test/lab/throughput/scale2c.sh ctfull gen-n0+nat1+hold+ct16384 10000
done
```

On Windows, `PY=python` names the Python that reads the probes. A run's raw output, the probes' files and `ctmon.sh`'s lines, is in `OUT`. Nothing is left running: each holder, listener and loop has its pid file and is stopped by it.
