# Log search: what it costs, before and after (A-834)

Logd's disk search read each whole file into memory, parsed files older than the filter's `since`, and kept every match before trimming to `limit`. The change (A-834) streams each file a line at a time, keeps only the newest `limit`, skips rotated files last written before `since`, and reads on a thread of its own at `SCHED_IDLE` with idle I/O priority, one search at a time. This is what was measured, and what wasn't.

## Where

- A test VM: 2 vCPUs, 2 GiB, Alpine, kernel 6.18, its disk a virtual disk. Static musl builds of `flintwall-logd`: before the change ("before") and after it ("after").
- The tests that measured are in [internal/logd/search_linux_test.go](../../internal/logd/search_linux_test.go): `TestMeasureMemoryPerLine` and `TestMeasureSearch`, run with `LOGD_MEASURE=1` and `LOGD_BINARY` set to each build. They're skipped otherwise.
- Firewall-shaped lines, as logd makes them from NFLOG: `action`, `rule`, `zone-pair`, `in`, `out`, `proto`, `src`, `spt`, `dst`, `dpt`, `len`, `ttl` (or `hlim`), `flags`, `ct`. Half are IPv4 (192.0.2.0/24 to 198.51.100.0/24) and half IPv6 (2001:db8::/32). A line is about 380 to 420 bytes of JSON.

## Memory per line in a memory action

A logd with one memory action of N lines, filled twice over (so the ring is full and has been written over), against one of a single line filled the same way. Resident memory, `VmRSS`:

| Lines | IPv4 lines | IPv6 lines | Half of each |
|---|---|---|---|
| 1,000 | 734 bytes a line | 746 | 742 |
| 65,535 | 707 bytes a line, 45.3 MiB in all | 732, 46.8 MiB | 720, 46.0 MiB |

About 720 bytes a line, so a memory action at the 65,535 ceiling (which stays) holds about 46 MiB. That's the `Entry` struct and its strings, and the allocator's overhead. The catalogue's `memory-lines` row says so.

## A search over 5 files of 50 MiB

There are 670,327 lines over five days, in `log.4` to `log` as a disk action leaves them, each file's mtime at its last line. Four searches, each first with the page cache dropped and then again:

- broad: every firewall line, the default limit of 1,000
- narrow: one destination address, which is in 34 lines
- the last hour, by `since`
- the whole history: every line, the most a read gives, 100,000

Wall time is at the client. CPU is logd's user and system time. Peak is `VmHWM`, reset before each search (`clear_refs` 5). Results are for the warm cache:

| Search | Before: time, CPU, peak | After: time, CPU, peak |
|---|---|---|
| broad (1,000 found) | 1.38 s, 1.36 s, 828 MiB | 0.78 s, 0.77 s, 8.4 MiB |
| narrow (34 found) | 1.28 s, 1.28 s, 66 MiB | 1.08 s, 1.07 s, 7.4 MiB |
| last hour (1,000 found) | 0.77 s, 0.76 s, 73 MiB | 0.16 s, 0.16 s, 8.4 MiB |
| whole history (100,000 found) | 1.99 s, 1.46 s, 828 MiB | 1.57 s, 0.98 s, 162 MiB |

- logd at rest was about 7 MiB with either build.
- The cold-cache runs were within 10% of the warm ones for both builds. Dropping the VM's page cache didn't make the reads slow, as the hypervisor caches the virtual disk itself. So these are parse-bound numbers. A box reading from its own disk for the first time will be slower by what the disk takes, for both builds alike.
- After, the peak of a broad search is the read buffer (256 KiB), a line, and the newest 1,000 entries. Before, it was every match. The narrow search before held the largest file whole (50 MiB). The last hour skips the four rotated files and reads only the file being written.
- The whole history after still holds 162 MiB. That's the 100,000 entries found, and their encoded reply, held at once by the reply's writer. It's bounded by the most a read gives, and it's what a client asking for 100,000 lines gets. The choice was to stream the reply rather than lower the most a read gives (A-837, below).

## A read's reply written as it's encoded (A-837)

A whole-history read peaked at 162 MiB because the 100,000 entries found and their encoded reply (40 MB of JSON) were held at once. Now:

- The reply is written in 64 KiB pieces as each entry is encoded, and each entry is let go once written. The bytes are the same as before, so the core's client reads it unchanged: one line, `{"id":N,"entries":[...]}`. That a reply was cut off shows to it as the connection closing part way through a line.
- One action's entries are no longer copied into a second list to be merged, and the sort needs no room of its own (ids are unique by then, so an unstable sort gives the stable one's order; it took about 13 MB at 100,000).
- An entry a search keeps lets go of the room the JSON reader reserves for an entry's fields (512 bytes and 16 indexes, for a connection record's). That was about 400 bytes an entry, 40 MB at 100,000, and it's why the first build of this change still peaked at 130 MiB. The ring a search keeps its newest `limit` in grows by doubling but never past `limit`.
- The disk search's turn is held until the reply is written, so one search's entries are held at a time (before, a turn ended when the search did, and any number of slow readers could each hold a reply). The reply has 10 s from its first byte; a reader that hasn't taken it by then is cut off, counted in `read-replies-cut`, and said in logd's log at most once a second. The core's client gives up on a whole call at 10 s, so nothing it's waiting for is cut.

The floor is the entries themselves: a match can't be given until no later one can push it out of the newest `limit`, which is when the scan ends. Holding less means keeping each match's place in its file and reading it again (parked as LOGSEARCH-3).

Measured on the same test VM as above, the same files (5 x 50 MiB, about 670,000 lines), before against after, in one run each. VmHWM, reset before each search; logd at rest was about 7 MiB:

| Search | Before: time, CPU, peak | After: time, CPU, peak |
|---|---|---|
| broad (1,000 found) | 0.72 s, 0.72 s, 8.4 MiB | 0.76 s, 0.75 s, 7.8 MiB |
| narrow (34 found) | 1.03 s, 1.03 s, 7.2 MiB | 1.14 s, 1.13 s, 7.2 MiB |
| last hour (1,000 found) | 0.15 s, 0.14 s, 8.3 MiB | 0.16 s, 0.17 s, 7.7 MiB |
| whole history (100,000 found) | 1.43 s, 0.91 s, 162 MiB | 1.42 s, 0.87 s, **81 MiB** |

The whole history's 81 MiB is 74 MiB above logd at rest: the 100,000 entries, about 780 bytes each with their place in the list. The other searches' times differ by run-to-run variation: a first run of the change, before the fields fix, took 0.94 s for the narrow search against 1.03 s before.

The slow reader (`TestMeasureSlowReader`): a whole-history read whose reader takes its reply in time, takes none of it, or takes 64 KiB every 100 ms (about 60 s for the 40 MB). In each, a narrow read is asked for 1 s after:

| Reader | Before | After |
|---|---|---|
| in time | whole in 0.84 s, 161 MiB; the narrow read 0.96 s | whole in 0.86 s, 81 MiB; the narrow read 1.1 s |
| stalled | held for 60 s, until the test gave up and read it, whole; 162 MiB all that time; the narrow read beside it in 1.0 s | cut off at 11.0 s (the search and 10 s) with 233 KB taken, `read-replies-cut` 1; 82 MiB; the narrow read waited 5 s and was refused `busy` |
| 64 KiB each 100 ms | whole after 62 s, 161 MiB all that time | cut off at 11.2 s with 6.8 MB taken, `read-replies-cut` 2; 83 MiB; the narrow read refused `busy` |

Before, a reader could keep a 162 MiB reply in logd for as long as it liked, and each other reader could do the same beside it. After, one reply's entries are held at a time, for at most 10 s past its search; the cost is that a search behind a stalled reader is refused, as one behind a long search was already (A-834).

Tests (all fail with the old behaviour behind the new code's interface, shown, except the byte-for-byte guard, which holds both to the same bytes):

- `a_streamed_reply_is_the_bytes_of_the_whole_one`: none, one, several and 5,000 entries, and an entry five times the buffer, byte for byte against `Reply::encode`
- `a_reply_written_holds_its_entries_not_the_whole_reply`: a counting allocator; writing a 6.7 MB reply of 20,000 entries holds no more than finding them did, plus 256 KiB, and finding them holds them plus 1 MiB at most. The control: the whole reply put together, as before, measured the same way, is seen. With the old writer, writing held 24.7 MB against 19.0 MB found; with the reply put together whole (a break check), 19.5 MB against 13.7 MB
- `a_found_entry_holds_what_its_copy_does`: 5,000 firewall-shaped entries kept by a search hold within 5% of a copy of them (3.0 MB), where reading left 5.0 MB. The control: an entry as read holds more than its copy
- `a_reply_is_cut_at_its_bound_by_a_stalled_or_slow_reader`: a reader that stops after 200 KB and one that takes 1 KB every 10 ms are cut at the bound, said so, with what was written; one that keeps up gets it all, one that's gone isn't counted as cut
- `a_stalled_reader_is_cut_off_and_the_turn_freed` (Linux): over a real socket, a reader that takes nothing is cut at the bound and counted, its connection closed part way through; a second reader's read waits for the turn, then gets the whole reply byte for byte. With the turn let go before the reply is written, as before, the second read took 54 ms and the test fails
- Break checks: `MUTATIONS=logd perl test/lab/mutate.pl` caught 58 of 58, 12 of them new
- logd's whole suite passed on the test VM (77 cargo tests and the Go suite)

## The search thread, on the box's privilege split

`TestSearchRunsIdleAndOneAtATime` ran logd as on a box: the parent at uid 64999 with `CAP_NET_ADMIN` only, and the worker with no capabilities and `no_new_privs`. It searched 527,835 lines in 5 files of 40 MiB. Its result:

- The files were read on a thread named `log-search`. All 2,777 samples of it were at `SCHED_IDLE` (policy 5) with I/O class idle (3), read from `/proc/<pid>/task/<tid>/stat` and `ioprio_get`. The pipeline thread beside it stayed at the normal policy and class, which is the control.
- logd has no seccomp filter, and an unprivileged thread may lower itself to both. So nothing in the sandbox needed changing, and `search-priority` reads `idle`.
- A second read started while the first ran waited, and finished 820 ms after it. At most two `log-search` threads ran at once. The second was the control: a follow started at the same time, whose look back isn't held to one at a time. Its live line arrived after.
- With the old binary, there's no `log-search` thread, and the test fails.

ZFS doesn't read a thread's I/O priority (it orders its own I/O), so on the box idle I/O priority is unlikely to change anything; it costs nothing. A scheduler that honours it (BFQ, mq-deadline) does.

## Forwarding while a log search runs

Measured on a three-VM network test setup (client, router and server; Alpine 3.24, linux-lts 6.18, `cpu=host`). The router had **2 vCPUs, one virtio queue per port**, the `rules` case (the typical rule set, stateful, connection log on, logd running), plus one service and rule for the probe's port 5401. The client and server had 6 vCPUs. The three VMs were joined for the run through the router's two VLANs.

**What each window does.** 60 s per family and window, in this order: no search; whole-history searches back to back (100,000 lines read, over 5 files of 50 MiB, 670,327 lines, written by the test under `/tmp`) by logd built as shipped, with `SCHED_IDLE`; the same by logd built with `prio::lower` returning at once, so the search thread runs at normal priority (the build was never committed). In each: `iperf3 -P 8 -b 560M` through the router and, from the client to the server through the router, a new TCP connection every 10 ms to a 64-byte reply, timed to the first byte (6,000 samples). The searches ran in a logd of their own on the router, started by the test, which shares the router's two CPUs with forwarding. NIC offloads were **off** on all four test NICs, so each packet is handled alone and the router is CPU-bound; with offloads on this router forwarded 25 Gb/s at 50% busy and a search could not have mattered.

**How RATE was chosen.** `run.sh case rules` at 2 vCPUs with offloads off forwarded 5.4 Gb/s on IPv4 and 5.0 Gb/s on IPv6 (3 runs of 15 s each, 8 streams, uncapped) with 3,000 to 6,500 retransmits and the busiest CPU at 99.6 to 99.9% (softirq for one queue). Offloads on: 25 to 27 Gb/s IPv4 and 24 to 25 Gb/s IPv6, router 50 to 66% busy, no core saturated. With the cap, a lossless rate is blurred by iperf3's own bursts: probe runs of 8 s at 450, 500, 550, 600 Mb/s a stream (3.6 to 4.8 Gb/s in all) retransmitted 0 to 390 packets on IPv4 and 132 to 586 on IPv6, not in order of rate. RATE is **560 Mb/s a stream, 4.48 Gb/s in all**, about 90% of the IPv6 figure and 82% of the IPv4 one. The cap holds in every window (iperf3 reports 4,480 Mb/s each time), so the throughput column below can only show a *fall* below the cap; the retransmits and the probe show the strain. (iperf3's `-b` is a rate for each stream and a bare number is bits a second: a first attempt with `RATE=560` sent 70 bytes a second and was discarded.)

### Results

Two complete runs, each three windows per family. Probe: p50, p99 and max in ms of 6,000 connections, none failed; `>10` and `>100` count samples over 10 ms and over 100 ms. Search: how many ran in the 70 s the test gives them, and the median and longest one (ms); 1.4 s is the shortest of any, and what one takes on a router doing no forwarding.

| Run | Family | Window | iperf3 Mb/s | retransmits | p50 | p99 | max | >10 | >100 | searches | search median / max (ms) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | IPv4 | no search | 4,480 | 2,357 | 2.08 | 7.90 | 13.2 | 19 | 0 | - | - |
| 1 | IPv4 | `SCHED_IDLE` | 4,480 | 2,420 | 2.69 | 10.99 | 20.5 | 117 | 0 | 27 | 3,042 / 3,432 |
| 1 | IPv4 | normal | 4,480 | 4,435 | 2.78 | 10.21 | 1,044.5 | 71 | 2 | 27 | 2,949 / 3,437 |
| 2 | IPv4 | no search | 4,480 | 2,159 | 2.52 | 10.21 | 1,020.4 | 62 | 1 | - | - |
| 2 | IPv4 | `SCHED_IDLE` | 4,480 | 3,043 | 2.89 | 11.26 | 220.7 | 120 | 2 | 26 | 3,100 / 3,688 |
| 2 | IPv4 | normal | 4,480 | 3,381 | 2.96 | 11.52 | 1,003.3 | 149 | 3 | 27 | 3,038 / 3,462 |
| 1 | IPv6 | no search | 4,480 | 4,820 | 3.51 | 11.18 | 1,066.8 | 161 | 4 | - | - |
| 1 | IPv6 | `SCHED_IDLE` | 4,480 | 7,084 | 4.60 | 12.15 | 1,042.4 | 545 | 6 | 24 | 3,435 / 3,941 |
| 1 | IPv6 | normal | 4,480 | 5,568 | 4.44 | 12.42 | 1,050.1 | 473 | 3 | 24 | 3,432 / 3,958 |
| 2 | IPv6 | no search | 4,480 | 3,350 | 3.59 | 11.15 | 1,026.6 | 167 | 2 | - | - |
| 2 | IPv6 | `SCHED_IDLE` | 4,480 | 5,326 | 4.17 | 11.99 | 1,071.4 | 396 | 5 | 24 | 3,443 / 3,933 |
| 2 | IPv6 | normal | 4,480 | 5,612 | 4.24 | 12.03 | 1,006.4 | 407 | 2 | 25 | 3,370 / 3,977 |

The searches used 29.9 to 32.7 s of logd's CPU in 70 s (about 0.45 of a CPU), the same under either priority. Every search returned its 100,000 lines with no error.

A first, aborted pass of IPv4 with the iperf3 cap mistyped (so only the probe ran, forwarding otherwise idle): p50 0.39, 0.41 and 0.39 ms, p99 0.78, 0.95 and 0.89 ms, max 2.0, 16.4 and 3.0 ms for none, idle and normal. So a search alone, with nothing else on the router, adds nothing the probe can see (one 16 ms sample).

### Reading

- **Throughput:** nothing to see. The cap held in every window, with this router near its limit, whether or not a search ran, at either priority.
- **Idle against normal priority: no difference.** In IPv4, p50 2.69 and 2.89 ms against 2.78 and 2.96 ms; samples over 10 ms 117 and 120 against 71 and 149; IPv6 p50 4.60 and 4.17 against 4.44 and 4.24, over 10 ms 545 and 396 against 473 and 407. The two runs differ from each other by more than the two priorities differ. The searches themselves took the same time under either (median 2.9 to 3.1 s IPv4, 3.4 s IPv6). So these runs do **not** show `SCHED_IDLE` helping; they also show no case where normal priority hurt.
- **A search against none: a small, real cost, not tied to priority.** The probe's median rose 0.4 to 0.6 ms on IPv4 and 0.6 to 1.1 ms on IPv6, and the count of replies over 10 ms roughly doubled to tripled on IPv6 (161 and 167 to 396 to 545) and rose on IPv4 in run 1 (19 to 71 and 117) and run 2 (62 to 120 and 149). The p99 moved by about 1 ms. Retransmits rose too, 1.3 to 2 times on IPv6 and up to 1.4 times on IPv4, at both priorities. No window had a probe fail.
- **The 1 s maxima are SYN retransmits, not the search.** 1,003 to 1,071 ms is one lost SYN and the client's 1 s initial timeout. They are in the no-search windows too (IPv6 in both runs, IPv4 in run 2), as the router is dropping packets at this rate. Over 100 ms there were 0 to 6 samples in a window with no pattern by window.
- **Why idle did not help, probably (not tested):** the router has two vCPUs, one virtio queue per port, so the packet work sits in the softirqs of one CPU (99.6 to 99.9% busy in the case's run), and the search thread ran on the other. `SCHED_IDLE` decides who wins on one CPU, and here they were not sharing one. That the cost of a search is the same at both priorities fits this: what it takes from forwarding is not CPU time on the forwarding CPU (the cache and memory it shares, the host's thread, or the queue's other work) and a scheduler class cannot change that. Pinning forwarding and the search to the same CPU (a one-vCPU router, or the search's affinity set to the busy CPU) would test it. On a box with more cores than queues the search has CPUs to itself.
- **Not tested:** a router with a single vCPU; the search on the real box's ZFS, where the read's I/O is a cost this test disk does not show; offloads on (the router was 50% busy there); more than one search (the thread's one-at-a-time rule bounds it at one).

`SCHED_IDLE` stays: it costs nothing, and these runs find nothing against it. What the run shows is that a whole-history search is not free for forwarding on a CPU-bound router: a small rise in the first-byte time for new connections, which priority does not remove. Operators with a CPU-bound box should know a very broad search has that cost.

### How it was run

`test/lab/throughput/logsearch.sh run`, twice, with `RATE=560M`, `WINDOW=60`, `STREAMS=8`, after `run.sh setup`, `run.sh nic-offloads off` and `run.sh configure rules`; `run.sh teardown` and `nic-offloads on` after. Script fixes made: `window` declared `pfx` in the same `local` as the variables it used (bash ran it as unbound); the rules fragment now has a service and rule for the probe's port; the header says RATE is a rate for each stream with a unit.

## Tests

- **On the host:** eight new cargo tests:
  - `the_newest_limit_in_file_order_with_ties_across_files`: against an independent policy that reads every line and trims, for 12 limits and 4 filters, including tied times, ids out of time order, and memory's read
  - `a_search_holds_only_the_newest_limit`: a counting allocator. A limit of 10 holds under 1 MiB of a 3 MB search, with a limit of 20,000 as the control
  - `a_line_over_the_bound_is_skipped_and_counted`: at the bound, one over, and over 16 MiB
  - `a_file_last_written_before_since_is_skipped_and_one_in_range_never_is`
  - `a_search_ends_when_its_asker_goes`
  - `one_search_at_a_time`
  - `a_search_runs_on_its_own_thread`
  - `a_disk_search_waits_for_the_one_running_and_is_refused_past_the_bound`
- **Against the old search:** with the old search behind the new API, 7 of the 8 fail. The ordering test passes on both, as it holds the new code to the old order.
- **Break checks:** `MUTATIONS=logd perl test/lab/mutate.pl` caught 46 of 46, 16 of them new.
- **On a test VM:** `TestSearchRunsIdleAndOneAtATime` passes with the new binary, and fails with the old one (no `log-search` thread). logd's whole suite passed on the test VM.
