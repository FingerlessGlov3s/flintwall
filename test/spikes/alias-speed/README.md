# Alias update speed

How to update large `flags interval` nft sets fast and safely. Everything here was measured unless it says **Inference**. Numbers are the median of three runs, with the lowest and highest in brackets, unless a row says otherwise.

Lab: Alpine 3.24.3, kernel 6.18.60-lts, nftables 1.1.6, `github.com/google/nftables` v0.3.0, a VM with 4 GB and 4 vCPU, veth pairs between network namespaces. Another session was running light tests on the same VM.

## Recommendation

**Update through netlink from Go, in one transaction: send the whole-range difference when the kernel's contents are known, otherwise flush and reload.**

| 400,000 separated ranges, 1% changed | Time | CPU | Kernel peak | Tool's memory | Traffic |
|---|---|---|---|---|---|
| Go, difference | 485 ms (463-530) | 0.63 s | +9 MB | 122 MB | Atomic |
| Go, flush and reload | 1.31 s (1.28-1.37) | 1.43 s | +98 MB | 124 MB | Atomic |
| `nft -f`, flush and reload | 3.89 s (3.88-3.94) | 3.86 s | +98 MB | 264 MB | Atomic |
| `nft -f`, difference | Not run: 200,000 took 172 s and then failed | | | | |

On real data the difference takes 55 ms for US IPv4 and 70 ms for US IPv6, and replacing either takes about 190 ms. IPv6 behaved like IPv4 in every test here, except for the two differences marked below: the delete boundary and an oversized message. At 400,000 it takes about 15% more time.

Five rules come out of this, and each has a measurement below:

1. **Canonicalise first.** Sort and merge, so ranges neither overlap nor touch.
2. **Send elements in ascending order.** Descending into a full set took 270 s where ascending took 207 ms. Random order is refused.
3. **Split elements across messages,** at most 1,500 per message. All of them stay in one batch, so one transaction. The library doesn't split, and on IPv4 an oversized message **reported success and loaded almost nothing**.
4. **Delete and re-add any range that changes, whole.** The smallest element-level difference is refused about 40% of the time.
5. **Never create a set and point a rule at it in the same transaction.** That leaks: 75 ms at 400,000. Commit the set first, then change the rule in a second transaction, which didn't leak.

## Why the difference through nft was slow

It's nft userspace, not the kernel. Set of IPv4 `/24`s, three runs each:

| In set | Changed | Add only | Delete only | Add and delete | User time, add and delete | System time |
|---|---|---|---|---|---|---|
| 10,000 | 100 | 0.05 s | 0.26 s (0.25-0.27) | 0.29 s (0.26-0.31) | 0.25 s | 0.02 s |
| 50,000 | 500 | 0.31 s | 10.3 s (9.9-10.6) | 10.2 s (8.6-10.2) | 9.9 s | 0.15 s |
| 100,000 | 1,000 | 0.63 s | 39.8 s (39.4-41.6) | 39.9 s (38.5-44.6) | 39.5 s | 0.31 s |
| 200,000 | 2,000 | | | 172 s (171-173), then the error | 171 s | 1.0 s |

- **Cost is deletes times set size,** about 390 ns per delete per entry in the set. Adding costs next to nothing.
- **IPv6 is the same:** with `/64`s, 1,000 deletes from 100,000 took 44-45 s, and 500 from 50,000 took 9.2-9.5 s.
- **Any change fetches the whole set.** One delete from 100,000 takes 0.8 s and 130 MB resident, against 0.05 s and 15 MB at 10,000. One delete from 200,000 took 2.2 s and 256 MB.
- **perf** puts the samples in `libnftables` and `__gmpz_cmp`, and system time is about 1% of the total at 50,000. Alpine's library is stripped, so perf can't name the function.
- **Inference:** the function is `set_delete` in nft's `src/intervals.c`. It runs `__set_delete` once per deleted element, and `setelem_delete` then walks the whole existing list. That's from reading the 1.1.6 source. It fits the scaling, but no profile names it.

The same 1% through netlink from Go took 206-340 ms at 200,000 (two runs), of which 27-28 ms was the kernel, against 172 s and an error.

## Why it failed

**This is a real bug in nft's message splitting, not 06's generator.** The generator produces no duplicates or overlaps, and the set was verified complete before the delete. Reading what nft sends, from a capture of its `sendmsg`:

```
msg 1 DELSETELEM bytes=65560 elements=3276 ... last=<end of range 1,638>
    sent again: <start of range 1,638>
    sent again: <end of range 1,638>
msg 2 DELSETELEM bytes=2560 elements=126 first=<start of range 1,638> ...
```

At the 64 KiB message boundary, nft repeats the last elements in the next message. A second add of an element is harmless, and adds succeed. A second delete finds it already gone, so the kernel answers "No such file or directory".

| | Worked up to | Failed from | First failing range |
|---|---|---|---|
| IPv4, one delete statement | 1,638 ranges | 1,640 (1,639 not tried) | 1,638th |
| IPv6, one delete statement | 1,023 ranges | 1,024 | 1,024th |

- **Set size doesn't matter,** only how many ranges are in one statement. It fails on a set of 6,000. It showed up at 200,000 only because 1% of that is 2,000. On IPv4 at 100,000, 1% was 1,000, which fits.
- **Real IPv6 data hits it.** With 8% of real US IPv6 changed (2,780 ranges deleted), `nft -f` ran for 48-50 s and failed. The set was unchanged afterwards. The same change from Go then took 66-76 ms, in 3 of 3 runs, and verified correct.
- **The transaction stays whole.** After a refusal the set is exactly as it was, verified on both families.
- **A workaround exists** if nft must be used: several statements of up to 1,000 ranges in one file. 4,500 deletes in statements of 1,000 (IPv4) and 500 (IPv6) succeeded in one transaction. It doesn't help the time.

## Real prefix counts

From GeoLite2 databases of 2026-11-03 and 2026-11-04. "Merged" is after joining touching ranges, and it's what the kernel holds.

| Alias | IPv4 networks | IPv4 merged | IPv6 networks | IPv6 merged |
|---|---|---|---|---|
| GB | 36,576 | **22,535** | 14,760 | **7,632** |
| GB + FR | 70,356 | **33,129** | 21,592 | **11,771** |
| US, the largest country | 128,517 | **53,594** | 132,630 | **47,280** |
| About half of all countries | 341,652 | **95,043** | 294,299 | **82,436** |
| All 250 countries, in one alias | 563,803 | **8,610** | 495,128 | **69,821** |
| All 250, one alias each, total | 563,803 | **360,779** | 495,128 | **257,749** |
| Largest AS by merged ranges | 25,315 | **2,716** | 86,130 | **5,875** |
| Another large AS | 8,827 | **4,610** | 609 | **100** |

- **Country data never reached 400,000 in one set.** The worst single alias here is about 95,000. The 400,000 figures below only apply to URL feeds, which weren't measured.
- **IPv4 and IPv6 aggregate differently.** All countries together collapse to 8,610 on IPv4, because allocated space is nearly contiguous, but stay at 69,821 on IPv6. So "everything but one country" is cheap on IPv4 and not on IPv6.
- 768 IPv4 and 724 IPv6 networks have a record with no country, 453 and 244 merged. Networks with no record at all weren't extracted.
- Country and City databases gave identical merged counts for GB on both families, which is a useful cross-check. City splits them into several times as many networks (2.7 to 3.9 times for GB).

## MMDB against CSV

Only MMDB was measured. **No CSV edition was available, so there's no timing or memory comparison with CSV.**

Reading with `maxminddb-golang` v2, one pass over all networks, both families, keeping only the merged result. Networks arrive in address order on each family, checked at 0 out of order in every run, so merging is a single pass. No prefix list has to be stored or sorted, and no database is held in the heap.

| Task | Time | Resident memory |
|---|---|---|
| One country, Country database (GB), three runs | 70 ms (70-71) | 15 MB |
| GB + FR, one run | 88 ms | 19 MB |
| US, one run | 142 ms | 25 MB |
| Every country at once, one list each, three runs | 582 ms (580-582) | 73 MB |
| One AS, ASN database, two ASes, one run each | 151 and 170 ms | Resident not recorded. Go's own use was 13-17 MB |
| One country, City database (5.7 million networks), three runs | 454 ms (452-474) | 71 MB |

Resident memory includes the database pages that were touched, which are file-backed. The whole Country database is 3.4 MB and the ASN database 9.1 MB, and one extraction walks about 1.06 million networks.

**Inference, not measured:** reading the MMDB directly removes the need for a CSV join between network and location files. The fields `match-on` needs (`country`, `registered_country`, `represented_country`) exist in the file, but only `country` was tested.

## Atomicity under traffic

Sources in four classes, spread across the set and on range boundaries: stay in (seeing one is a leak), stay out (the kernel counts a false block in its own counter, so queue loss can't be mistaken for one), joining and leaving. Half of the stay-in sources in the 100,000 packet/s runs are in ranges that change, which are deleted and re-added, so a gap would show there.

The positive control is a flush and a load in two transactions. It leaked for as long as the load took, so the probe can see a gap.

| Method | Data, family | Rate | Stay-in leaked | False blocks | Verdict |
|---|---|---|---|---|---|
| Control: flush, then load separately | GB IPv4 | 100k | 5,753 over 178 ms | 0 | **Not atomic**, as intended |
| Control | US IPv6 | 100k | 25,659 over 822 ms | 0 | **Not atomic**, as intended |
| Control | 400k IPv4 | 40k | 36,850 over 3.7 s | 0 | **Not atomic**, as intended |
| Go, flush and reload | GB IPv4, US IPv6, 400k both | 100k | 0 | 0 | Atomic |
| Go, flush and reload | The real sets listed under this table, and 400k both | 40k | 0 | 0 | Atomic |
| Go, difference | GB IPv4, US IPv6, 400k both | 100k | 0 | 0 | Atomic |
| Go, difference | The same | 40k | 0 | 0 | Atomic |
| `nft -f`, flush and reload | GB IPv4, US IPv6 | 100k | 0 | 0 | Atomic |
| `nft -f`, flush and reload | The same | 40k | 0 | 0 | Atomic |
| `nft -f`, difference | GB IPv4, US IPv6 | 40k | 0 | 0 | Atomic. The US IPv6 flip came after the probe stopped, so only "no leak" is shown there |
| Go, new set, rule changed in a **second** transaction | GB IPv4, US IPv6, 400k both | 100k | 0 | 0 | Atomic |
| Go, new set, rule changed in a second transaction | The same | 40k | 0 | 0 | Atomic |
| Go, new set and rule change in **one** transaction | GB IPv4 | 100k | 129 over 3.8 ms | 0 | **Leaks** |
| Same | US IPv6 | 100k | 292 over 9.0 ms | 0 | **Leaks** |
| Same | About half of countries, IPv4 / IPv6 | 40k | 228 / 178, over about 17 / 14 ms | 0 | **Leaks** |
| Same | 400k IPv4 / IPv6 | 40k | 745 / 803, over about 75 / 79 ms | 0 | **Leaks** |
| `nft -f`, new set and rule change in one transaction | GB IPv4, US IPv6 | 40k | 41 / 104, over 3 / 8 ms | 0 | **Leaks**, so it isn't the library |
| `nft -f`, difference in chunks of 100 | GB IPv4 | 100k | 979 over 520 ms | 0 | **Not atomic** |
| Same | US IPv6 | 100k | 3,146 over at least 1.7 s, and still going when the probe stopped | 0 | **Not atomic** |

Real sets at 40,000 packets/s: GB IPv4, GB+FR IPv4, US on both families, half of countries on both, all countries on both, and the largest AS on IPv6. The 400,000 sets are synthetic. GB IPv6 and GB+FR IPv6 weren't probed. US IPv4, half and all ran at 40,000 only, and without the extra stay-in sources in changing ranges.

- **Whole transactions flip cleanly.** In every run the last packet of one state came before the first of the next. The gap between them at 100,000 packets/s was 10 µs to about 1.3 ms, which is just how often a source of that class came up.
- **Chunks do lose atomicity, and it matters.** Besides the leak, joining and leaving sources flipped over at least 0.5 to 1.7 s, within updates of 1.6 and 7.7 s. The leak comes from cutting chunks by position, so a range's delete and its replacement landed in different transactions. **Inference:** chunks that kept each delete with its replacement would close the leak but not the spread. They're also slower than one transaction, so there's no reason to try.
- **The one-transaction leak grows with the set,** about 190 ns per range. **Inference on the cause, not proved:** this kernel has `nft_rbtree_commit`, and lookups read a structure it publishes, so a brand-new set may look empty from the generation flip until its commit step runs. An existing set didn't show this. A two-field set wasn't tested for it.
- **What the probe can't see.** Packets were 10 µs apart at 100,000 packets/s, with scheduling gaps of up to about 3 ms that also appear when nothing is happening. A leak shorter than such a gap could be missed.
- Across every run, the kernel's false-block counter stayed at 0.

## Time

Whole update, wall clock, 1% of ranges changed. `-` wasn't run.

| Data | Ranges | Go difference | Go flush and reload | Go new set, 2 transactions | `nft -f` reload | `nft -f` difference |
|---|---|---|---|---|---|---|
| GB IPv4 | 22,535 | 29 ms (28-29) | 80 ms (80-85) | 78 ms (70-81) | 204 ms (200-208) | 1.13 s (1.11-1.13) |
| GB IPv6 | 7,632 | 18 ms (17-20) | 35 ms (35-36) | 33 ms (31-47) | 140 ms (137-145) | 152 ms (149-153) |
| GB+FR IPv4 | 33,129 | 35 ms (35-39) | 113 ms (112-114) | 102 ms (101-105) | 287 ms (279-288) | - |
| GB+FR IPv6 | 11,771 | 19 ms (17-22) | 50 ms (47-50) | 43 ms (42-44) | 111 ms (111-111) | - |
| US IPv4 | 53,594 | 55 ms (53-57) | 191 ms (187-194) | 176 ms (160-178) | 457 ms (454-463) | 7.9 s (7.8-8.3) |
| US IPv6 | 47,280 | 70 ms (66-73) | 190 ms (177-192) | 180 ms (174-225) | 829 ms (822-835) | 6.4 s (6.3-6.4) |
| Half of countries IPv4 | 95,043 | 136 ms (104-170) | 390 ms (331-390) | 347 ms (297-351) | 881 ms (830-925) | - |
| Half of countries IPv6 | 82,436 | 102 ms (100-110) | 302 ms (300-305) | 284 ms (281-305) | 817 ms (766-845) | - |
| All countries IPv4 | 8,610 | 14 ms (14-16) | 33 ms (32-33) | 32 ms (28-34) | 77 ms (76-82) | - |
| All countries IPv6 | 69,821 | 88 ms (85-95) | 250 ms (248-256) | 230 ms (227-231) | 645 ms (645-650) | - |
| Largest AS IPv4 | 2,716 | 11 ms (11-12) | 17 ms (15-19) | 18 ms (18-20) | 31 ms (29-36) | - |
| Largest AS IPv6 | 5,875 | 18 ms (14-21) | 27 ms (27-29) | 31 ms (26-32) | 61 ms (61-62) | - |
| Separated, synthetic IPv4 | 400,000 | 485 ms (463-530) | 1.31 s (1.28-1.37) | 1.23 s (1.23-1.23) | 3.89 s (3.88-3.94) | - |
| Separated, synthetic IPv6 | 400,000 | 512 ms (510-567) | 1.51 s (1.50-1.54) | 1.45 s (1.43-1.49) | 3.84 s (3.84-3.94) | - |
| Mixed, merged, synthetic IPv4 | 285,478 | 300 ms (298-309) | 974 ms (921-996) | 848 ms (836-882) | 2.48 s (2.48-2.55) | - |
| Mixed, merged, synthetic IPv6 | 303,915 | 417 ms (398-431) | 1.17 s (1.17-1.19) | 1.14 s (1.09-1.14) | 3.01 s (2.97-3.05) | - |

- Each Go run is a fresh process reading one or two text lists, and most of a difference's time is there. At 400,000 the kernel's share was about 50 ms. A control plane that already holds both lists would do better. That wasn't measured.
- **As changes grow, the difference loses its lead.** Go difference against reload at 10% and 50% changed: separated IPv4 400,000, 628 ms and 1.28 s against 1.38 s and 1.50 s. US IPv4, 79 and 171 ms against 197 and 205 ms. US IPv6, 86 and 172 ms against 190 and 210 ms.
- **First load is no faster than a reload by much.** Go: 65 ms GB IPv4, 192 ms US IPv4, 1.17 s for 400,000. nft: 193 ms, 906 ms, 3.42 s.
- **The library costs little over a hand-written batch.** At 400,000 flush and reload, the raw writer in `raw.go` took 1.18 s and 100 MB, against 1.31 s and 124 MB. IPv6: 1.37 s and 112 MB, against 1.51 s and 129 MB.

### Element order, a kernel behaviour worth knowing

Kernel time for a flush and reload, or a load into an empty set. Three runs each, which agreed closely.

| Ranges | Empty, ascending | Empty, descending | Empty, random | Full, ascending | Full, descending |
|---|---|---|---|---|---|
| 10,000 IPv4 | 18 ms | 21 ms | **Refused** "File exists" | 28 ms | **1.85 s** |
| 30,000 IPv4 | | | | 77 ms | **16.7 s** |
| 100,000 IPv4 | 197 ms | 252 ms | **Refused** | 203 ms | **270 s** (one run) |
| 10,000 IPv6 | 21 ms | 26 ms | **Refused** | 29 ms | **1.84 s** |
| 30,000 IPv6 | | | | 84 ms | **16.6 s** |
| 100,000 IPv6 | 242 ms | 302 ms | **Refused** | | |

- perf during the descending case at 30,000: 86% in `rb_next` and 13% in `nft_rbtree_insert`. **Inference:** the insert walks past the flushed elements, which are inactive but still in the tree, so a full set is quadratic in that order. Ascending stays cheap even with no keys in common with the old generation (100,000: 281-296 ms, in both directions).
- nft sends ascending, seen in its messages, starting with an end element at address zero. Go doesn't send that element, and listings were identical without it.

### Interval semantics through the library

- **Correct.** After Go and after nft, `nft list set` was byte-identical on both families, including `0.0.0.0/30`, touching `/25`s, single hosts and ranges ending at the top of the address space. nft can delete a range Go added. The library has `IntervalEnd` but no helper that turns ranges into elements, so `ivsToElems` here does it.
- **Whole-range difference:** 9 runs of 400 random generations, in a small space so ranges constantly split, touch and merge, IPv4 and IPv6, library and raw writer. 3,600 of 3,600 applied, and each matched a dump of the kernel.
- **Element-level difference:** 134-173 of each 400 refused with "File exists", on both families. Splitting a range needs a new end and a new start inside it, and the kernel takes either alone as an overlap. So a changed range must go and come back whole.

### What goes wrong with the library if used as it looks

- **All elements in one message, IPv4:** at 100,000 ranges the call **reported success and the kernel held 58 of them**, with the last one running to the top of the address space, so it matched far more than it should. The attribute length is 16 bits, so it wraps. Nothing reported it.
- **All elements in one message, IPv6:** the same test failed with "no buffer space available", and the set stayed as it was. **Inference:** which way it goes depends on where the length wraps, so this can't be relied on to fail.
- **8,000 elements per message:** refused with "No such file or directory", and the set stayed as it was.
- **Default socket buffers:** 100,000 ranges fail with "message too long". The batch needs `SO_SNDBUFFORCE`, sized to the batch.
- **Reading a big set back is slow.** Dumping 400,000 ranges through the library took 31 s (31.1-31.7), nearly all system time, and about 440 MB of tool memory. Dumping 100,000 with `nft list` takes 1 s. **Inference:** the kernel restarts the walk for each small read. A larger read buffer wasn't tried. So verifying after every update isn't free at this size. Results here were checked this way on every run on real lists, and at least once per method at 400,000. All matched.

## Memory

Kernel memory is slab, vmalloc and per-CPU. "Held" is what stays after a load. "Peak" is the highest sampled every 5 ms, while old and new coexist. Held and reload peaks varied under 3%. Peaks in a difference varied more on small sets (GB IPv4 0.6-1.3 MB). The last two columns are the tool's own resident memory, which depends on Go's garbage collector and varied by up to about 30% for Go.

| Data | Ranges | Held | Per range | Peak in reload | Peak in difference | Go reload | nft reload |
|---|---|---|---|---|---|---|---|
| GB IPv4 | 22,535 | 3.3 MB | 154 B | 5.1 MB | 0.7 MB | 13 MB | 17 MB |
| GB IPv6 | 7,632 | 1.0 MB | 133 B | 1.6 MB | 0.2 MB | 12 MB | 8 MB |
| US IPv4 | 53,594 | 7.5 MB | 148 B | 14 MB | 1.1 MB | 22 MB | 38 MB |
| US IPv6 | 47,280 | 6.7 MB | 149 B | 13 MB | 1.1 MB | 21 MB | 38 MB |
| Half IPv4 | 95,043 | 16 MB | 171 B | 25 MB | 4.1 MB | 39 MB | 65 MB |
| Half IPv6 | 82,436 | 12 MB | 153 B | 23 MB | 2.2 MB | 34 MB | 63 MB |
| All IPv4 | 8,610 | 1.1 MB | 138 B | 2.0 MB | 0.3 MB | 12 MB | 8 MB |
| All IPv6 | 69,821 | 11 MB | 159 B | 20 MB | 2.2 MB | 29 MB | 54 MB |
| 400k IPv4, synthetic | 400,000 | 57 MB | 149 B | 98 MB | 8.9 MB | 124 MB | 264 MB |
| 400k IPv6, synthetic | 400,000 | 57 MB | 149 B | 108 MB | 8.9 MB | 129 MB | 298 MB |

- **About 150 bytes a range, the same on both families,** which agrees with 06. The spec's figure holds.
- A reload's peak is about 1.5 to 1.9 times what the set holds. A new set committed separately peaks at 87 and 97 MB at 400,000, and until the old one goes, both are held.
- The largest fall in free memory at 400,000 was: Go reload 241 MB on IPv4 and 278 MB on IPv6, nft reload 372 and 417 MB, Go difference about 130 MB. That's kernel and tool together, on 4 GB.
- A real alias is cheap: GB on both families holds 4.3 MB, and every country as its own alias would hold about 91 MB. **Inference:** that's 618,528 ranges at 148 B.

## Forwarding during an update

iperf3 TCP through the firewall, 100 ms reports. The update starts 6 s in, on 400,000 ranges. Median of medians across three runs, in Mbit/s. "One CPU" pins iperf3, forwarding (which veth runs in the sender's softirq) and the update to one CPU, as a worst case.

| | Normal | During update | Slowest 100 ms | Update took |
|---|---|---|---|---|
| All CPUs, IPv4, no update | 30,352 | | | |
| All CPUs, IPv6, no update | 28,011 | | | |
| All CPUs, Go reload | 31,022 | 31,476 (28,302-33,021) | 19,342 (0-26,826) | 1.38 s |
| All CPUs, Go difference | 30,717 | 29,954 (24,997-32,278) | 26,611 (4,761-27,987) | 0.50 s |
| All CPUs, Go new set | 30,695 | 29,902 (28,346-29,980) | 15,651 (13,412-17,421) | 1.26 s |
| All CPUs, nft reload | 31,872 | 29,042 (26,369-31,143) | 2,771 (0-14,337) | 4.00 s |
| All CPUs, IPv6, Go reload | 28,217 | 27,181 (26,390-28,575) | 16,939 (8,600-24,961) | 1.62 s |
| All CPUs, IPv6, Go difference | 28,546 | 28,431 (28,420-29,086) | 24,083 (22,467-27,793) | 0.58 s |
| One CPU, IPv4, Go reload | 20,405 | 14,567 (14,413-15,716) | 13,446 | 4.37 s |
| One CPU, IPv4, Go difference | 20,377 | 15,342 (15,280-15,606) | 13,752 | 1.85 s |
| One CPU, IPv4, Go new set | 22,873 | 16,400 (16,176-16,565) | 14,710 | 3.87 s |
| One CPU, IPv4, nft reload | 21,550 | 14,972 (14,592-15,011) | 13,472 | 9.68 s |
| One CPU, IPv6, Go reload | 19,459 | 13,745 (13,617-14,226) | 12,688 | 5.15 s |
| One CPU, IPv6, Go difference | 19,794 | 14,500 (14,259-14,747) | 13,238 | 2.15 s |

- **With a spare CPU, throughput doesn't visibly change.** Normal 100 ms intervals already dip to about half the median (the 10th percentile without any update was 13,487), so these are within the noise.
- **On one CPU, forwarding loses about 25-30% while the update runs.** So the time an update takes is what matters. nft's reload costs that for 9.7 s, and Go's difference for 1.9 s (IPv6 2.2 s).
- **Two runs had one 100 ms report at 0 Mbit/s,** one of three under nft reload and one of three under Go reload, both IPv4 on all CPUs. The probe below saw nothing that long. The cause wasn't found.
- **The probe at 40,000 packets/s saw no stall of note.** At 400,000, the largest gap between arrivals was 1.5 ms before and 4.9 ms during Go reload, 5.4 ms during Go difference, 4.0 ms during nft reload. One-way latency at the 99th percentile went from 63 µs to about 620 µs in Go reload and 1,370 µs in Go difference, for the length of the update. Medians stayed at 12-13 µs. IPv6 was the same, at 927 and 1,200 µs. The largest IPv6 gap, 25-27 ms, also appeared before an update started, in one run, so it wasn't caused by it.

## Lookup cost

Same path, four rounds alternating the configurations, median (spread). Sources outside the set, so nothing is dropped.

| | No lookup | Empty set | 400,000 ranges | Half of countries, about 90,000 |
|---|---|---|---|---|
| IPv4 TCP, offloads on, Mbit/s | 36,886 (36,550-37,936) | 36,596 (35,708-37,475) | 33,794 (33,525-36,166) | 35,559 (33,700-37,035) |
| IPv4 TCP, offloads off, Mbit/s | 6,690 (6,562-6,833) | 6,408 (6,239-6,651) | 5,155 (4,909-5,338) | 5,352 (5,187-5,509) |
| IPv4 UDP 64 bytes, Mbit/s | 125 (122-127) | 120 (119-126) | 111 (102-119) | 116 (107-119) |
| IPv4 flood, packets/s, sources beyond the set | 203,038 | 198,744 (194,372-203,911) | 179,128 (169,897-186,364) | 182,178 (177,352-186,552) |
| IPv4 flood, sources beside ranges, across the set | | 198,615 (196,914-199,074) | 167,080 (163,439-172,336) | 170,347 (167,204-175,928) |
| IPv4 ping, average | 7.5 µs | 8.5 µs | 8.5 µs | 8 µs |
| IPv6 TCP, offloads on, Mbit/s | 34,375 (32,228-35,016) | 34,240 (31,925-34,562) | 31,804 (29,952-32,030) | 31,211 (30,479-32,148) |
| IPv6 TCP, offloads off, Mbit/s | 6,463 (5,994-6,486) | 6,108 (5,826-6,124) | 4,864 (4,618-4,938) | 4,940 (4,894-5,158) |
| IPv6 UDP 64 bytes, Mbit/s | 121 (111-122) | 118 (109-119) | 98 (94-101) | 100 (97-102) |
| IPv6 flood, packets/s, sources beyond the set | 208,975 | 199,411 (195,216-201,407) | 179,568 (175,853-181,721) | 181,410 (176,358-184,617) |
| IPv6 flood, sources beside ranges, across the set | | 193,287 (187,882-199,549) | 156,055 (150,205-163,430) | 164,012 (162,990-172,339) |
| IPv6 ping, average | 8.5 µs | 8.5 µs | 10 µs | 11 µs |

- **A full set costs about 0.5-1 µs a packet, 10-16% on IPv4 at small packets and 10-19% on IPv6.** Flood rate falls from 5.0 µs a packet with an empty set to 6.0 µs at 400,000 with spread-out sources on IPv4, and 5.2 to 6.4 µs on IPv6. TCP with offloads loses much less, about 8%, since one lookup covers a whole aggregated segment.
- **Size barely matters.** About 90,000 costs nearly as much as 400,000, which is what a binary search should do. **Inference** from these two sizes only.
- Ping doesn't change enough to see at this resolution.

These are the costs of one lookup per packet on a VM, on veth. They aren't figures for a real NIC.

## Set options

Same list, 100,000 entries, IPv4 and IPv6 (71,350 and 76,023 merged): `auto-merge`, `size 2000000`, `policy memory`, `policy performance`, against none, with load, reload and difference times, memory and flood rate.

- **No option changed anything measurable.** All five gave a load of 574-606 ms (IPv6 700-704 ms), a reload of 627-665 ms (IPv6 740-761 ms), a Go difference of 74-77 ms (IPv6 90-108 ms) and the same held memory, 10.8-10.9 MB (IPv6 11.4-11.5 MB). Flood rates sat at 178,000-186,000 on IPv4 and 171,000-183,000 on IPv6, with no consistent direction: `policy memory` was among the lowest on IPv4 and the highest on IPv6.
- **All five used the same backend,** with `nft_rbtree_lookup` in every profile.
- **`auto-merge` helps only with unmerged input.** With entries as a feed would list them, some touching, it held 10.9 MB and 71,349 elements on nft, against 16.6 MB and 99,999. Canonicalising in the control plane gets the same result without it.

**A two-field set is worse in every way that matters.** Adding `inet_proto` over its whole range forces the other backend (`nft_pipapo_avx2_lookup` in the profile). Same rule, whole replace through `nft -f`:

| | Single-field reload through nft | Two-field reload through nft | Two-field flood rate |
|---|---|---|---|
| GB IPv4 | 204 ms | **9.65 s** (9.59-9.73) | 137,771 packets/s |
| GB IPv6 | 140 ms | **4.12 s** (4.08-4.16) | 136,605 packets/s |
| US IPv4 | 457 ms | **71.4 s** (71.1-72.0) | 96,279 packets/s (95,649-97,389) |

## Which measurements covered IPv6

| Measurement | IPv4 | IPv6 |
|---|---|---|
| Delete cost and scaling | Yes | Yes, synthetic, and real US |
| Delete failure: boundary, messages, workaround, real data | Yes, synthetic | Yes, and real US |
| Real prefix counts | Yes | Yes |
| Time and memory, real and synthetic | Yes | Yes |
| Atomicity, real and synthetic, including the 100,000 packets/s runs | Yes | Yes |
| Interval semantics and random generations | Yes | Yes |
| Element order | Yes | Yes |
| Library limits | Yes | One message of everything and default buffers, with a different result. 8,000 per message: no |
| Forwarding under update | Four methods | Go reload and difference only |
| Lookup | Yes | Yes |
| Set options | Yes | Yes |
| Two-field set | Yes | GB only |
| Change-size comparison, 10% and 50% | Yes | Real US only |
| perf on the kernel order case | Yes | No, timings only |

## What wasn't done

- **CSV.** No CSV edition was available, so the comparison in the spec's terms isn't measured.
- **URL feeds.** No real feed was tried. The 400,000 sets are synthetic: separated prefixes in `240.0.0.0/4` and `2001:db8::/32`, and a mix of lengths with some touching. Those ranges are used because the documentation ranges can't hold 400,000 entries, and they're nobody's.
- **Real database churn.** There's one release of each database, so every "next generation" is the current list with a percentage of ranges randomly removed, split, grown or added. How much a real monthly or weekly release changes isn't known.
- **The nft function by name.** Building nft with symbols in the VM was stopped by a permission check in this session, so the function in nft that's responsible is an inference from reading its source, as marked. The kernel side of the order result is from perf.
- **A long-running control plane.** Each run was a fresh process, so memory and time in a daemon that holds its lists aren't known, nor are several sets changed in one transaction, which `04-firewall.md` requires for nested aliases.
- **The cause of the one-transaction leak.** It's measured, and avoided, but not proved.
- **Dynamic entries, timeouts and sets with both static and dynamic contents.** Not touched.
- **Real hardware.** The reference box isn't in this. veth forwards in the sender's softirq, which a real NIC does not.
- **`match-on` other than location, `continent_code`, and networks with no record.** Not extracted.

## Files

```
00-data.sh               Builds synthetic data. 02-mmdb.sh builds real lists. Neither is ever in the repo
01-repro-diff.sh         The 06 difference on 06's generator, with its start octets moved into 240.0.0.0/4. The first three runs at each size used 06's own octets. Re-runs at 50,000 and 200,000 gave the same times and the same failure at the same position
02-mmdb.sh               Real counts, extraction time and memory
03-diff-breakdown.sh     Add, delete and both, at several sizes. perf on nft
03b-delete-failure.sh    The failure at 200,000, and Go on the same set
03c-delete-boundary.sh   Boundary sweep on both families, and what nft sends
03d-perf-kernel.sh       perf on the element-order case
03e-ipv6.sh              IPv6 versions of the above, including real data
04-parity.sh             Same results from Go and nft, random generations, library limits
04b-order.sh             Element order
04c-truncation-v6.sh     Oversized messages on IPv6
05-methods.sh            Time and memory per method, verified against a kernel dump
05b-load.sh              First load and memory held
06-atomic.sh             Atomicity under traffic, with the positive control
07-forwarding.sh         iperf3 during an update
08-lookup.sh             Lookup cost. 08b-lookup-spread.sh spreads the sources
09-set-options.sh        Set options
10-concat.sh             The two-field set
*.go                     aspd, the test tool
```

Build: `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o aspd .`, then copy it and the scripts to a work directory with `mm/` holding the databases. Run as root. `apk add iperf3 perf ethtool strace time coreutils util-linux-misc`.
