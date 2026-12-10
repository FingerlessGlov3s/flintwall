#!/usr/bin/env python3
"""What the probes saw around each commit, for scale2.sh's commitload.

  scale2probe.py <prefix>

reads <prefix>.ping (ping -D -i 0.002 from the client), <prefix>.iperf (iperf3 -i 1),
<prefix>.commits (commit.sh's lines, the router's clock), <prefix>.outage (the positive control's
start and end, the router's clock) and <prefix>.clock (router minus client), and prints one line each:
lost pings and the worst round trip inside the commits' windows, outside them, and in the outage; and
iperf3's slowest second and retransmits. A window is a change's start to its end, plus 50 ms each side.
"""
import re
import sys


def main(prefix):
    off = 0.0
    try:
        off = float(open(prefix + ".clock").read().split("=")[1])
    except (OSError, ValueError, IndexError):
        pass
    # Pings: received ones with their time, and the sequence numbers that never came back
    got = {}
    sent = 0
    # icmp_seq is 16 bits: past 65535 it starts again at 0, so a run of more is counted on
    wrap = last = 0
    for line in open(prefix + ".ping", encoding="utf-8", errors="replace"):
        m = re.search(r"^\[([\d.]+)\].*icmp_seq=(\d+).*time=([\d.]+) ms", line)
        if m:
            q = int(m.group(2)) + wrap
            if q < last - 30000:
                wrap += 65536
                q += 65536
            last = q
            got[q] = (float(m.group(1)), float(m.group(3)))
        m = re.search(r"(\d+) packets transmitted", line)
        if m:
            sent = int(m.group(1))
    if not got:
        print(f"{prefix}: no pings")
        return
    seqs = sorted(got)
    sent = sent or seqs[-1]
    t_first = got[seqs[0]][0] - (seqs[0] - 1) * 0.002
    have = set(seqs)
    import bisect

    def when(seq):
        # A lost one's send time: between the neighbours that came back
        i = bisect.bisect_left(seqs, seq)
        lo = seqs[i - 1] if i > 0 else None
        hi = seqs[i] if i < len(seqs) else None
        if lo is not None and hi is not None:
            a, b = got[lo][0] - got[lo][1] / 1000, got[hi][0] - got[hi][1] / 1000
            return a + (b - a) * (seq - lo) / (hi - lo)
        return t_first + (seq - 1) * 0.002

    missing = [q for q in range(1, sent + 1) if q not in have]
    # The router's clock against the client's: roughly from .clock (two ssh calls apart), then exactly
    # from the outage, whose start is the first of the longest run of lost pings near it
    out_s = out_e = None
    for line in open(prefix + ".outage", encoding="utf-8", errors="replace"):
        if line.startswith("outage-start="):
            out_s = float(line.split("=")[1])
        if line.startswith("outage-end="):
            out_e = float(line.split("=")[1])
    runs, run = [], []
    for q in missing:
        if run and q == run[-1] + 1:
            run.append(q)
        else:
            if run:
                runs.append(run)
            run = [q]
    if run:
        runs.append(run)
    aligned = "rough"
    if out_s is not None:
        near = [r for r in runs if abs(when(r[0]) + off - out_s) < 5 and len(r) >= 20]
        if near:
            best = max(near, key=len)
            off = out_s - when(best[0])
            aligned = "by the outage"
    wins = []
    for line in open(prefix + ".commits", encoding="utf-8", errors="replace"):
        m = re.search(r"^(\S+) start=([\d.]+) end=([\d.]+) ms=(\d+)", line)
        if m:
            wins.append((m.group(1), float(m.group(2)) - off - 0.05, float(m.group(3)) - off + 0.05, int(m.group(4))))
    if out_s is not None:
        out_s, out_e = out_s - off - 0.05, out_e - off + 1.05  # a lost echo's answer is waited for 1 s

    def place(t):
        if out_s is not None and out_s <= t <= out_e:
            return "outage"
        for w in wins:
            if w[1] <= t <= w[2]:
                return "commit"
        return "quiet"

    lost = {"commit": 0, "quiet": 0, "outage": 0}
    rtt = {"commit": [], "quiet": [], "outage": []}
    for seq in missing:
        lost[place(when(seq))] += 1
    for seq in seqs:
        t, ms = got[seq]
        rtt[place(t - ms / 1000)].append(ms)

    def p(vals, q):
        if not vals:
            return 0.0
        v = sorted(vals)
        return v[min(len(v) - 1, int(len(v) * q))]

    in_commit = sum(w[2] - w[1] for w in wins)
    # iperf3: each second's sum, on the ping's clock (both start together)
    secs = []
    retr = 0
    for line in open(prefix + ".iperf", encoding="utf-8", errors="replace"):
        m = re.search(r"\[SUM\]\s+([\d.]+)-([\d.]+)\s+sec\s+\S+\s+\S+\s+([\d.]+)\s+(\w)bits/sec\s+(\d+)?", line)
        if m and "sender" not in line and "receiver" not in line:
            v = float(m.group(3)) * {"G": 1000, "M": 1, "K": 0.001}.get(m.group(4), 1)
            secs.append((float(m.group(1)), v))
            if m.group(5):
                retr += int(m.group(5))
    base = t_first
    sec_in = [v for s, v in secs if any(w[1] - 1 <= base + s <= w[2] for w in wins)]
    sec_out = [v for s, v in secs if v and not any(w[1] - 1 <= base + s <= w[2] for w in wins) and not (out_s and out_s - 1 <= base + s <= out_e)]
    print(
        f"{prefix.split('/')[-1]}: clocks {aligned}; pings {sent} sent; lost in commits {lost['commit']} ({in_commit:.1f} s of windows, {len(wins)} changes), "
        f"lost elsewhere {lost['quiet']}, lost in the outage {lost['outage']} (the control, which must see some); "
        f"rtt p99/max in commits {p(rtt['commit'], .99):.2f}/{max(rtt['commit'], default=0):.2f} ms, elsewhere {p(rtt['quiet'], .99):.2f}/{max(rtt['quiet'], default=0):.2f} ms; "
        f"iperf3 Mb/s min in commit seconds {min(sec_in, default=0):.0f}, min elsewhere {min(sec_out, default=0):.0f}, retransmits {retr}"
    )


if __name__ == "__main__":
    main(sys.argv[1])
