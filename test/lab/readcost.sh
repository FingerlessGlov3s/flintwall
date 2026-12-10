#!/bin/sh
# What a read costs the core on a box, read-only, with the box's own CLI (for a box whose writable mounts are noexec,
# where no other client can run): each command is given to one `flint` process N times, and the core's CPU (its own
# and its reaped children's, from /proc) over that run, less what it spends at rest over a sample of the same length
# just after, is divided by N. Only read commands: get, status. Run as root on the box:
#
#   N=50 sh readcost.sh 'get /interface' 'status /system/resource' ...
#
# or from another machine: ssh root@<box> 'N=50 sh -s' "'get /interface'" < test/lab/readcost.sh
# Each line: the command, the run's length, the core's CPU per command in ms, and the bytes the CLI printed per command
# (its own indented JSON, larger than what the core sent). The CLI's own start and the schema it reads are in the
# warm-up run, not in the figures.
C=${C:-$(pidof flintwalld | cut -d' ' -f1)}
N=${N:-50}
t() { awk '{print $14+$15+$16+$17}' "/proc/$C/stat"; }
now() { awk '{print $1}' /proc/uptime; }
out=$(mktemp)
for cmd in "$@"; do
	case "$cmd" in get\ * | status\ *) ;; *) echo "only get and status: $cmd" >&2; exit 2 ;; esac
	echo "$cmd" | flint --json >/dev/null 2>&1
	a=$(t); s=$(now)
	i=0; while [ $i -lt "$N" ]; do echo "$cmd"; i=$((i + 1)); done | flint --json >"$out" 2>&1
	b=$(t); e=$(now); bytes=$(wc -c <"$out")
	el=$(awk -v s="$s" -v e="$e" 'BEGIN{print e-s}')
	sleep "$(awk -v x="$el" 'BEGIN{print (x>8?8:(x<1?1:x))}')"
	c=$(t); e2=$(now)
	awk -v a="$a" -v b="$b" -v c="$c" -v el="$el" -v e="$e" -v e2="$e2" -v n="$N" -v by="$bytes" -v cmd="$cmd" 'BEGIN{rest=(c-b)/100*el/(e2-e); printf "%-45s %4d in %.2f s: core %.1f ms each (run %.2f s, rest %.2f s), %d bytes each\n", cmd, n, el, 1000*((b-a)/100-rest)/n, (b-a)/100, rest, by/n}'
done
rm -f "$out"
