# Shared by the memory spike's scripts. Sourced, on the VM being measured. See README.md.
set -u

RES=${RES:-/root/mem/results}
RUN=${RUN:-/root/mem/run}
MEMTOOL=${MEMTOOL:-/root/mem/memtool}
mkdir -p "$RES" "$RUN"

FAILED=${FAILED:-0}
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILED=1; }
need() { command -v "$1" >/dev/null || { echo "FATAL: $1 not installed"; exit 2; }; }

arcstat() { awk -v k="$1" '$1 == k {print $3}' /proc/spl/kstat/zfs/arcstats 2>/dev/null; }
mi() { awk -v k="$1:" '$1 == k {print $2; exit}' /proc/meminfo; }

# Sets a cap at runtime. The product sets it on the kernel command line, and the code path that
# enforces it is the same.
arc_cap() { # bytes, or 0 for the default
	echo "$1" >/sys/module/zfs/parameters/zfs_arc_max
	sleep 2
}

# Reads real data until the ARC stops growing, then checks it reached its cap. Reading files on an
# imported pool that were written before export is what makes these real misses.
arc_fill() { # "keep" to skip the export, when namespaces are up and would hold the pool busy
	if [ "${1:-}" != keep ]; then
		zpool export mem && zpool import -d /dev mem || { echo "FATAL: pool re-import failed"; exit 2; }
	fi
	for f in /mem/fill/*; do cat "$f" >/dev/null; done
	find /mem/small -type f -exec cat {} + >/dev/null 2>&1
	size=$(arcstat size); cmax=$(arcstat c_max)
	echo "arc_fill: size=$((size >> 20)) MiB c_max=$((cmax >> 20)) MiB"
	if [ "$size" -ge "$((cmax / 100 * 90))" ]; then
		pass "ARC reached its cap: $((size >> 20)) of $((cmax >> 20)) MiB"
	else
		fail "ARC did not reach its cap: $((size >> 20)) of $((cmax >> 20)) MiB"
	fi
}

SNAP_CSV=$RES/snapshots.csv
snap_header="label,time,total_kb,free_kb,available_kb,buffers_kb,cached_kb,anon_kb,shmem_kb,slab_kb,sreclaim_kb,sunreclaim_kb,kstack_kb,pagetables_kb,vmalloc_kb,percpu_kb,arc_mib,arc_c_mib,arc_cmax_mib,arc_min_mib,arc_meta_mib,arc_data_mib,dnode_mib,ct_count,ct_max,oom_kills"
# A row of system-wide figures. Everything is read here, at the moment it's reported.
snap() { # label
	[ -f "$SNAP_CSV" ] || echo "$snap_header" >"$SNAP_CSV"
	ctc=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
	ctm=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo 0)
	ook=$(awk '$1 == "oom_kill" {print $2}' /proc/vmstat)
	awk -v label="$1" -v t="$(date +%s)" -v ctc="$ctc" -v ctm="$ctm" -v ook="$ook" -v arcfile=/proc/spl/kstat/zfs/arcstats '
		BEGIN { while ((getline l < arcfile) > 0) { split(l, f, " "); arc[f[1]] = f[3] } }
		{ sub(":", "", $1); m[$1] = $2 }
		END {
			mib = 1048576
			printf "%s,%s,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%s,%s,%s\n", label, t,
				m["MemTotal"], m["MemFree"], m["MemAvailable"], m["Buffers"], m["Cached"], m["AnonPages"], m["Shmem"],
				m["Slab"], m["SReclaimable"], m["SUnreclaim"], m["KernelStack"], m["PageTables"], m["VmallocUsed"], m["Percpu"],
				arc["size"]/mib, arc["c"]/mib, arc["c_max"]/mib, arc["c_min"]/mib,
				(arc["metadata_size"]+arc["hdr_size"]+arc["dbuf_size"]+arc["dnode_size"]+arc["bonus_size"])/mib,
				arc["data_size"]/mib, arc["dnode_size"]/mib, ctc, ctm, ook
		}' /proc/meminfo >>"$SNAP_CSV"
	tail -1 "$SNAP_CSV" | awk -F, '{printf "SNAP %-34s avail=%5d MiB slab=%5d anon=%5d arc=%5d/%5d ct=%s oom=%s\n", $1, $5/1024, $10/1024, $8/1024, $17, $19, $24, $26}'
}

PROC_CSV=$RES/processes.csv
# Per-process figures, in KiB. PSS counts shared pages once across processes. HWM is the peak RSS.
procs() { # label [names to include, as a regex]
	[ -f "$PROC_CSV" ] || echo "label,comm,pid,threads,rss_kb,rss_anon_kb,hwm_kb,pss_kb" >"$PROC_CSV"
	pat=${2:-.}
	for d in /proc/[0-9]*; do
		[ -r "$d/smaps_rollup" ] || continue
		awk -v label="$1" -v pat="$pat" -v pid="${d#/proc/}" -v smaps="$d/smaps_rollup" '
			$1 == "Name:" {name = $2}
			$1 == "VmRSS:" {rss = $2}
			$1 == "RssAnon:" {anon = $2}
			$1 == "VmHWM:" {hwm = $2}
			$1 == "Threads:" {t = $2}
			END {
				if (rss == "" || name !~ pat) exit
				while ((getline l < smaps) > 0) { split(l, f, " "); if (f[1] == "Pss:") pss = f[2] }
				printf "%s,%s,%s,%s,%d,%d,%d,%d\n", label, name, pid, t, rss, anon, hwm, pss
			}' "$d/status" 2>/dev/null
	done >>"$PROC_CSV"
}

# Lowest MemAvailable and highest RSS of a named process, sampled until told to stop. Peaks between
# samples are missed. VmHWM covers the process, and this covers the system.
sampler_start() { # output-file [process name]
	SAMPLER_OUT=$1
	(
		name=${2:-}
		# Stops with the script that started it, whichever way that script ends
		while kill -0 $$ 2>/dev/null; do
			av=$(mi MemAvailable); fr=$(mi MemFree); ar=$(arcstat size)
			rss=0
			if [ -n "$name" ]; then
				for p in $(pidof "$name" 2>/dev/null); do
					r=$(awk '$1 == "VmRSS:" {print $2}' "/proc/$p/status" 2>/dev/null)
					rss=$((rss + ${r:-0}))
				done
			fi
			echo "$(date +%s) $av $fr $((${ar:-0} >> 20)) $rss"
			sleep 0.5
		done
	) >"$SAMPLER_OUT" &
	SAMPLER_PID=$!
}
sampler_stop() { kill "$SAMPLER_PID" 2>/dev/null; wait "$SAMPLER_PID" 2>/dev/null; }
sampler_min_avail_mib() { awk 'NR == 1 || $2 < m {m = $2} END {printf "%d", m / 1024}' "$1"; }
sampler_max_rss_mib() { awk '$5 > m {m = $5} END {printf "%d", m / 1024}' "$1"; }
sampler_min_arc_mib() { awk 'NR == 1 || $4 < m {m = $4} END {printf "%d", m}' "$1"; }

fw_ns_cleanup() {
	for ns in $(ip netns list 2>/dev/null | awk '{print $1}' | grep '^fwt-'); do
		ip netns pids "$ns" | xargs -r kill 2>/dev/null
		ip netns del "$ns"
	done
}

# Results go in a table as they appear
row() { echo "$*" >>"$RES/${TABLE:-results}.tsv"; echo "ROW: $*"; }
