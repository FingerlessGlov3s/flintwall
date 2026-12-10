#!/bin/sh
# Runs the network suite split across several lab VMs at once. Much of the suite waits on real
# time, such as rate history, renewal timers and failover, so splitting it cuts the wall-clock
# time nearly in proportion to the VMs given.
#
#   VMS="root@<a> root@<b> root@<c>" sh test/lab/run-net-shards.sh [go test flags]
#
# The binaries are built once, here, as run-net-tests.sh builds them, and copied to every VM.
# Tests are given out by their time in TIMES (default test/lab/net-test-times.txt, lines of
# "<Test> <seconds>"), longest first to whichever shard has least so far, so the slow timer tests
# land on different VMs. A test missing from TIMES counts as DEFAULT_SECONDS (60). Each VM runs
# its shard alone, with the same environment run-net-tests.sh sets. Each VM needs what that
# script's VM needs.
#
# Each shard's log goes to LOGS (a new directory under /tmp unless set), with times.txt, the
# times measured in this run, ready to replace TIMES. The exit status is non-zero if any shard
# failed, and every failing test is listed at the end. Each shard has a Go test timeout of TIMEOUT
# (default 5h): TestEveryBGPSetting alone takes about 4 h, so 90 minutes killed it, and the shards run it as its
# parts (Peer0 to Peer3, Template0 to Template3, Instance, Bird, Bfd, Table: about 112 and 103 cases of the 246 in four parts each, so an hour at most) instead.
set -eu
: "${VMS:?set VMS to the VMs, as \"root@a root@b\"}"
SSH=${SSH:-ssh}
SCP=${SCP:-scp}
DIR=${DIR:-/root/fw}
TIMES=${TIMES:-test/lab/net-test-times.txt}
DEFAULT_SECONDS=${DEFAULT_SECONDS:-60}
OPTS="-o BatchMode=yes"
[ -n "${JUMP:-}" ] && OPTS="$OPTS -o ProxyJump=$JUMP"
# Tests left off the shards because they need a fixture the shard VMs lack. TestEveryHA* is the HA
# pair's too (it needs the patched conntrack library), though its name does not start with TestHA,
# and TestEveryContainer* is the container lab's (it needs the docker-registry), though its name does
# not start with TestContainer.
# EXCLUDE set in the environment replaces this; set empty to exclude nothing.
# TestEveryBGPSetting$ (the whole, 4 h in one test) is left out too: its parts are in.
EXCLUDE=${EXCLUDE-^(TestHA|TestEveryHA|TestContainer|TestEveryContainer|TestPeer|TestMultiWANPeerL2TP|TestRealL2TP|TestRoutingScale|TestEveryBGPSetting\$)}
LOGS=${LOGS:-$(mktemp -d)}
mkdir -p "$LOGS"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT

(
	export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
	go build -tags flintwall_test -o "$OUT/flintwalld" ./cmd/flintwalld
	go build -o "$OUT/flintwalld-shipped" ./cmd/flintwalld
	# What run-net-tests.sh also builds, which the schema, update, container and addon tests need.
	go build -tags "flintwall_test schematest" -o "$OUT/flintwalld-schematest" ./cmd/flintwalld
	go build -tags flintwall_test -o "$OUT/fw-update" ./cmd/fw-update
	go build -o "$OUT/updsrv" ./test/update/updsrv
	go build -o "$OUT/fw-release" ./cmd/fw-release
	go build -o "$OUT/flintwall-ctr" ./cmd/flintwall-ctr
	go build -trimpath -o "$OUT/ddns" ./addons/ddns
	go build -trimpath -o "$OUT/port-mapping" ./addons/port-mapping
	go build -trimpath -o "$OUT/vpn-manager" ./addons/vpn-manager
	# The MCP conformance oracle's lab client (its own module), which TestMCPOnTheRealStack runs.
	go -C test/mcpconform build -o "$OUT/mcpclient" ./cmd/mcpclient
	go build -o "$OUT/flint" ./cmd/flint
	go build -o "$OUT/flintwall-hook" ./cmd/flintwall-hook
	# The helper alarm mail and webhooks go out through (TestAlarmMailLeavesAsTheNotifyUser runs it as the notify user).
	go build -o "$OUT/fw-notify" ./cmd/fw-notify
	go build -o "$OUT/flintwall-kea-hook" ./cmd/flintwall-kea-hook
	go build -o "$OUT/flintwall-web" ./cmd/flintwall-web
	go test -c -o "$OUT/nettest" ./test/net
	# What run-net-tests.sh ships beside them for the addon, bound-ICMP, BIRD and resolver tests,
	# which fail with "isn't beside the daemon" or "only 0 golden files" without it.
	go build -o "$OUT/boundicmp" ./test/addon/boundicmp
	go build -o "$OUT/fw-addon-run" ./cmd/fw-addon-run
	go build -o "$OUT/bindprobe" ./test/addon/bindprobe
	go build -o "$OUT/dnsload" ./test/lab/throughput/dnsload
)
for a in ddns port-mapping vpn-manager; do cp "addons/$a/manifest.json" "$OUT/manifest-$a.json"; done
cp test/addon/boundicmp/manifest.json "$OUT/manifest-boundicmp.json"
for f in internal/bird/conf/testdata/*.conf; do cp "$f" "$OUT/bird-golden-$(basename "$f")"; done
for f in test/net/testdata/bird-probes/*.conf; do cp "$f" "$OUT/bird-probes-$(basename "$f")"; done
# The Rust programs, flintwall-connlog (the connection log, A-765, A-802) and flintwall-logd (A-801):
# the workspace in rust/, built from there so its .cargo/config.toml links them with rust-lld, static
# for musl. rustup's cargo is in ~/.cargo/bin, which may not be on PATH.
command -v cargo >/dev/null 2>&1 || PATH="$HOME/.cargo/bin:$PATH"
(cd rust && cargo build --locked --release --target x86_64-unknown-linux-musl)
cp rust/target/x86_64-unknown-linux-musl/release/flintwall-connlog rust/target/x86_64-unknown-linux-musl/release/flintwall-logd "$OUT/"
cp internal/recon/disk/testdata/qemu-nvme.json "$OUT/"

# Every top-level test in the package, from the source, so nothing is left out of every shard.
grep -ho '^func Test[A-Za-z0-9_]*(t \*testing\.T)' test/net/*_test.go | sed 's/^func \(Test[A-Za-z0-9_]*\).*/\1/' | sort -u | { if [ -n "${EXCLUDE:-}" ]; then grep -Ev "$EXCLUDE" || true; else cat; fi; } >"$OUT/tests"
# EXCLUDE is an extended regex of test names left out of the shards because they need a fixture the
# shard VMs lack (the HA pair's patched library, the container lab, the PPPoE/L2TP peer); the caller
# runs them on a VM that has it.
n=0
for vm in $VMS; do n=$((n + 1)); done
echo "$(wc -l <"$OUT/tests") tests over $n VMs; logs in $LOGS"

# Longest first, each to the shard with the least time so far.
touch "$OUT/times"
[ -f "$TIMES" ] && cp "$TIMES" "$OUT/times"
awk -v n="$n" -v def="$DEFAULT_SECONDS" '
	FNR == NR { t[$1] = $2; next }
	{ s = ($1 in t) ? t[$1] : def; print s, $1 }
' "$OUT/times" "$OUT/tests" | sort -rn | awk -v n="$n" '
	BEGIN { for (i = 1; i <= n; i++) load[i] = 0 }
	{
		best = 1
		for (i = 2; i <= n; i++) if (load[i] < load[best]) best = i
		load[best] += $1
		print best, $2
	}
	END { for (i = 1; i <= n; i++) printf "shard %d: about %d s\n", i, load[i] > "/dev/stderr" }
' >"$OUT/plan"

i=0
for vm in $VMS; do
	i=$((i + 1))
	re="^($(awk -v s="$i" '$1 == s { printf "%s%s", sep, $2; sep = "|" }' "$OUT/plan"))\$"
	(
		rc=0
		# shellcheck disable=SC2086
		$SSH $OPTS "$vm" "mkdir -p $DIR && rm -f $DIR/*" &&
			# shellcheck disable=SC2086
			$SCP -q $OPTS "$OUT"/* "$vm:$DIR/" &&
			# shellcheck disable=SC2086
			$SSH $OPTS "$vm" "cd $DIR && chmod +x $DIR/* && modprobe -a wireguard bonding 8021q bridge dummy vxlan ip_gre ip6_gre ipip sit nf_conntrack ppp_generic pppoe pppox l2tp_ppp l2tp_netlink l2tp_eth 2>/dev/null; FLINTWALL_NETTEST=1 FLINTWALL_NETTEST_RUN=${RUN:-}${ALLOW_SKIPS:+ FLINTWALL_ALLOW_SKIPS=1} FLINTWALL_BIN=$DIR ./nettest -test.timeout=${TIMEOUT:-5h} -test.v -test.run '$re' $*" || rc=$?
		echo $rc >"$LOGS/shard-$i.exit"
	) >"$LOGS/shard-$i.log" 2>&1 &
done
wait

# Top-level results only: a subtest's line is indented.
sed -n 's/^--- \(PASS\|FAIL\|SKIP\): \(Test[A-Za-z0-9_]*\) (\([0-9.]*\)s)$/\2 \3 \1/p' "$LOGS"/shard-*.log | sort >"$LOGS/results"
awk '{ printf "%s %d\n", $1, $2 + 0.5 }' "$LOGS/results" >"$LOGS/times.txt"
pass=$(grep -c ' PASS$' "$LOGS/results" || true)
fail=$(grep -c ' FAIL$' "$LOGS/results" || true)
skip=$(grep -c ' SKIP$' "$LOGS/results" || true)
ran=$(wc -l <"$LOGS/results")
total=$(wc -l <"$OUT/tests")
echo "passed $pass, failed $fail, skipped $skip, of $total tests"
status=0
if [ "$fail" -gt 0 ]; then
	echo "failed:"
	sed -n 's/ [0-9.]* FAIL$//p' "$LOGS/results" | sed 's/^/  /'
	status=1
fi
# A test with no result line means its shard stopped early, such as a panic or a timeout.
if [ "$ran" -lt "$total" ]; then
	echo "no result for $((total - ran)) tests, so a shard stopped early:"
	cut -d' ' -f1 "$LOGS/results" | comm -13 - "$OUT/tests" | sed 's/^/  /'
	status=1
fi
# Skips are listed and counted: all but a helper or a measurement fail the run unless ALLOW_SKIPS=1.
sh "$(dirname "$0")/skipcheck.sh" "$LOGS"/shard-*.log || status=1
# A shard with no exit file died before it could write one: that is a failure too.
i=0
for vm in $VMS; do
	i=$((i + 1))
	[ "$(cat "$LOGS/shard-$i.exit" 2>/dev/null)" = 0 ] || status=1
done
exit $status
