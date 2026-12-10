#!/bin/sh
# Builds the binaries and the network tests here, copies them to a lab VM, and runs them there
# as root. Linux-only tests have to run on Linux: this is how.
#
#   VM=root@<address> JUMP=root@<proxmox-host> sh test/lab/run-net-tests.sh [go test flags]
#
# The VM needs: iproute2, iputils, ethtool, wireguard-tools-wg, tcpdump, conntrack-tools and
# linux-lts, as test/lab/proxmox-vm.sh and test/net/README.md describe, and for the WAN tests
# and the DHCP servers the daemons, Kea's packages and test servers that README lists. All test
# traffic stays in namespaces inside the VM.
#
# VM_TMPDIR, if set, is the VM's TMPDIR for the run: a hardened box mounts /tmp noexec, and the daemons' helpers are run from the test's directory (A-2540).
# DIR is where the binaries go on the VM, /root/fw unless set, and RUN tags this run's
# namespaces and cables, so two runs with their own DIR and RUN can share a VM.
set -eu
: "${VM:?set VM to root@address}"
SSH=${SSH:-ssh}
SCP=${SCP:-scp}
DIR=${DIR:-/root/fw}
RUN=${RUN:-}
OPTS="-o BatchMode=yes"
[ -n "${JUMP:-}" ] && OPTS="$OPTS -o ProxyJump=$JUMP"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT" "$OUT.skips" "$OUT.rc"' EXIT
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
# The tests' daemon has --no-firewall, which only a build with this tag has (A-89). The shipped build
# goes alongside, so a test can read that it doesn't.
go build -tags flintwall_test -o "$OUT/flintwalld" ./cmd/flintwalld
# The same with the schema version read from FLINTWALL_SCHEMA_VERSION, for T-HA-8: one binary stands for the images
# before and after a schema change (A-1398). Nothing that ships is built so.
go build -tags "flintwall_test schematest" -o "$OUT/flintwalld-schematest" ./cmd/flintwalld
go build -o "$OUT/flintwalld-shipped" ./cmd/flintwalld
go build -o "$OUT/flint" ./cmd/flint
go build -o "$OUT/flintwall-hook" ./cmd/flintwall-hook
# The helper alarm mail and webhooks go out through, which TestAlarmMailLeavesAsTheNotifyUser runs as the notify user.
go build -o "$OUT/fw-notify" ./cmd/fw-notify
go build -o "$OUT/flintwall-kea-hook" ./cmd/flintwall-kea-hook
go build -o "$OUT/flintwall-web" ./cmd/flintwall-web
# The MCP conformance oracle's lab client (the official SDK, its own module): TestMCPOnTheRealStack runs it in a host's namespace.
go -C test/mcpconform build -o "$OUT/mcpclient" ./cmd/mcpclient
# The update flow's real fw-update (the core runs it as the updater's uid) and the release mirror the update
# tests serve from a namespace: T-UPD-15, T-UPD-19, T-UPD-20.
go build -tags flintwall_test -o "$OUT/fw-update" ./cmd/fw-update
go build -o "$OUT/updsrv" ./test/update/updsrv
# The release tooling the release-notes test packs and indexes a release with (A-2376).
go build -o "$OUT/fw-release" ./cmd/fw-release
# The container manager, which the container tests pack into a component of their own (T-CT).
go build -o "$OUT/flintwall-ctr" ./cmd/flintwall-ctr
# The Rust programs, flintwall-connlog (the connection log, A-765, A-802), which every firewall box
# runs from FLINTWALL_BIN, and flintwall-logd (A-801), which the logging tests run from there: the
# workspace in rust/, built from there so its .cargo/config.toml links them with rust-lld, static for
# musl. rustup's cargo is in ~/.cargo/bin, which may not be on PATH.
command -v cargo >/dev/null 2>&1 || PATH="$HOME/.cargo/bin:$PATH"
(cd rust && cargo build --locked --release --target x86_64-unknown-linux-musl)
cp rust/target/x86_64-unknown-linux-musl/release/flintwall-connlog rust/target/x86_64-unknown-linux-musl/release/flintwall-logd "$OUT/"
go test -c -o "$OUT/nettest" ./test/net
# The bound-ICMP test addon, which the TestBoundICMP tests run in the box's namespace as an addon's uid.
go build -o "$OUT/boundicmp" ./test/addon/boundicmp
# The addon sandbox's init and the socket-option probe, which TestAddonBindToDevice runs in it, with
# the grants of three real manifests (A-780).
go build -o "$OUT/fw-addon-run" ./cmd/fw-addon-run
go build -o "$OUT/bindprobe" ./test/addon/bindprobe
# The shipped addons, which the addon lab tests pack with keys of their own and run through the core.
go build -trimpath -o "$OUT/ddns" ./addons/ddns
go build -trimpath -o "$OUT/port-mapping" ./addons/port-mapping
go build -trimpath -o "$OUT/vpn-manager" ./addons/vpn-manager
for a in ddns port-mapping vpn-manager; do cp "addons/$a/manifest.json" "$OUT/manifest-$a.json"; done
cp test/addon/boundicmp/manifest.json "$OUT/manifest-boundicmp.json"
# The resolver's load generator, for TestDNSResolverLoad (FLINTWALL_DNS_LOAD=1).
go build -o "$OUT/dnsload" ./test/lab/throughput/dnsload
# The BIRD generator's golden files, which TestBIRDParsesGeneratedConfig gives to bird -p.
for f in internal/bird/conf/testdata/*.conf; do cp "$f" "$OUT/bird-golden-$(basename "$f")"; done
# And the probe pack, which TestBIRDProbes gives to bird -p, one construct at a time.
for f in test/net/testdata/bird-probes/*.conf; do cp "$f" "$OUT/bird-probes-$(basename "$f")"; done
# A recorded smartctl reading, which the disk tests serve from a stand-in smartctl.
cp internal/recon/disk/testdata/qemu-nvme.json "$OUT/"
# The break checks only run nettest, and build many times over.
if [ -z "${NET_ONLY:-}" ]; then
	go test -c -o "$OUT/netdevtest" ./internal/recon/netdev
	go test -c -o "$OUT/identitytest" ./internal/recon/identity
	go test -c -o "$OUT/e2etest" ./test/e2e
fi
# shellcheck disable=SC2086
$SSH $OPTS "$VM" "mkdir -p $DIR && rm -f $DIR/*"
# shellcheck disable=SC2086
$SCP $OPTS "$OUT"/* "$VM:$DIR/"
# FLINTWALL_CONNFLOOD=1 runs the connection log's flood measurement (RUST-1), with the throughput
# suite's generator built on the VM, and its CONNFLOOD_* settings passed on.
if [ -n "${FLINTWALL_CONNFLOOD:-}" ]; then
	# shellcheck disable=SC2086
	$SSH $OPTS "$VM" "cat >$DIR/flood.c && gcc -O2 -static -pthread -o $DIR/flood $DIR/flood.c" <test/lab/throughput/flood.c
fi
CONNFLOOD_ENV=""
for v in $(env | sed -n 's/^\(FLINTWALL_CONNFLOOD\|CONNFLOOD_[A-Z]*\)=.*/\1/p'); do
	eval "val=\${$v}"
	q=$(printf %s "$val" | sed "s/'/'\\''/g")
	CONNFLOOD_ENV="$CONNFLOOD_ENV $v='$q'"
done
# FLINTWALL_DNS_LOAD=1 runs the resolver's measurement, and FLINTWALL_HA_SYNC_NICS=<nic>,<nic> puts
# the HA pair's sync link on two of the VM's own NICs, passed on to the VM below.
# The peer's and the real service's tests (test/net/README.md) take their setup from FW_PEER_* and
# FW_REAL_* variables (and FW_ETH_NICS and FW_BM_*, the physical box's NICs and peer, test/lab/baremetal/README.md; FW_ES_ONLY, the field list for a run of the every-setting tests), passed on as they are here, each quoted for the VM's shell.
# So are FLINTWALL_DISK_MIN (the number of disks TestDiskReadsTheRealDisks expects, 1 on the physical box), FLINTWALL_MMDB (a directory on the VM with GeoLite2-Country.mmdb and GeoLite2-ASN.mmdb: copy the files there by hand, they never go in the repo), FLINTWALL_MMDB_ASNS and FLINTWALL_MMDB_ADDRESSES, for TestRealCountryData. |FLINTWALL_MMDB[A-Z_]*|FLINTWALL_DISK_MIN|FLINTWALL_ROUTESCALE and the FLINTWALL_ROUTESCALE_* names (the NIC, the sizes and the thresholds) go the same way, for TestRoutingScale.
PEER_ENV=""
for v in $(env | sed -n 's/^\(FW_\(PEER\|REAL\|CT\|ES\|ETH\|BM\|POLL\)_[A-Z0-9_]*\|FLINTWALL_MMDB[A-Z_]*\|FLINTWALL_DISK_MIN\|FLINTWALL_OLD_FLINTWALLD\|FLINTWALL_ROUTESCALE[A-Z0-9_]*\)=.*/\1/p'); do
	eval "val=\${$v}"
	q=$(printf %s "$val" | sed "s/'/'\\\\''/g")
	PEER_ENV="$PEER_ENV $v='$q'"
done
# The real service's login never crosses on a command line: REAL_ENV names a root-only file already
# on the VM, holding L2TP_SERVER, L2TP_USER and L2TP_PASS, which the VM's shell reads itself.
REAL_LOGIN=""
[ -n "${REAL_ENV:-}" ] && REAL_LOGIN="set -a; . $REAL_ENV; set +a; export FW_REAL_L2TP_SERVER=\"\$L2TP_SERVER\" FW_REAL_L2TP_USER=\"\$L2TP_USER\" FW_REAL_L2TP_PASS=\"\$L2TP_PASS\";"
# Each argument single-quoted for the VM's shell, so -test.run 'A|B' is a pattern there, not a pipe.
ARGS=""
for a in "$@"; do
	# The older form, "'A|B'", already quoted for the VM, still works: one layer of quotes goes.
	case "$a" in \'*\') a=${a#\'}; a=${a%\'} ;; esac
	ARGS="$ARGS '$(printf '%s' "$a" | sed "s/'/'\\\\''/g")'"
done
SKIPLOG=$OUT.skips
RCFILE=$OUT.rc
# shellcheck disable=SC2086
{ rc=0; $SSH $OPTS "$VM" "cd $DIR && chmod +x $DIR/* && modprobe -a wireguard bonding 8021q bridge dummy vxlan ip_gre ip6_gre ipip sit nf_conntrack ppp_generic pppoe pppox l2tp_ppp l2tp_netlink l2tp_eth 2>/dev/null; $REAL_LOGIN ${VM_TMPDIR:+TMPDIR=$VM_TMPDIR }FLINTWALL_NETTEST=1${ALLOW_SKIPS:+ FLINTWALL_ALLOW_SKIPS=1} FLINTWALL_NETTEST_RUN=$RUN FLINTWALL_BIN=$DIR$PEER_ENV$CONNFLOOD_ENV${KEEP_ON_FAIL:+ FLINTWALL_KEEP_ON_FAIL=1}${FLINTWALL_DNS_LOAD:+ FLINTWALL_DNS_LOAD=1}${FLINTWALL_HA_SYNC_NICS:+ FLINTWALL_HA_SYNC_NICS=$FLINTWALL_HA_SYNC_NICS} ./nettest -test.timeout=90m -test.v$ARGS" || rc=$?; echo $rc >"$RCFILE"; } | tee "$SKIPLOG"
rc=$(cat "$RCFILE")
# A skip that is not a helper or a measurement is a prerequisite the VM lacks: listed, counted, and a failure unless ALLOW_SKIPS=1.
sh "$(dirname "$0")/skipcheck.sh" "$SKIPLOG" || rc=1
exit "$rc"
