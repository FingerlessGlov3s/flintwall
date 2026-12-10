#!/bin/sh
# M1's image and tests, run from a dev machine. Everything happens in two VMs on Proxmox: 902 is the
# box under test, and 912 the build machine, both on private bridges.
#
#   PVE_HOST=<proxmox address> sh test/os/run-all.sh [stages]
#
# OS_SET=<n> (default 1) selects one of the lab's sets of VMs, so two runs can go on at once, and a run
# lock per set stops two on one set. See the comments at OS_SET below and test/os/README.md.
#
# or, with the tests driving the VMs through the Proxmox API from a runner VM (backend.sh):
#
#   LAB_BACKEND=pve-api TEST_HOST=<runner> BUILDER_ADDR=<builder> PVE_API_ENV=<credentials file> \
#   PVE_NODE=<node> VMID=<box vmid> RUNNER_VMID=<runner vmid> LAB_NETS="vmbr90=<bridge>.<tag> ..." \
#   DISK_STORE=<storage> sh test/os/run-all.sh [stages]
#
# Stages, default all of them, in order:
#   binaries  builds the Go binaries here, from the last commit (SOURCE=tree: this working tree)
#   sync      copies the image's source to the builder, and the tests to the machine that runs them
#   setup     installs the builder's tools, and with pve-api the runner's. Run once
#   build     the boot environment, ZFSBootMenu, the installer and the ISO
#   check     the build's own tests, on the builder: T-OS-2, and two builds compared
#   release   a signed release file from the build, with the lab key on the builder (M10)
#   updates   the releases test 15 installs, signed with the lab key on the builder from this build's
#             GOOD (default 1.1.0) boot environment, and copied to the machine that runs the tests.
#             Needs a build of VERSION=$GOOD and the same commit's binaries as the 1.0.0 image
#   prepare   fetches the ISO onto the machine that runs the tests, and prepares the box's VM
#   tests     runs each test in tests/ in turn, there, with TESTS= picking some
#   rustaudit the Rust dependency audit (test/lab/rust-audit.sh) on the runner: reports, and never fails the
#             run, as a new advisory would fail runs that have nothing to do with it (A-1267). The
#             runner needs cargo and cargo-audit, and the network for the advisory database
#   fetch     copies the results to test/os/evidence/, or EVIDENCE_DIR
#
# The tests run on the Proxmox host itself with qm-ssh, the default, and on the runner VM with
# pve-api. The second is described in test/os/README.md.
#
# On Windows, set SSH_BIN to the system's ssh.exe. Git Bash's ssh can't reach the agent.
set -eu

# OS_SET picks one of the lab's sets of three VMs (box, builder, runner), so two runs can go on at once,
# one per set. Set 1 is the one the settings below have always named; set N has the ids 10*(N-1)
# higher than set 1's (box 9130, builder 9131, runner 9132 for set 1). The addresses and networks are
# the lab's own and stay out of the repo: they come from a file of KEY=VALUE lines, OS_SET_ENV, by
# default ~/.flintwall-lab/os-set<N>.env, with TEST_HOST, BUILDER_ADDR and LAB_NETS. Anything already
# in the environment wins over the file, so a run that sets them all by hand is as it was.
OS_SET=${OS_SET:-1}
case $OS_SET in
'' | *[!0-9]* | 0)
	echo "OS_SET is the number of a set of lab VMs (1, 2, ...), not '$OS_SET'" >&2
	exit 1
	;;
esac
OS_SET_ENV=${OS_SET_ENV:-$HOME/.flintwall-lab/os-set$OS_SET.env}
if [ -f "$OS_SET_ENV" ]; then
	for v in TEST_HOST BUILDER_ADDR LAB_NETS VMID RUNNER_VMID BUILDER_VMID; do
		eval "have=\${$v:-}"
		[ -z "$have" ] || continue
		val=$(sed -n "s/^$v=//p" "$OS_SET_ENV" | tail -n 1 | tr -d "\"'
")
		[ -z "$val" ] || eval "$v=\$val"
	done
elif [ "$OS_SET" != 1 ] && [ -z "${TEST_HOST:-}" ]; then
	echo "OS_SET=$OS_SET: no $OS_SET_ENV (TEST_HOST, BUILDER_ADDR, LAB_NETS), and TEST_HOST is not set" >&2
	exit 1
fi
export OS_SET
# The ISOs the VMs read live in Proxmox's one ISO storage, shared by every set, so a set other than 1
# names its own: flintwall-m1-s2.iso and flintwall-m1-s2-answer.iso. Without this two sets overwrite
# each other's image and answer files (found on the first run of set 2, while set 1 was in use).
# Set 1 keeps the names it has always had.
ISO_TAG=${ISO_TAG-$([ "$OS_SET" = 1 ] || echo "-s$OS_SET")}
if [ "${LAB_BACKEND:-qm-ssh}" = pve-api ]; then
	set_off=$(((OS_SET - 1) * 10))
	VMID=${VMID:-$((9130 + set_off))}
	RUNNER_VMID=${RUNNER_VMID:-$((9132 + set_off))}
	export VMID RUNNER_VMID
fi
[ -z "${LAB_NETS:-}" ] || export LAB_NETS
[ -z "${TEST_HOST:-}" ] || export TEST_HOST
[ -z "${BUILDER_ADDR:-}" ] || export BUILDER_ADDR

LAB_BACKEND=${LAB_BACKEND:-qm-ssh}
case $LAB_BACKEND in
qm-ssh)
	: "${PVE_HOST:?set PVE_HOST to the Proxmox host's address}"
	TEST_HOST=${TEST_HOST:-$PVE_HOST}
	BUILDER_JUMP=${BUILDER_JUMP-root@$PVE_HOST}
	ISO_DIR=/var/lib/vz/template/iso
	;;
pve-api)
	: "${TEST_HOST:?set TEST_HOST to the runner VM's address}"
	: "${BUILDER_ADDR:?set BUILDER_ADDR to the builder VM's address}"
	: "${PVE_API_ENV:?set PVE_API_ENV to the file with the API's address and credentials}"
	BUILDER_JUMP=${BUILDER_JUMP-}
	ISO_DIR=/root/flintwall-m1/iso
	;;
*)
	echo "LAB_BACKEND is qm-ssh or pve-api, not $LAB_BACKEND" >&2
	exit 1
	;;
esac
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/verdict.sh"
REPO=$(cd "$HERE/../.." && pwd)
WORK=/root/flintwall-m1
BUILDER_ADDR=${BUILDER_ADDR:-10.90.0.22}
VERSION=${VERSION:-1.0.0}
SOURCE=${SOURCE:-head}
BUILD_DIR=${BUILD_DIR:-/root/m1}
LOCAL=${LOCAL_BUILD_DIR:-$HERE/.build}
# Where the logs go. A lab trying something out points it outside the repo.
EVIDENCE=${EVIDENCE_DIR:-$HERE/evidence}
SSH="${SSH_BIN:-ssh} -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
host() { $SSH "root@$TEST_HOST" "$@"; }
# shellcheck disable=SC2086
builder() { $SSH ${BUILDER_JUMP:+-o ProxyJump=$BUILDER_JUMP} "root@$BUILDER_ADDR" "$@"; }

# The runner reaches the API directly, at PVE_HOST in the credentials file: the lab's firewall must
# allow it. Where it can't, API_TUNNEL=1 is the fallback: this machine, which reaches both, carries
# the API to the runner for the run, on the runner's own loopback (and sets sshd's forwarding there).
API_TUNNEL=${API_TUNNEL:-0}
API_TUNNEL_PORT=${API_TUNNEL_PORT:-18006}
api_tunnel() {
	[ "$LAB_BACKEND" = pve-api ] && [ "$API_TUNNEL" = 1 ] || return 0
	api=$(sed -n 's/^PVE_HOST=//p' "$PVE_API_ENV" | tr -d "\"'\r")
	case $api in *:*) ;; *) api=$api:8006 ;; esac
	# Alpine's sshd forwards nothing as shipped. The runner's allows a forward to it, and no other kind.
	host "grep -q '^AllowTcpForwarding remote' /etc/ssh/sshd_config || {
		sed -i 's/^AllowTcpForwarding .*/AllowTcpForwarding remote/' /etc/ssh/sshd_config
		grep -q '^AllowTcpForwarding remote' /etc/ssh/sshd_config || echo 'AllowTcpForwarding remote' >>/etc/ssh/sshd_config
		rc-service sshd reload >/dev/null
	}"
	$SSH -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -R "127.0.0.1:$API_TUNNEL_PORT:$api" "root@$TEST_HOST" &
	TUNNEL_PID=$!
	sleep 3
	kill -0 "$TUNNEL_PID" 2>/dev/null || {
		echo "the API tunnel to the runner didn't stay up. What holds the port there, another run's tunnel or one a stopped run left:" >&2
		host "netstat -tlnp 2>/dev/null | grep ':$API_TUNNEL_PORT '; ps -o pid,etime,args | grep '[s]shd-session'" >&2
		exit 1
	}
}

# One run at a time per set. The lock is a directory on the set's runner (or the host, with qm-ssh),
# holding who took it, so a second run, from any machine, stops with the holder named. A lock left by
# a run that died on THIS machine (its pid is gone) is taken over, with a line saying so. A lock from
# another machine is never judged: the message says how to clear it once the holder is known to be
# gone. Nothing here kills a process. Only a run of just `binaries` takes no lock, as it touches no VM.
RUN_LOCK=/root/flintwall-run.lock.d
LOCK_HELD=0
lock_try() {
	host "mkdir $RUN_LOCK 2>/dev/null && {
		echo $RUN_HOST >$RUN_LOCK/host; echo $$ >$RUN_LOCK/pid; echo '$RUN_WHO' >$RUN_LOCK/who
		date -u +%FT%TZ >$RUN_LOCK/since; echo '$RUN_STAGES' >$RUN_LOCK/stages; }"
}
lock_take() {
	RUN_HOST=$(hostname)
	RUN_WHO=$(id -un 2>/dev/null || echo "?")
	RUN_STAGES=$*
	host true || {
		echo "FAIL: the machine that runs the tests (root@$TEST_HOST) is not reachable: is OS set $OS_SET's runner started?" >&2
		return 1
	}
	lock_try && {
		LOCK_HELD=1
		return 0
	}
	h=$(host "cat $RUN_LOCK/host 2>/dev/null") || h=
	p=$(host "cat $RUN_LOCK/pid 2>/dev/null") || p=
	if [ "$h" = "$RUN_HOST" ] && [ -n "$p" ] && ! kill -0 "$p" 2>/dev/null; then
		echo "run lock: left by pid $p on this machine, which is not running any more: taking it"
		host "rm -rf $RUN_LOCK"
		lock_try && {
			LOCK_HELD=1
			return 0
		}
	fi
	echo "FAIL: OS set $OS_SET is in use by another run: $(host "cd $RUN_LOCK 2>/dev/null && echo \"user \$(cat who) on \$(cat host), pid \$(cat pid), since \$(cat since), stages: \$(cat stages)\"" || echo unknown)" >&2
	echo "Use the other set (OS_SET=<n>), or wait. If that run is certainly gone, clear it with: ssh root@$TEST_HOST rm -rf $RUN_LOCK" >&2
	return 1
}
lock_release() {
	[ "$LOCK_HELD" = 1 ] || return 0
	LOCK_HELD=0
	host "[ \"\$(cat $RUN_LOCK/pid 2>/dev/null)\" = $$ ] && [ \"\$(cat $RUN_LOCK/host 2>/dev/null)\" = $RUN_HOST ] && rm -rf $RUN_LOCK" || true
}
cleanup() {
	[ -z "${TUNNEL_PID:-}" ] || kill "$TUNNEL_PID" 2>/dev/null || true
	! type vm_unlock >/dev/null 2>&1 || vm_unlock
	lock_release
}

# The tree the image is built from. Other work may be going on in this checkout, and none of it
# belongs in an image, so by default it's the last commit, whatever else is lying around.
source_tree() {
	if [ "$SOURCE" = tree ]; then
		echo "$REPO"
		return
	fi
	echo "$LOCAL/src"
}

stage_binaries() {
	rm -rf "$LOCAL"
	mkdir -p "$LOCAL/bin" "$LOCAL/src"
	git -C "$REPO" rev-parse HEAD >"$LOCAL/commit"
	git -C "$REPO" archive HEAD | tar -C "$LOCAL/src" -xf -
	(
		export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
		# Exactly the toolchain go.mod names, downloaded and checked by Go if this machine has another.
		# The binaries are built here, not on the builder, which compiles no Go.
		GOTOOLCHAIN=$(sed -n 's/^toolchain //p' "$LOCAL/src/go.mod")
		[ -n "$GOTOOLCHAIN" ] || {
			echo "go.mod names no toolchain" >&2
			exit 1
		}
		export GOTOOLCHAIN
		have=$(go env GOVERSION)
		[ "$have" = "$GOTOOLCHAIN" ] || {
			echo "go is $have, not the pinned $GOTOOLCHAIN" >&2
			exit 1
		}
		echo "$have" >"$LOCAL/bin/go-version"
		# The core always comes from the last commit: other agents' work in progress isn't in it.
		cd "$LOCAL/src"
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/flintwalld" ./cmd/flintwalld
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/flint" ./cmd/flint
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/flint-auth" ./cmd/flint-auth
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/flintwall-hook" ./cmd/flintwall-hook
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/flintwall-kea-hook" ./cmd/flintwall-kea-hook
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/flintwall-web" ./cmd/flintwall-web
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/fw-update" ./cmd/fw-update
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/fw-notify" ./cmd/fw-notify
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/fw-addon-run" ./cmd/fw-addon-run
		# An addon for test 49 (A-1747): the project's ddns, signed with the lab's development key, which
		# is outside the repo. Without the key the test says so and fails.
		if [ -s "$HOME/.flintwall-lab/addon-dev.key" ]; then
			env -u GOOS -u GOARCH OUT="$LOCAL/addon-dev-test.fwa" KEY="$HOME/.flintwall-lab/addon-dev.key" sh addons/pack.sh ddns >/dev/null
		else
			echo "binaries: no ~/.flintwall-lab/addon-dev.key: test 49 has no package to install" >&2
		fi
		# The pipeline's own tool, for the builder: never in the image.
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/fw-release" ./cmd/fw-release
		GOOS= GOARCH= go run ./cmd/fw-release schema-version >"$LOCAL/bin/schema-version"
		cd "$(source_tree)"
		go build -trimpath -ldflags "-s -w" -o "$LOCAL/bin/fw-platform" ./image/fwplatform
		# The MCP oracle test 79 drives the box's /mcp with: the official SDK's client, in its own module, so it
		# never enters the product. It runs on the runner, not in the image, so it is not in bin/.
		go -C "$(source_tree)/test/mcpconform" build -trimpath -ldflags "-s -w" -o "$LOCAL/mcpclient" ./cmd/mcpclient
	)
	# The Rust programs, flintwall-connlog (the connection log, A-765, A-802) and flintwall-logd
	# (A-801): the workspace in rust/, built here too, once, with exactly the rustc its Cargo.toml's
	# [workspace.package] names, static for musl and linked by rust-lld, from the same commit as the
	# core. rustup's cargo is in ~/.cargo/bin, which may not be on PATH.
	(
		command -v cargo >/dev/null 2>&1 || PATH="$HOME/.cargo/bin:$PATH"
		want=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$LOCAL/src/rust/Cargo.toml")
		have=$(rustc --version | cut -d' ' -f2)
		[ -n "$want" ] && [ "$have" = "$want" ] || {
			echo "rustc is $have, not the pinned $want: rustup toolchain install $want --target x86_64-unknown-linux-musl" >&2
			exit 1
		}
		echo "$have" >"$LOCAL/bin/rust-version"
		CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld CARGO_TARGET_DIR="$LOCAL/rust-target" \
			cargo build --locked --release --target x86_64-unknown-linux-musl --manifest-path "$LOCAL/src/rust/Cargo.toml"
		for b in flintwall-connlog flintwall-logd; do
			cp "$LOCAL/rust-target/x86_64-unknown-linux-musl/release/$b" "$LOCAL/bin/$b"
		done
	)
	ls -l "$LOCAL/bin"
}

stage_sync() {
	# Which tree is copied, said every time: with SOURCE=head, sync copies the tree binaries last
	# unpacked, so a test changed since isn't copied until binaries runs again (round 13).
	if [ "$SOURCE" = tree ]; then
		echo "sync: copying this working tree, at $(git -C "$REPO" rev-parse --short HEAD)$(git -C "$REPO" diff --quiet || echo ', with changes not committed')"
	else
		echo "sync: copying commit $(cut -c1-7 "$LOCAL/commit" 2>/dev/null), unpacked by binaries; HEAD is $(git -C "$REPO" rev-parse --short HEAD)"
		[ "$(cat "$LOCAL/commit" 2>/dev/null)" = "$(git -C "$REPO" rev-parse HEAD)" ] ||
			echo "sync: WARNING: that isn't HEAD. Run binaries first, or SOURCE=tree, or the VM gets the older tree"
	fi
	(cd "$(source_tree)" && tar -cf - --exclude=site/public --exclude=site/resources image site) | builder "rm -rf $BUILD_DIR/image $BUILD_DIR/site; mkdir -p $BUILD_DIR/bin $BUILD_DIR/out; tar -C $BUILD_DIR -xf -"
	# The core's flag defaults and its subsystems' own, which image/build/check-helpers.sh reads to see
	# that every program it runs is in the image (A-1700). Only the non-test Go sources of
	# cmd/flintwalld and internal/.
	(cd "$(source_tree)" && find cmd/flintwalld internal -name '*.go' ! -name '*_test.go' | tar -cf - -T -) | builder "rm -rf $BUILD_DIR/cmd $BUILD_DIR/internal; tar -C $BUILD_DIR -xf -"
	# A tar made on Windows has no exec bit on anything, so the programs get theirs on the builder:
	# install -m gives the image's its own, and fw-release, which the release stage runs as it is,
	# was "Permission denied" without this. The *-version files are text, and stay 644.
	tar -C "$LOCAL" -cf - bin commit | builder "tar -C $BUILD_DIR -xf - && find $BUILD_DIR/bin -type f ! -name '*-version' -exec chmod 755 {} + && find $BUILD_DIR/bin -type f -name '*-version' -exec chmod 644 {} +"
	# SYNC_BUILDER_ONLY=1: the builder's copy only, so an image of another commit can be built while the runner is in a test run (the older image for test 59 and test 47's mixed pair).
	[ -z "${SYNC_BUILDER_ONLY:-}" ] || return 0
	(cd "$(source_tree)/test/os" && tar -cf - lib.sh backend.sh vmlock.sh trial-lib.sh update-lib.sh serial.py pveapi.py setup-runner.sh ppm2png.py tests realbox build-tests) | host "mkdir -p $WORK; rm -rf $WORK/tests; tar -C $WORK -xf -"
	# The backend's settings, which lib.sh reads, and with pve-api the API's credentials, from a file
	# outside the repo, readable by root alone.
	{
		echo "LAB_BACKEND=$LAB_BACKEND"
		for v in VMID RUNNER_VMID BUILDER_ADDR LAB_NETS DISK_STORE PVE_NODE ISO_STORE ISO_TAG; do
			eval "val=\${$v:-}"
			[ -z "$val" ] || printf "%s='%s'\n" "$v" "$val"
		done
	} | host "cat >$WORK/lab.env"
	if [ "$LAB_BACKEND" = pve-api ]; then
		if [ "$API_TUNNEL" = 1 ]; then
			sed "s|^PVE_HOST=.*|PVE_HOST=127.0.0.1:$API_TUNNEL_PORT|" "$PVE_API_ENV"
		else
			cat "$PVE_API_ENV"
		fi | tr -d '\r' | host "umask 077; cat >$WORK/pve-api.env; rm -f $WORK/pve-api.env.ticket"
	fi
	(cd "$(source_tree)" && tar -cf - image/modules.allow image/packages.manifest image/platform.conf) | host "tar -C $WORK -xf -"
	[ ! -s "$LOCAL/addon-dev-test.fwa" ] || host "cat >$WORK/addon-dev-test.fwa" <"$LOCAL/addon-dev-test.fwa"
	[ ! -s "$LOCAL/mcpclient" ] || host "cat >$WORK/mcpclient; chmod 755 $WORK/mcpclient" <"$LOCAL/mcpclient"
	# The tests' answers carry admin's password as an argon2id hash, which only the image's own code
	# makes (A-460): the same fw-platform, run on the Proxmox host.
	tar -C "$LOCAL/bin" -cf - fw-platform | host "tar -C $WORK -xf -; chmod 755 $WORK/fw-platform"
}

stage_setup() {
	builder "sh $BUILD_DIR/image/build/setup-builder.sh"
	if [ "$LAB_BACKEND" = pve-api ]; then
		host "sh $WORK/setup-runner.sh"
		# The runner reaches the builder as the Proxmox host did, by its own key: tests 06 and 09.
		host "cat /root/.ssh/id_rsa.pub" | builder "mkdir -p /root/.ssh; k=\$(cat); grep -qxF \"\$k\" /root/.ssh/authorized_keys 2>/dev/null || echo \"\$k\" >>/root/.ssh/authorized_keys"
	fi
}

stage_build() {
	# SOURCE_DATE_EPOCH set by the caller is the build's time (reproducing another build, BUILD-REPRO-1); else the
	# last commit's.
	epoch=${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct)}
	builder "set -e; cd $BUILD_DIR
		export VERSION=$VERSION BIN=$BUILD_DIR/bin OUT=$BUILD_DIR/out SOURCE_DATE_EPOCH=$epoch GIT_COMMIT=\$(cat commit)
		export UPDATE_MANIFEST=${UPDATE_MANIFEST:-0} ALLOW_NEWER=${ALLOW_NEWER:-0} BUILD_BRANCH=${BUILD_BRANCH:-}
		rm -f out/rootfs-$VERSION.tar
		# Our own builds the lockfile names (A-774, A-1699), made on the builder and kept until what
		# each is built from changes.
		# Not export OURS=\$(...): export's own status would hide a failed build.
		OURS=\$(sh image/build/build-ours.sh \$PWD/ours)
		export OURS
		# The docs site the image carries (A-4373), built for this version and kept for the build's own checks.
		sh image/build/build-docs.sh
		export DOCS=\$PWD/out/docs-$VERSION
		sh image/build/build-rootfs.sh
		# The menu again only when what it's built from has changed, or REBUILD_ZBM says so (A-840).
		[ -f out/zfsbootmenu.efi ] && [ -z '${REBUILD_ZBM:-}' ] && [ \"\$(cat out/zfsbootmenu.inputs 2>/dev/null)\" = \"\$(sh image/build/make-zbm.sh inputs)\" ] || sh image/build/make-zbm.sh
		sh image/build/make-installer.sh"
	if [ "${UPDATE_MANIFEST:-0}" = 1 ]; then
		# Another branch's files are its own (A-603).
		files=image
		default=$(sed -n 's/^ALPINE_BRANCH=//p' "$REPO/image/platform.conf")
		[ -z "${BUILD_BRANCH:-}" ] || [ "$BUILD_BRANCH" = "$default" ] || files=image/branches/$BUILD_BRANCH
		mkdir -p "$REPO/$files"
		builder "cat $BUILD_DIR/out/rootfs-$VERSION.packages" >"$REPO/$files/packages.manifest"
		builder "cat $BUILD_DIR/out/rootfs-$VERSION.lock" >"$REPO/$files/packages.lock"
		# And into the builder's copy of the source, which check's builds start from: without it they
		# compare against the old lock and stop, as the run on 279ce85 did.
		builder "mkdir -p $BUILD_DIR/$files; cp $BUILD_DIR/out/rootfs-$VERSION.packages $BUILD_DIR/$files/packages.manifest; cp $BUILD_DIR/out/rootfs-$VERSION.lock $BUILD_DIR/$files/packages.lock"
	fi
	builder "cat $BUILD_DIR/out/rootfs-$VERSION.sizes; ls -l $BUILD_DIR/out"
}

# A signed release from the build, with the lab's key on the builder (A-604), never in the repo.
# BUILD_BRANCH builds another Alpine branch from this commit (A-603), and RELEASE_VERSION names it.
stage_release() {
	epoch=$(git -C "$REPO" log -1 --format=%ct)
	rv=${RELEASE_VERSION:-$VERSION}
	builder "set -e; cd $BUILD_DIR
		test -f ${RELEASE_KEY:-/root/flintwall-lab-release.key} || { echo 'no lab key on the builder'; exit 1; }
		export ALLOW_EMPTY_TRUST=1 VERSION=$rv OUT=$BUILD_DIR/out SOURCE_DATE_EPOCH=$epoch RELEASE_KEY=${RELEASE_KEY:-/root/flintwall-lab-release.key}
		export FW_RELEASE=$BUILD_DIR/bin/fw-release BUILD_BRANCH=${BUILD_BRANCH:-} COUNTER=${COUNTER:-} CHANNEL=${CHANNEL:-} ZBM_INCLUDE=${ZBM_INCLUDE:-0}
		[ -z '${RELEASE_FIELDS:-}' ] || export RELEASE_FIELDS='${RELEASE_FIELDS:-}'
		sh image/build/make-release.sh"
}

# The releases test 15 installs (build-tests/make-update-releases.sh), made from this build with the
# commit's time as their epoch, so none carries a 1970 date and their fw-update checksum is
# this build's. Needs rootfs-$GOOD.tar in the builder's out/ from a build with VERSION=$GOOD.
stage_updates() {
	tar -C "$HERE" -cf - build-tests | builder "rm -rf $BUILD_DIR/build-tests; tar -C $BUILD_DIR -xf -"
	epoch=$(git -C "$REPO" log -1 --format=%ct)
	good=${GOOD:-1.1.0}
	builder "set -e; cd $BUILD_DIR
		test -f $BUILD_DIR/out/rootfs-$good.tar || { echo 'no rootfs-$good.tar: build with VERSION=$good first'; exit 1; }
		rm -rf $BUILD_DIR/out/releases
		GOOD=$good OUT=$BUILD_DIR/out SOURCE_DATE_EPOCH=$epoch sh build-tests/make-update-releases.sh >/dev/null"
	builder "tar -C $BUILD_DIR/out -cf - releases" | host "mkdir -p $WORK; rm -rf $WORK/releases; tar -C $WORK -xf -"
}

stage_check() {
	tar -C "$HERE" -cf - build-tests | builder "rm -rf $BUILD_DIR/build-tests; tar -C $BUILD_DIR -xf -"
	# tee can't make the directory, and its failure would end the run here (set -e)
	mkdir -p "$EVIDENCE"
	builder "cd $BUILD_DIR; VERSION=$VERSION sh build-tests/t-os-2.sh" | tee "$EVIDENCE/t-os-2-build.log"
}

stage_prepare() {
	host "mkdir -p $ISO_DIR"
	builder "cat $BUILD_DIR/out/flintwall-$VERSION.iso" | host "cat >$ISO_DIR/flintwall-m1$ISO_TAG.iso"
	host "echo $VERSION >$WORK/image-version"
	builder "cat $BUILD_DIR/out/flintwall-$VERSION-usb.img" | host "cat >$WORK/usb.img"
	builder "cat $BUILD_DIR/out/flintwall-$VERSION-installer.efi" | host "cat >$WORK/installer.efi"
	mkdir -p "$EVIDENCE"
	host "cd $WORK; sh tests/00-prepare.sh" | tee "$EVIDENCE/00-prepare.log"
}

stage_tests() {
	mkdir -p "$EVIDENCE"
	# shellcheck disable=SC2086
	names=${TESTS:-$(cd "$HERE/tests" && ls [0-9]*.sh | grep -v '^00-' | sed 's/\.sh$//')}
	# A test that takes the box as the last one left it (ensure_box) tests the image installed then, not the
	# one this run built. Only 01-install, which installs, puts the new image on it (A-2755).
	case " $RUN_STAGES " in
	*" prepare "*)
		case " $names " in
		*" 01-install "*) ;;
		*)
			stale=
			for t in $names; do
				grep -q '^ensure_box' "$HERE/tests/$t.sh" 2>/dev/null && stale="$stale $t"
			done
			[ -z "$stale" ] || echo "WARNING: this run prepared a new image, but 01-install is not in the tests, so these use the box as the last run left it, on the image installed then:$stale. Run 01-install first" >&2
			;;
		esac
		;;
	esac
	# A log left by an earlier run must not stand for this one.
	for t in $names; do rm -f "$EVIDENCE/$t.log"; done
	for t in $names; do
		echo "=== $t"
		# TEST_ENV: settings for the tests themselves, such as BOX6=<address> for test 16
		host "cd $WORK; ${TEST_ENV:+env $TEST_ENV} sh tests/$t.sh 2>&1 | tee $WORK/evidence-$t.log" >"$EVIDENCE/$t.log" 2>&1 || true
		tail -n 1 "$EVIDENCE/$t.log"
	done
	# The run's status is the verdict: a failure, a test that never printed its RESULT, or a
	# GAP, is a non-zero exit. The remaining stages still run first, so the results are fetched.
	# shellcheck disable=SC2086
	test_verdict "$EVIDENCE" $names || TESTS_RC=1
}

# The Rust crates' advisories and the no-ring check, in the runner (cargo-audit is installed there). It is
# non-blocking by decision: the result is said in the run and kept in rust-audit.log, and TESTS_RC is
# left alone. A tool that is missing, or a runner with no network, says so the same way, so a silent
# pass is not mistaken for a clean audit. Before each release it is read, and every advisory answered.
stage_rustaudit() {
	mkdir -p "$EVIDENCE"
	(cd "$(source_tree)" && tar -cf - --exclude=target rust test/lab/rust-audit.sh) |
		host "rm -rf $WORK/rust-audit; mkdir -p $WORK/rust-audit; tar -C $WORK/rust-audit -xf -"
	audit_rc=0
	host "cd $WORK/rust-audit && PATH=\$HOME/.cargo/bin:\$PATH sh test/lab/rust-audit.sh" >"$EVIDENCE/rust-audit.log" 2>&1 || audit_rc=$?
	if [ "$audit_rc" -eq 0 ]; then
		echo "RUST-AUDIT: clean"
	else
		echo "RUST-AUDIT: NOT CLEAN (exit $audit_rc), not blocking: read $EVIDENCE/rust-audit.log"
		tail -n 12 "$EVIDENCE/rust-audit.log"
	fi
	return 0
}

stage_fetch() {
	host "cd $WORK; tar -cf - shots 2>/dev/null" | tar -C "$EVIDENCE" -xf - || true
}

[ $# -gt 0 ] || set -- binaries sync build check prepare tests rustaudit fetch
RUN_STAGES="$*"
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
for stage in "$@"; do
	[ "$stage" = binaries ] || [ -n "${SYNC_BUILDER_ONLY:-}" ] || {
		lock_take "$@" || exit 1
		break
	}
done
case " $* " in *" setup "* | *" prepare "* | *" tests "*) api_tunnel ;; esac
TESTS_RC=0
for stage in "$@"; do
	"stage_$stage"
done
exit "$TESTS_RC"
