#!/bin/sh
# IMG-WIRING-1 (A-1747): an addon is installed and run on a fresh image, with nothing set up by hand.
# The package is the project's own ddns addon, signed with the development key (its secret half is the
# lab's, ~/.flintwall-lab/addon-dev.key, packed by run-all.sh's binaries stage into addon-dev-test.fwa).
# The addon itself uses no network here, so its run is not a separate case per family; the ping group
# is read, not used. The upload is done over both families.
#
#   1  what the image carries: fw-addon-run, the development key (marked), ping_group_range for gid 2999,
#      the addon upload directory (root's, closed), the four cgroup controllers at the root
#   2  control: a package with one byte changed gets no approval and is not installed
#   3  install (the preview shows what it asks for, the approval installs it), add its row, and it runs as
#      an addon uid, in its own cgroup with its limits written and its memory and pids read back
#
# The packages go in through the API's upload action (A-1881, T-ADDON-UPLOAD-2), as packager, a user who
# isn't root, in a group with the addon permission, over SSH by key, its CLI reading the file on standard
# input; once over IPv4 and once over IPv6. Controls, each refused with nothing left in the directory: reader,
# a user without the addon permission; a file that isn't a package (at its first chunk); one over 64 MiB; a
# sha256 that isn't the file's. The directory stays root's and closed.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
PASS_HASH=$(test_password_hash)
export PASS_HASH
BOX6=${BOX6:-2001:db8:90::11}
# Tests 13 and 16 take the runner's IPv6 address off the bridge at their end: put it back.
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad
LABEL=addon install_and_boot "mgmt-ipv6=$BOX6/64" || results

pb() { box "$@"; }
FWA=$WORK/addon-dev-test.fwa
[ -s "$FWA" ] || fail "no $FWA: run-all.sh's binaries stage makes it from ~/.flintwall-lab/addon-dev.key"

note "1: what the image carries"
check "fw-addon-run is there and executable" "yes" "$(pb '[ -x /usr/libexec/flintwall/fw-addon-run ] && echo yes || echo no')"
check "it is a static program" "yes" "$(pb 'head -c 4 /usr/libexec/flintwall/fw-addon-run | tail -c 3 | grep -q ELF && ! grep -q "ld-musl" /usr/libexec/flintwall/fw-addon-run && echo yes || echo no')"
keyf=$(pb 'ls /usr/share/flintwall/addon/keys/*.pub 2>/dev/null | head -1')
check_has "the project's addon key is in the image" "/usr/share/flintwall/addon/keys/" "$keyf"
check_has "and says it is a development key" "DEVELOPMENT" "$(pb "head -1 $keyf")"
check "ping_group_range lets gid 2999 and no other" "2999 2999" "$(pb 'cat /proc/sys/net/ipv4/ping_group_range | tr "\t" " "')"
check "the upload directory is root's and closed to others" "root:root 700" "$(pb 'stat -c "%U:%G %a" /var/lib/flintwall/upload/addon')"
check "cgroup2 is mounted at /sys/fs/cgroup" cgroup2 "$(pb "awk '\$2 == \"/sys/fs/cgroup\" { print \$3 }' /proc/mounts")"
check "the addon data parent dataset is mounted, exec off" "off /var/lib/flintwall/addon-data" "$(pb 'echo $(zfs get -H -o value exec zroot/data/addon) $(zfs get -H -o value mountpoint zroot/data/addon)')"
check_has "the addon package parent dataset is mounted, where programs may run" "/var/lib/flintwall/addon-pkg" "$(pb 'zfs get -H -o value mountpoint zroot/data/addon-pkg')"
ctl=$(pb 'cat /sys/fs/cgroup/cgroup.subtree_control')
for c in cpu memory pids io; do check_has "the $c controller is enabled at the root" "$c" "$ctl"; done
check_hasnt "control: a controller the kernel doesn't have isn't claimed" "frobnicate" "$ctl"

note "upload: packager (the addon permission) and reader (none), each logging in by its own key"
UP=/var/lib/flintwall/upload/addon
for u in packager reader; do
	rm -f "$WORK/$u-key" "$WORK/$u-key.pub"
	ssh-keygen -q -t ed25519 -N '' -C "$u" -f "$WORK/$u-key"
done
out=$(box 'flint 2>&1; echo rc=$?' <<EOF
/system/user/group add name=addons path-rules=/:read,/system/addon:read,/system/addon:write permissions=commit,addon login-channels=ssh
/system/user add name=packager group=addons allowed-address=10.90.0.0/24,2001:db8:90::/64
/system/user/ssh-key add user=packager key="$(cat "$WORK/packager-key.pub")"
/system/user add name=reader group=read allowed-address=10.90.0.0/24,2001:db8:90::/64
/system/user/ssh-key add user=reader key="$(cat "$WORK/reader-key.pub")"
/commit message="test 49: upload users"
EOF
)
echo "$out" | tail -3
check_has "the upload users are committed" "applied" "$out"
sleep 5
# up <user> <address> <file> <args...>: the user's CLI uploads the file from standard input.
up() {
	_u=$1 _a=$2 _f=$3
	shift 3
	ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
		-o ConnectTimeout=5 -i "$WORK/$_u-key" "$_u@$_a" "/system/addon upload $*" <"$_f" 2>&1
	echo "rc=$?"
}
# inup lists what is in the upload directory, partial uploads included.
inup() { box "ls -A $UP" | tr '\n' ' ' | sed 's/ *$//'; }
sum=$(sha256sum "$FWA" | cut -d' ' -f1)

out=$(up reader "$BOX" "$FWA" file=ddns.fwa)
echo "$out" | tail -3
check_hasnt "control: reader, without the addon permission, can't upload" "rc=0" "$out"
check_has "and is told it lacks it" "addon" "$out"
check "and nothing is in the upload directory" "" "$(inup)"

head -c 1048576 /dev/urandom >"$WORK/junk.fwa"
out=$(up packager "$BOX" "$WORK/junk.fwa" file=junk.fwa)
echo "$out" | tail -3
check_hasnt "control: a file that isn't a package is refused" "rc=0" "$out"
check_has "on its first chunk" "offset 0" "$out"
check_has "with the reason" "not an addon package" "$out"
check "and nothing is left" "" "$(inup)"

{ cat "$FWA"; head -c $((65 * 1048576)) /dev/zero; } >"$WORK/big.fwa"
out=$(up packager "$BOX" "$WORK/big.fwa" file=big.fwa)
echo "$out" | tail -3
check_hasnt "control: a file over 64 MiB is refused" "rc=0" "$out"
check_has "with the limit" "over the 67108864" "$out"
check "and nothing is left" "" "$(inup)"
rm -f "$WORK/big.fwa" "$WORK/junk.fwa"

out=$(up packager "$BOX" "$FWA" file=ddns.fwa sha256=0000000000000000000000000000000000000000000000000000000000000000)
echo "$out" | tail -3
check_hasnt "control: a sha256 that isn't the file's is refused" "rc=0" "$out"
check_has "naming the hash" "SHA-256" "$out"
check "and nothing is left" "" "$(inup)"

out=$(up packager "$BOX" "$FWA" file=ddns.fwa sha256=$sum)
echo "$out" | tail -4
check_has "packager uploads the package over IPv4" "rc=0" "$out"
check "the file on the box is the package" "$sum" "$(box "sha256sum $UP/ddns.fwa" | cut -d' ' -f1)"
check "written by the core, root's and closed" "root 600" "$(box "stat -c '%U %a' $UP/ddns.fwa")"
out=$(up packager "$BOX6" "$FWA" file=ddns6.fwa sha256=$sum)
echo "$out" | tail -2
check_has "and over IPv6" "rc=0" "$out"
check "that file is the package too" "$sum" "$(box "sha256sum $UP/ddns6.fwa" | cut -d' ' -f1)"
check_has "the status lists the uploads" "ddns6.fwa" "$(box 'flint status /system/addon/settings 2>&1')"
check "the directory is still root's and closed" "root:root 700" "$(pb "stat -c '%U:%G %a' $UP")"

note "2: control: a changed package is refused"
# Uploaded as packager too: its index and signature are whole, so the upload takes it, and install refuses it.
put() { up packager "$BOX" "$1" "file=$2" >/dev/null; }
# one byte changed in the middle of the file, inside the addon's program: past the signed index, so its hash is what is wrong
size=$(wc -c <"$FWA")
cp "$FWA" "$WORK/addon-tampered.fwa"
printf 'X' | dd of="$WORK/addon-tampered.fwa" bs=1 seek=$((size / 2)) conv=notrunc 2>/dev/null
put "$WORK/addon-tampered.fwa" tampered.fwa
out=$(pb 'flint /system/addon install file=tampered.fwa 2>&1')
echo "$out" | head -5
check_hasnt "the changed package gets no approval hash" "approval-hash" "$out"
check_hasnt "and it is not in the addon list" "ddns" "$(pb 'flint get /system/addon 2>&1')"

note "3: install, add, run: packager installs what it uploaded"
pk() { ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -i "$WORK/packager-key" "packager@$BOX" "$@" </dev/null 2>&1; }
out=$(pk '/system/addon install file=ddns.fwa')
echo "$out" | head -20
hash=$(echo "$out" | tr -d ' ,"' | sed -n 's/^approval-hash://p' | head -1)
[ -n "$hash" ] && pass "the preview gives an approval hash" || fail "the preview gives no approval hash"
check_has "the preview says it is not installed" "installed:no" "$(echo "$out" | tr -d ' ,"')"
out=$(pk "/system/addon install file=ddns.fwa approve=$hash")
echo "$out" | head -10
check_has "the approved install installs it" "installed:yes" "$(echo "$out" | tr -d ' ,"')"
# The core restarts to load its objects (A-666).
sleep 5
n=0
until pb 'flint get /system/identity >/dev/null 2>&1' || [ $n -ge 45 ]; do
	sleep 2
	n=$((n + 1))
done
pb 'flint add /system/addon name=ddns disabled=no >/dev/null; flint commit message=addon 2>&1 | tail -2'
n=0
until [ "$(pb "flint status /system/addon ddns 2>&1" | tr -d ' ,"' | sed -n 's/^state://p' | head -1)" = running ] || [ $n -ge 60 ]; do
	sleep 2
	n=$((n + 1))
done
st=$(pb 'flint status /system/addon ddns 2>&1' | tr -d ' ,"')
echo "$st" | head -30
check "the addon runs" running "$(echo "$st" | sed -n 's/^state://p' | head -1)"
uid=$(echo "$st" | sed -n 's/^uid://p' | head -1)
[ "${uid:-0}" -ge 3000 ] && pass "its user is an addon uid ($uid)" || fail "its user is $uid, not an addon uid from 3000"
pids=$(echo "$st" | sed -n 's/^pids://p' | head -1)
[ "${pids:-0}" -ge 1 ] && pass "pids.current is read back from its cgroup ($pids)" || fail "pids read back $pids"
mem=$(echo "$st" | sed -n 's/^memory://p' | head -1)
[ "${mem:-0}" -ge 1 ] && pass "memory.current is read back from its cgroup ($mem)" || fail "memory read back $mem"
check "its memory limit is in its cgroup, from its manifest (48M)" 50331648 "$(pb 'cat /sys/fs/cgroup/flintwall.addon/ddns/memory.max')"
pidu=$(pb 'p=$(head -1 /sys/fs/cgroup/flintwall.addon/ddns/cgroup.procs); [ -n "$p" ] && stat -c %u /proc/$p')
[ -n "$uid" ] && [ "$pidu" = "$uid" ] && pass "its process is in the cgroup, as that uid ($pidu)" || fail "its process in the cgroup is uid '$pidu', and the addon's uid is '$uid'"
check "its data is a dataset of its own, exec off" "off" "$(pb 'zfs get -H -o value exec zroot/data/addon/ddns')"

note "T-SNAP-3 (A-1420): the addon's data dataset is snapshotted and rolled back, with the addon stopped and started"
dsmp=$(pb 'zfs get -H -o value mountpoint zroot/data/addon/ddns')
echo "its data is at $dsmp"
pb "echo before >$dsmp/snap3-before; sync"
out=$(pb 'flint /system/snapshot action add dataset=addon:ddns name=snap3 comment=t-snap-3 2>&1')
echo "$out" | head -4
check_has "the snapshot is there, read from zfs" "zroot/data/addon/ddns@snap3" "$(pb 'zfs list -H -t snapshot -o name zroot/data/addon/ddns')"
pb "echo after >$dsmp/snap3-after; sync"
check "the file made after the snapshot is there before the restore" "yes" "$(pb "[ -e $dsmp/snap3-after ] && echo yes || echo no")"
pid_before=$(pb 'head -1 /sys/fs/cgroup/flintwall.addon/ddns/cgroup.procs')
out=$(pb 'flint /system/snapshot action restore name=addon:ddns@snap3 2>&1')
echo "$out" | head -6
check "the data is as it was at the snapshot: the later file is gone" "no" "$(pb "[ -e $dsmp/snap3-after ] && echo yes || echo no")"
check "and the earlier one is there" "before" "$(pb "cat $dsmp/snap3-before")"
n=0
until [ "$(pb 'flint status /system/addon ddns 2>&1' | tr -d ' ,"' | sed -n 's/^state://p' | head -1)" = running ] || [ $n -ge 30 ]; do
	sleep 2
	n=$((n + 1))
done
check "the addon is running again" running "$(pb 'flint status /system/addon ddns 2>&1' | tr -d ' ,"' | sed -n 's/^state://p' | head -1)"
pid_after=$(pb 'head -1 /sys/fs/cgroup/flintwall.addon/ddns/cgroup.procs')
[ -n "$pid_after" ] && [ "$pid_after" != "$pid_before" ] && pass "it was stopped and started: its process is a new one ($pid_before, $pid_after)" || fail "the addon's process is the same ($pid_before, $pid_after): it was not restarted"
out=$(pb 'flint /system/snapshot action restore name=addon:nosuch@snap3 2>&1')
check_hasnt "control: a snapshot of an addon that isn't there is not restored" "restored" "$out"

results
