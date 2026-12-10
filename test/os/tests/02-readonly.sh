#!/bin/sh
# T-PATH-2 (the boot and run directories keep links out of reach of root). A read-only root, and where state went instead. Every "can't write" has a control that writing
# works where it should.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
ensure_box

BE=zroot/ROOT/fw-$IMG_VERSION

note "the root can't be written, by every measure"
check "zfs says read-only, set locally, not overridden" "on local" "$(box "zfs get -H -o value,source readonly $BE" | tr '\t' ' ')"
check "mounted ro" ro "$(box "awk '\$2 == \"/\" { print \$4 }' /proc/mounts" | cut -d, -f1)"
for p in /x /etc/x /usr/x /usr/sbin/x /var/x /root/x /sbin/x; do
	if box "touch $p" 2>/dev/null; then fail "wrote $p"; else pass "can't write $p"; fi
done
for p in /tmp/x /var/tmp/x /run/x /var/log/x /var/lib/flintwall/x /config/x /var/lib/flintwall/metrics/x /var/lib/flintwall/ip-database/x; do
	if box "touch $p && rm $p" 2>/dev/null; then pass "control: can write $p"; else fail "can't write $p"; fi
done

note "each writable place is what it should be"
mnt() { box "awk -v p='$1' '\$2 == p { print \$1, \$3 }' /proc/mounts"; }
check "/var/log" "zroot/data/log zfs" "$(mnt /var/log)"
check "/var/lib/flintwall" "zroot/data/state zfs" "$(mnt /var/lib/flintwall)"
check "metrics" "zroot/data/metrics zfs" "$(mnt /var/lib/flintwall/metrics)"
check "ip-database" "zroot/data/ip-database zfs" "$(mnt /var/lib/flintwall/ip-database)"
check "/config" "zroot/data/config-fw-$IMG_VERSION zfs" "$(mnt /config)"

note "noexec: a copy of a program runs from where programs live, and nowhere writable"
box 'cp /bin/busybox /run/fw-exec-test; chmod +x /run/fw-exec-test; cp /bin/busybox /tmp/fw-exec-test; chmod +x /tmp/fw-exec-test; cp /bin/busybox /var/tmp/fw-exec-test; chmod +x /var/tmp/fw-exec-test'
if box '/bin/busybox true'; then pass "control: the same program runs from /bin"; else fail "control failed"; fi
for d in /run /tmp /var/tmp; do
	check_has "$d mount options" noexec "$(box "awk -v p=$d '\$2 == p { print \$4 }' /proc/mounts")"
	if box "$d/fw-exec-test true" 2>/dev/null; then fail "ran a program from $d"; else pass "refused to run a program from $d"; fi
done
box 'rm -f /run/fw-exec-test /tmp/fw-exec-test /var/tmp/fw-exec-test'

note "A-453: the state, log, config, metrics and ip-database datasets run nothing, honour no setuid bit, and open no device"
for d in /var/lib/flintwall /var/log /config /var/lib/flintwall/metrics /var/lib/flintwall/ip-database; do
	ds=$(box "awk -v p=$d '\$2 == p { print \$1 }' /proc/mounts")
	opts=$(box "awk -v p=$d '\$2 == p { print \$4 }' /proc/mounts")
	check "$d's dataset says exec, setuid, devices" "off off off" "$(box "zfs get -H -o value exec,setuid,devices $ds" | tr '\n' ' ' | sed 's/ $//')"
	check_has "$d is mounted noexec" noexec "$opts"
	check_has "$d is mounted nosuid" nosuid "$opts"
	check_has "$d is mounted nodev" nodev "$opts"
	box "cp /bin/busybox $d/fw-exec-test; chmod +x $d/fw-exec-test"
	if box "$d/fw-exec-test true" 2>/dev/null; then fail "ran a program from $d"; else pass "refused to run a program from $d"; fi
	box "rm -f $d/fw-exec-test"
done
# The control: a device node on one is refused, and the same node on /dev works.
box 'mknod /var/lib/flintwall/fw-null-test c 1 3'
check "control: /dev/null reads as a device" 0 "$(box 'head -c 1 /dev/null; echo $?')"
check_has "a device node on the state dataset can't be opened" "Permission denied" "$(box 'echo x >/var/lib/flintwall/fw-null-test' 2>&1)"
box 'rm -f /var/lib/flintwall/fw-null-test'
box 'rc-service sshd restart' >/dev/null 2>&1
wait_ssh 20 && pass "sshd restarts with /run noexec" || fail "lost SSH restarting sshd"

note "state moved to the state dataset, in the image, as symlinks"
for name in kea dhcpcd net-snmp chrony seedrng; do
	check "/var/lib/$name" "/var/lib/flintwall/$name" "$(box "readlink /var/lib/$name")"
	check "and it's on the dataset" "zroot/data/state" "$(box "df /var/lib/$name/ | awk 'NR == 2 { print \$1 }'")"
done
check "chrony's own directory keeps its owner" chrony "$(box "stat -c %U /var/lib/flintwall/chrony")"
check "host key is on the dataset, through /run" /var/lib/flintwall/ssh/ssh_host_ed25519_key "$(box readlink /run/flintwall/ssh/ssh_host_ed25519_key)"

note "table names: a name written under /etc/iproute2 shows up in ip route, on both families"
check "it's a link to the state dataset" /var/lib/flintwall/iproute2 "$(box readlink /etc/iproute2)"
box 'ip route add blackhole 198.51.100.0/24 table 777; ip -6 route add blackhole 2001:db8:77::/48 table 777'
check_has "control: with no name, ip shows the number" "table 777" "$(box 'ip route show table all | grep 198.51.100.0')"
box 'mkdir -p /etc/iproute2/rt_tables.d; printf "777\tfwnames\n" >/etc/iproute2/rt_tables.d/m1-test.conf'
check_has "IPv4: ip shows the name" "table fwnames" "$(box 'ip route show table all | grep 198.51.100.0')"
check_has "IPv6: ip shows the name" "table fwnames" "$(box 'ip -6 route show table all | grep 2001:db8:77::')"
check_has "and takes it" "198.51.100.0/24" "$(box 'ip route show table fwnames')"
check "it's on the dataset" zroot/data/state "$(box "df /etc/iproute2/rt_tables.d/ | awk 'NR == 2 { print \$1 }'")"
box 'ip route del blackhole 198.51.100.0/24 table 777; ip -6 route del blackhole 2001:db8:77::/48 table 777; rm /etc/iproute2/rt_tables.d/m1-test.conf'

note "daemons on their default config, one at a time: each must start, and each writes state"
# Kea writes its leases file on starting, as the kea user, into a directory that has to be on the
# state dataset, or a reboot loses every lease and the DHCPv6 server's DUID.
# Kea takes a few seconds to load its hooks and open its lease file, so this waits for the file rather
# than a fixed second. Whichever name the package's config gives it, it's in /var/lib/kea.
box 'rm -f /var/lib/flintwall/kea/*.csv*'
out=$(box 'rc-service kea-dhcp4 start 2>&1; for i in $(seq 30); do ls /var/lib/kea/ 2>/dev/null | grep -q . && break; sleep 0.5; done; rc-service kea-dhcp4 status 2>&1; ls -l /var/lib/kea/ 2>&1; pidof kea-dhcp4 >/dev/null && echo running; rc-service kea-dhcp4 stop 2>&1')
echo "$out" | cut -c1-100
check_has "kea-dhcp4 ran" running "$out"
leases=$(box 'ls /var/lib/flintwall/kea/ 2>/dev/null | grep leases')
if [ -n "$leases" ]; then pass "Kea's leases file is on the state dataset: $leases"; else
	fail "no leases file on the state dataset"
	# What the package's config names, who owns the directory, and what Kea said
	box 'grep -A4 "lease-database" /etc/kea/kea-dhcp4.conf | grep -v "^ *//"; ls -ld /var/lib/kea /var/lib/flintwall/kea; id kea; tail -8 /var/log/kea/*.log /var/log/messages 2>/dev/null | grep -ai kea' 2>&1 | cut -c1-160
fi

out=$(box 'rc-service chronyd start 2>&1; sleep 2; pidof chronyd >/dev/null && echo running; chronyc dump 2>&1; rc-service chronyd stop 2>&1; sleep 1; ls /var/lib/flintwall/chrony/')
echo "$out" | cut -c1-100
check_has "chrony ran" running "$out"
box 'su -s /bin/sh chrony -c "touch /var/lib/chrony/w && rm /var/lib/chrony/w"' 2>/dev/null && pass "chrony's user can write its directory" || fail "chrony's user can't write its directory"

out=$(box 'printf "rocommunity public 127.0.0.1\nagentaddress udp:127.0.0.1:1161\n" >/tmp/snmpd.conf; timeout 3 /usr/sbin/snmpd -f -Lo -C -c /tmp/snmpd.conf 2>&1; ls -a /var/lib/flintwall/net-snmp; rm -f /tmp/snmpd.conf')
echo "$out" | cut -c1-100 | tail -5
check_hasnt "net-snmp complains of nothing read-only" "Read-only" "$out"
check_has "net-snmp saved its state on the dataset" "snmpd.conf" "$out"

check "seedrng saved a seed" 0 "$(box 'test -s /var/lib/flintwall/seedrng/seed.credit || test -s /var/lib/flintwall/seedrng/seed.no-credit; echo $?')"

note "what must survive a reboot does"
key1=$(box 'ssh-keygen -l -f /var/lib/flintwall/ssh/ssh_host_ed25519_key.pub')
seed1=$(box 'sha256sum /var/lib/flintwall/seedrng/seed.* 2>/dev/null | cut -d" " -f1')
box 'echo marker-on-state >/var/lib/flintwall/state-marker; echo marker-on-config >/config/config-marker; echo marker-on-log >/var/log/log-marker; echo marker-on-tmp >/tmp/tmp-marker; echo marker-on-run >/run/run-marker'
reboot_box "reboot, for persistence"
wait_ssh 120 || fail "no SSH after reboot"
check "state survives" marker-on-state "$(box cat /var/lib/flintwall/state-marker)"
check "config survives" marker-on-config "$(box cat /config/config-marker)"
check "log survives" marker-on-log "$(box cat /var/log/log-marker)"
if box 'test -e /tmp/tmp-marker'; then fail "/tmp survived a reboot"; else pass "/tmp didn't"; fi
if box 'test -e /run/run-marker'; then fail "/run survived a reboot"; else pass "/run didn't"; fi
check "the SSH host key is the same" "$key1" "$(box 'ssh-keygen -l -f /var/lib/flintwall/ssh/ssh_host_ed25519_key.pub')"
seed2=$(box 'sha256sum /var/lib/flintwall/seedrng/seed.* 2>/dev/null | cut -d" " -f1')
[ "$seed1" != "$seed2" ] && pass "the random seed changed, as it should each boot" || fail "the random seed didn't change"
box 'rm -f /var/lib/flintwall/state-marker /config/config-marker /var/log/log-marker'

note "a clean shutdown says nothing is wrong"
serial_since | grep -avE '^[0-9:.]+ \[ +[0-9]+\.[0-9]+\]' | sed -n '1,/BdsDxe/p' | cut -c14-120 | grep -iE 'fail|error|read-only' | head -10
if serial_since | sed -n '1,/BdsDxe/p' | grep -aiE 'failed to (unmount|remount)|cannot' >/dev/null; then fail "shutdown had trouble"; else pass "shutdown reported no failure"; fi

note "shell history never goes to the shared /tmp"
check "history file: root's home is read-only, so a shell keeps none" /dev/null "$(box 'sh -l -c "echo \$HISTFILE"')"

note "links to files the user doesn't own are refused (fs.protected_hardlinks, fs.protected_symlinks)"
check "protected_hardlinks" 1 "$(box 'cat /proc/sys/fs/protected_hardlinks')"
check "protected_symlinks" 1 "$(box 'cat /proc/sys/fs/protected_symlinks')"
# What the setting is for, tried: an unprivileged user links a file it can read but doesn't own
# (hard link), and root follows a link in a sticky directory that another user made.
box 'rm -rf /tmp/fw-prot; mkdir /tmp/fw-prot && echo secret >/tmp/fw-prot/rootfile && chmod 644 /tmp/fw-prot/rootfile && mkdir -m 1777 /tmp/fw-prot/st && chown nobody /tmp/fw-prot/st'
as_user() { box "su -s /bin/sh -c '$2' $1 >/dev/null 2>&1; echo \$?"; }
check "hard link to a root-owned file, as nobody: refused" 1 "$(as_user nobody 'ln /tmp/fw-prot/rootfile /tmp/fw-prot/st/hl')"
check "symlink made by daemon in a sticky directory owned by nobody, followed by root: refused" 1 "$(box "su -s /bin/sh -c 'ln -s /tmp/fw-prot/rootfile /tmp/fw-prot/st/sl' daemon >/dev/null 2>&1; cat /tmp/fw-prot/st/sl >/dev/null 2>&1; echo \$?")"
# The controls: with the protection off, the same two things work, so the refusals above are the sysctl's.
box 'echo 0 >/proc/sys/fs/protected_hardlinks; echo 0 >/proc/sys/fs/protected_symlinks'
check "control: the same hard link works with protected_hardlinks=0" 0 "$(as_user nobody 'ln /tmp/fw-prot/rootfile /tmp/fw-prot/st/hl2')"
check "control: the same symlink is followed with protected_symlinks=0" 0 "$(box "cat /tmp/fw-prot/st/sl >/dev/null 2>&1; echo \$?")"
box 'echo 1 >/proc/sys/fs/protected_hardlinks; echo 1 >/proc/sys/fs/protected_symlinks; rm -rf /tmp/fw-prot'
check "the protection is back on" "1 1" "$(box 'echo $(cat /proc/sys/fs/protected_hardlinks) $(cat /proc/sys/fs/protected_symlinks)')"

note "the boot gives each daemon its state directory, and never a file a link there names (A-1966)"
# What the finding said needed a look on the image. Measured 2026-11-18: BusyBox's chown -R changes a
# link itself, as -h does; only a chown of the link alone, or -R -L, follows it. Checked here so a
# BusyBox that changes this is seen.
box 'rm -rf /tmp/fw-cr; mkdir -p /tmp/fw-cr/d && echo x >/tmp/fw-cr/target && ln -s /tmp/fw-cr/target /tmp/fw-cr/d/link'
check "the image's chown -R leaves a link's target alone" root "$(box 'chown -R nobody /tmp/fw-cr/d; stat -c %U /tmp/fw-cr/target')"
check "control: a chown of the link alone follows it" nobody "$(box 'chown nobody /tmp/fw-cr/d/link; stat -c %U /tmp/fw-cr/target')"
box 'chown root /tmp/fw-cr/target'
check "chown -h -R gives the link itself, not its target" "root nobody" "$(box 'chown -h -R nobody /tmp/fw-cr/d; echo $(stat -c %U /tmp/fw-cr/target) $(stat -c %U /tmp/fw-cr/d/link)')"
box 'rm -rf /tmp/fw-cr'
# The boot's own step, on the real list: a link in chrony's directory to a file of root's, and a root
# file there, as a daemon could leave and as an update moving a uid would.
box 'echo root-own >/var/lib/flintwall/fw-sd-target && chmod 600 /var/lib/flintwall/fw-sd-target && ln -sf /var/lib/flintwall/fw-sd-target /var/lib/flintwall/chrony/fw-sd-link && echo x >/var/lib/flintwall/chrony/fw-sd-file && chown root:root /var/lib/flintwall/chrony/fw-sd-file'
box '. /usr/libexec/flintwall/common; state_dirs_own'
check "the link's target is still root's, mode 600" "root 600" "$(box 'stat -c "%U %a" /var/lib/flintwall/fw-sd-target')"
check "control: a file in the directory is given to its daemon" chrony "$(box 'stat -c %U /var/lib/flintwall/chrony/fw-sd-file')"
check "control: the directory is the daemon's" chrony "$(box 'stat -c %U /var/lib/flintwall/chrony')"
box 'rm -f /var/lib/flintwall/fw-sd-target /var/lib/flintwall/chrony/fw-sd-link /var/lib/flintwall/chrony/fw-sd-file'

note "the installed logd is the release profile (overflow checks on, stripped); the connection helper keeps overflow checks off (A-1267)"
nsym() { box "grep -c -a -F '.symtab' $1 || true"; }
novf() { box "grep -c -a -F 'attempt to add with overflow' $1 || true"; }
check "logd has no symbol table" 0 "$(nsym /usr/sbin/flintwall-logd)"
check "the connection helper has no symbol table" 0 "$(nsym /usr/libexec/flintwall/flintwall-connlog)"
check "logd carries overflow-check panics" 1 "$(novf /usr/sbin/flintwall-logd)"
check "control: the connection helper does not" 0 "$(novf /usr/libexec/flintwall/flintwall-connlog)"
check "logd is a static program (no interpreter)" 0 "$(box "grep -c -a -F 'ld-musl' /usr/sbin/flintwall-logd || true")"

note "the core: running since boot, on this root"
if box 'pidof flintwalld' >/dev/null; then pass "it's running"; else
	fail "it isn't running"
	box 'tail -20 /var/log/flintwalld.log' | cut -c1-160
fi
check "its socket is up" 0 "$(box 'test -S /run/flintwall/api.sock; echo $?')"
check "the box's master key is on the state dataset, where its default points" 0 "$(box 'test -s /var/lib/flintwall/keys/master.key; echo $?')"
check "its store is in the config dataset" zroot/data/config-fw-$IMG_VERSION "$(box "ls /config >/dev/null; df /config | awk 'NR == 2 { print \$1 }'")"

note "the core's own table names reach the same place"
printf 'add /routing/table name=blue\ncommit message=m1-table\n' >"$WORK/table.txt"
box flint <"$WORK/table.txt" | tail -2 | cut -c1-120
sleep 1
names=$(box cat /etc/iproute2/rt_tables.d/flintwall.conf 2>&1)
check_has "the core wrote the table's name" blue "$names"
check_has "and the file for its protocols" flintwall "$(box cat /etc/iproute2/rt_protos.d/flintwall.conf 2>&1)"
check_hasnt "and didn't log that it couldn't" "read-only" "$(box "grep -iE 'names|iproute' /var/log/flintwalld.log | tail -5")"

note "A-33: a name set through the core lands on the state dataset, and the next boot starts with it"
printf 'set /system/identity name=fw-renamed\ncommit message=m1-test\n' >"$WORK/name.txt"
box flint <"$WORK/name.txt" | cut -c1-160
check "the kernel took the new name" fw-renamed "$(box hostname)"
check "the file holds it" fw-renamed "$(box cat /var/lib/flintwall/hostname)"
# The boot's own service sets the name early, from that file, so the core isn't what gets it there.
reboot_box "reboot, for the hostname"
wait_ssh 120 || fail "no SSH after reboot"
check "the next boot has the name as well" fw-renamed "$(box hostname)"
wait_settled 120 # the core and the default runlevel come up after sshd; the CLI is used next
printf 'set /system/identity name=fw-test\nremove /routing/table blue\ncommit message=m1-back\n' >"$WORK/name.txt"
box flint <"$WORK/name.txt" | tail -1 | cut -c1-120
check "and back, for the tests after this" fw-test "$(box hostname)"
results
