#!/bin/sh
# The capture user and dataset (A-1571): packet captures hold traffic contents, so they live on a
# dataset of their own with a quota and no snapshots, owned by a fixed unprivileged user that can't
# log in, and fw-mounts makes the dataset on a box installed without it. The tools' own behaviour is
# tested on the net lab (T-TOOL-4).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
ensure_box

DS=zroot/data/capture
note "the bandwidth test's user (A-2378): its own account, so iperf3 never runs as the capture user"
check "flintiperf is 987:987 with no shell" "flintiperf:x:987:987:Flintwall bandwidth test:/var/empty:/sbin/nologin" "$(box 'grep ^flintiperf: /etc/passwd')"
check "its group is its own" "flintiperf:x:987:" "$(box 'grep ^flintiperf: /etc/group')"
check "and can't log in" "flintiperf:!::0:::::" "$(box 'grep ^flintiperf: /usr/share/flintwall/accounts/shadow')"
check "the base accounts have it too" "flintiperf:x:987:987:Flintwall bandwidth test:/var/empty:/sbin/nologin" "$(box 'grep ^flintiperf: /usr/share/flintwall/accounts/passwd')"
check "nobody else has uid 987" 1 "$(box "awk -F: '\$3 == 987' /etc/passwd | wc -l")"
check "it is not the capture user" "different" "$(box '[ "$(id -u flintiperf)" != "$(id -u flintcap)" ] && echo different || echo same')"
check "it owns no file, on any dataset" "" "$(box 'find / \( -path /proc -o -path /sys \) -prune -o \( -user flintiperf -o -group flintiperf \) -print 2>/dev/null | head -3')"
check "a process of its own holds no capability" "CapEff:	0000000000000000" "$(box "su -s /bin/sh flintiperf -c 'grep CapEff /proc/self/status'")"
check "control: the same search finds what flintcap owns" "/var/lib/flintwall/capture" "$(box 'find /var/lib/flintwall/capture -maxdepth 0 -user flintcap')"
check "control: root's own capabilities are not none" "yes" "$(box '[ "$(grep CapEff /proc/self/status | cut -f2)" != 0000000000000000 ] && echo yes || echo no')"

note "the user: a fixed uid and gid, no shell, no home"
check "flintcap is 989:989 with no shell" "flintcap:x:989:989:Flintwall packet capture:/var/empty:/sbin/nologin" "$(box 'grep ^flintcap: /etc/passwd')"
check "and can't log in" "flintcap:!::0:::::" "$(box 'grep ^flintcap: /usr/share/flintwall/accounts/shadow')"
check "nobody else has uid 989" 1 "$(box "awk -F: '\$3 == 989' /etc/passwd | wc -l")"

note "the dataset the installer made"
check "mounted where the core looks" "/var/lib/flintwall/capture" "$(box "awk '\$1 == \"$DS\" { print \$2 }' /proc/mounts")"
check "with a quota of 1 GiB" 1073741824 "$(box "zfs get -Hp -o value quota $DS")"
check "and no snapshots" false "$(box "zfs get -H -o value com.sun:auto-snapshot $DS")"
check "stored, nothing in it runs" "exec off local;setuid off local;devices off local;" "$(box "zfs get -H -o property,value,source exec,setuid,devices $DS | awk '{ printf \"%s %s %s;\", \$1, \$2, \$3 }'")"
for o in noexec nosuid nodev; do
	check_has "mounted $o" ",$o," ",$(box "awk '\$1 == \"$DS\" { print \$4 }' /proc/mounts"),"
done
check "owned by flintcap, mode 0700" "flintcap flintcap 700" "$(box 'stat -c "%U %G %a" /var/lib/flintwall/capture')"

note "a box installed before the dataset: fw-mounts makes it"
box "umount /var/lib/flintwall/capture; zfs destroy -f $DS" >/dev/null 2>&1
check "the dataset is gone" "" "$(box "zfs list -H -o name $DS 2>/dev/null")"
box "/etc/init.d/fw-mounts restart" >/dev/null 2>&1
check "and is made again" "$DS" "$(box "zfs list -H -o name $DS 2>/dev/null")"
check "with the same quota" 1073741824 "$(box "zfs get -Hp -o value quota $DS")"
check "and the same owner" "flintcap flintcap 700" "$(box 'stat -c "%U %G %a" /var/lib/flintwall/capture')"
check "and the state dataset's snapshots do not hold it" "" "$(box "zfs list -H -t snapshot -o name -r $DS 2>/dev/null")"
results
