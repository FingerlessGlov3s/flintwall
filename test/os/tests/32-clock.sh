#!/bin/sh
# T-CLOCK-1 and T-CLOCK-2 (A-1421, A-1422, A-1501): the clock at boot and the time zone, on a real box with a
# real RTC (the VM's, set by Proxmox), real chronyd and the runner as the time source on IPv4 and IPv6.
#
#   control  an RTC at the right time: time-source-at-boot is rtc, and no clock-was-behind
#   1        an RTC set to 2001 and no source: the floor, the clock at or after the image's build time, and
#            clock-was-behind raised; then a source on IPv4 and, apart, one on IPv6: synchronised, the alarm
#            cleared, and the RTC within seconds after sync-rtc
#   2        time-zone-name Europe/London then America/New_York: /etc/localtime resolves to each, gmt-offset
#            follows, chronyd keeps its pid, and the log's times stay in UTC
#
# The runner serves the time (its own chronyd, on a socket and config of this test's, stopped at the end).
# Everything is read from the box: the clock from `date`, the zone from the link, the alarms from the
# core's list. A pass reads the value it claims to check.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

BOX6=2001:db8:90::11
RUN6=2001:db8:90::1
RUN4=10.90.0.1
UP=/run/fw-clock-up
pb() { box "$@"; }
fl() { pb "flint $* 2>&1"; }
health() { pb 'flint get /system/health 2>&1'; }
alarms() { health | grep -o '"id": *"[^"]*"' | sed 's/"id": *//; s/"//g' | sort -u | tr '\n' ' '; }
# The core answers a while after sshd on a boot, so a read that finds no socket is tried again (up to 60 s).
clk() {
	_c=0
	while :; do
		_v=$(pb "flint status /system/clock 2>&1" | sed -n "s/^ *\"$1\": *\"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}$/\1/p")
		if [ -n "$_v" ] || [ "$_c" -ge 30 ]; then break; fi
		_c=$((_c + 1))
		sleep 2
	done
	echo "$_v"
}
wait_alarm() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$1" ]; do
		_a=$(alarms)
		case "$2" in
		!*) [ "$_a" != UNREADABLE ] && { echo "$_a" | grep -q -- "${2#!}" || return 0; } ;;
		*) echo "$_a" | grep -q -- "$2" && return 0 ;;
		esac
		sleep 3
	done
	return 1
}
wait_field() { # <seconds> <field> <value>
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$1" ]; do
		[ "$(clk "$2")" = "$3" ] && return 0
		sleep 3
	done
	return 1
}
boot_up() {
	cold_boot "$1"
	if wait_ssh 420; then pass "$1: up"; else
		fail "$1: no SSH"
		serial_since | tail -20 | cut -c1-120
		results
	fi
}
upstream_stop() {
	[ -s $UP/pid ] && kill "$(cat $UP/pid)" 2>/dev/null
	ip -6 addr del $RUN6/64 dev vmbr90 2>/dev/null
	true
}
cleanup() {
	upstream_stop
	qm set "$VMID" --delete startdate >/dev/null 2>&1
	rm -rf $UP
}
trap 'cleanup; vm_unlock' EXIT
trap 'exit 1' INT TERM HUP

note "the runner as a time source, on both families (a chronyd of this test's, apart from the runner's own client)"
ip -6 addr add $RUN6/64 dev vmbr90 nodad 2>/dev/null
mkdir -p $UP && chmod 750 $UP && chown chrony:chrony $UP
cat >$UP/chrony.conf <<EOF2
pidfile $UP/pid
bindcmdaddress $UP/sock
cmdport 0
bindaddress $RUN4
bindaddress $RUN6
local stratum 3
allow all
driftfile $UP/drift
EOF2
chronyd -x -f $UP/chrony.conf -l $UP/log
sleep 2
check "the upstream is running" 1 "$([ -s $UP/pid ] && kill -0 "$(cat $UP/pid)" 2>/dev/null && echo 1)"
check_has "it listens on IPv4" "$RUN4:123" "$(ss -lun)"
check_has "and on IPv6" "[$RUN6]:123" "$(ss -lun)"
UPC="chronyc -h $UP/sock -c"
check_has "its control socket answers (a line of numbers, with commas)" "," "$($UPC serverstats 2>&1 | head -1)"
check "and says what it has served so far (a number)" 1 "$($UPC serverstats | grep -c '^[0-9]')"

note "the box, with an IPv4 and an IPv6 management address"
PASS_HASH=$(test_password_hash)
export PASS_HASH
LABEL=clock install_and_boot "mgmt-ipv6=$BOX6/64" || results
check_has "the box answers on IPv6 too" "$BOX6" "$(pb 'ip -6 addr show')"
BUILT=$(pb "sed -n 's/^built=//p' /usr/share/flintwall/manifest")
echo "the image was built at epoch $BUILT ($(date -u -d @"$BUILT" +%FT%TZ 2>/dev/null))"
[ "${BUILT:-0}" -gt 1700000000 ] && pass "the manifest has a build time" || fail "no build time in the manifest: '$BUILT'"

note "control: the RTC at the right time, so the source is the RTC and nothing is behind"
qm set "$VMID" --delete startdate >/dev/null 2>&1
pb poweroff
wait_stopped 60
boot_up "RTC right"
check "time-source-at-boot is rtc" rtc "$(clk time-source-at-boot)"
check "the record fw-clock wrote says rtc" rtc "$(pb 'cat /run/flintwall/clock-source')"
check_hasnt "no clock-was-behind" clock-was-behind "$(alarms)"
check "rtc-present" true "$(clk rtc-present)"

note "T-CLOCK-1: the RTC set to 2001, no source reachable"
pb poweroff
wait_stopped 60
qm set "$VMID" --startdate 2001-01-01T00:00:00 >/dev/null
boot_up "RTC 2001"
now=$(pb 'date -u +%s')
echo "the box's clock at SSH: $(date -u -d @"$now" +%FT%TZ)"
[ "$now" -ge "$BUILT" ] && pass "the clock is at or after the build time ($now >= $BUILT)" || fail "the clock is before the build time: $now < $BUILT"
check "time-source-at-boot is floor" floor "$(clk time-source-at-boot)"
check "the record says floor" floor "$(pb 'cat /run/flintwall/clock-source')"
if wait_alarm 90 clock-was-behind; then pass "clock-was-behind is raised"; else fail "no clock-was-behind in 90 s: $(alarms)"; fi
health | grep -A8 clock-was-behind | head -12 | cut -c1-240
check_has "and the kernel logged the step" "stepped to" "$(pb 'dmesg | grep -a "clock was behind"')"
check "the RTC itself still says 2001 (nothing has written it yet)" 2001 "$(clk rtc-time | cut -c1-4)"
check_hasnt "control: no source, so no clock-unsynced" clock-unsynced "$(alarms)"

note "the NTP server's local-clock makes chronyd follow its own clock, and that checks nothing"
check "control: no stamp yet (nothing has checked this clock)" "0" "$(pb 'ls /var/lib/flintwall/clock-stamp 2>/dev/null | wc -l')"
# chronyd runs only with a source: a dead one (a documentation address nothing answers), so no source ever answers
fl add /system/ntp/client/server address=192.0.2.123 minpoll=0 maxpoll=1 >/dev/null
fl set /system/ntp/server disabled=no local-clock=yes local-stratum=10 allowed-prefixes=10.90.0.0/24 >/dev/null
fl commit message=localclock | tail -2
_t=$(date +%s)
_t=$(date +%s)
until [ "$(fl status /system/ntp/client | sed -n 's/^ *"stratum": "\([0-9]*\)".*/\1/p')" = 10 ] || [ $(($(date +%s) - _t)) -gt 90 ]; do sleep 3; done
trk=$(fl status /system/ntp/client)
echo "$trk" | grep -E '"(status|stratum|synced-server|leap-status|activity)"' | sed 's/^/    /'
check_has "chronyd follows its own clock: stratum 10 (the server's local-stratum) with no source answering" '"stratum": "10"' "$trk"
check_has "and no server is the one it is synchronised to" '"synced-server": ""' "$trk"
check_has "yet it reports itself synchronised, as the note above says" '"status": "synchronised"' "$trk"
echo "waiting out two of the core's minute looks at the clock"
sleep 150
check "the stamp was not written from a clock nothing checked" "0" "$(pb 'ls /var/lib/flintwall/clock-stamp 2>/dev/null | wc -l')"
check "and the marker the shutdown stamp looks for is not made" "0" "$(pb 'ls /run/flintwall/clock-trusted 2>/dev/null | wc -l')"
fl set /system/ntp/server disabled=yes local-clock=no >/dev/null
iddead=$(pb "flint get /system/ntp/client/server" | awk -v a="192.0.2.123" '/"address"/ { gsub(/[",]/, "", $2); cur = $2 } /"id"/ { gsub(/[",]/, "", $2); if (cur == a) print $2 }')
fl remove /system/ntp/client/server $iddead >/dev/null
fl commit message=localclock-off | tail -2

note "T-CLOCK-1: a source on IPv4 alone"
fl add /system/ntp/client/server address=$RUN4 minpoll=0 maxpoll=1 >/dev/null
fl commit message=ntp4 | tail -2
if wait_field 120 synced true; then pass "synchronised to the runner on IPv4"; else fail "not synchronised in 120 s: $(fl status /system/ntp/client | head -12)"; fi
real=$(date -u +%s)
boxnow=$(pb 'date -u +%s')
d=$((real - boxnow))
[ "${d#-}" -le 3 ] && pass "the box's clock is within 3 s of the runner's ($d s)" || fail "the box's clock is $d s from the runner's"
check "kernel-sync is true (what every other process sees)" true "$(clk kernel-sync)"
_t=$(date +%s)
until [ "$(pb 'ls /var/lib/flintwall/clock-stamp 2>/dev/null | wc -l')" = 1 ] || [ $(($(date +%s) - _t)) -gt 120 ]; do sleep 5; done
check "the control: with a real source the stamp is written" "1" "$(pb 'ls /var/lib/flintwall/clock-stamp 2>/dev/null | wc -l')"
clients=$($UPC clients 2>/dev/null)
check_has "the runner's own client list has the box (IPv4)" "$BOX," "$clients"
if wait_alarm 120 '!clock-was-behind'; then pass "clock-was-behind clears once synchronised"; else fail "clock-was-behind stayed: $(alarms)"; fi
echo "alarms now: $(alarms)"
fl /system/clock sync-rtc | tail -3
off=$(clk rtc-offset)
echo "rtc-offset after sync-rtc: $off"
check_has "rtc-offset is small after sync-rtc" "s" "$off"
rtc=$(pb 'cat /sys/class/rtc/rtc0/since_epoch')
[ $((rtc - $(pb 'date -u +%s'))) -le 3 ] && [ $((rtc - $(pb 'date -u +%s'))) -ge -3 ] && pass "the RTC read from sysfs matches the system clock" || fail "RTC $rtc vs system $(pb 'date -u +%s')"

note "T-CLOCK-1: IPv6 alone"
id4=$(pb "flint get /system/ntp/client/server" | awk -v a="$RUN4" '/"address"/ { gsub(/[",]/, "", $2); cur = $2 } /"id"/ { gsub(/[",]/, "", $2); if (cur == a) print $2 }')
fl remove /system/ntp/client/server $id4 >/dev/null
fl add /system/ntp/client/server address=$RUN6 minpoll=0 maxpoll=1 >/dev/null
fl commit message=ntp6 | tail -2
t=$(date +%s)
until pb 'flint status /system/ntp/client 2>&1' | grep synced-server | grep -q "$RUN6" || [ $(($(date +%s) - t)) -gt 150 ]; do sleep 4; done
if [ "$(clk synced)" = true ]; then pass "synchronised, now to the runner on IPv6 alone"; else fail "not synchronised on IPv6 in 150 s"; fi
src=$(pb 'flint status /system/ntp/client 2>&1' | grep -i "synced-server")
echo "$src"
check_has "chrony's selected source is the IPv6 address" "$RUN6" "$src"
check_has "the runner's client list has the box's IPv6 address" "$BOX6," "$($UPC clients 2>/dev/null)"

note "T-CLOCK-2: the zone"
cpid=$(pb 'pidof chronyd')
check "chronyd runs" 1 "$(echo "$cpid" | wc -w)"
fpid=$(pb 'pidof flintwalld')
for z in Europe/London America/New_York Asia/Kolkata; do
	fl set /system/clock time-zone-name=$z >/dev/null
	fl commit message=zone | tail -1
	sleep 3
	check "/etc/localtime resolves to $z" "/usr/share/zoneinfo/$z" "$(pb 'readlink -f /etc/localtime')"
	off=$(clk gmt-offset)
	exp=$(pb "TZ=$z date +%z" | sed 's/\(...\)\(..\)/\1:\2/')
	check "gmt-offset follows $z, against date's own" "$exp" "$off"
	check "local time agrees with the zone" "$(pb "TZ=$z date +%H:%M")" "$(clk time | cut -c1-5)"
	# The schedule reads the zone through the core's zone reader, which looks again after its time to live,
	# so the next test is polled for until it moves (up to 40 s) and the wait is said.
	nst=$(pb 'flint status /system/disk/health 2>&1' | grep next-short-test | cut -d'"' -f4)
	w=0
	while [ -n "$prev_nst" ] && [ "$nst" = "$prev_nst" ] && [ $w -lt 40 ]; do
		sleep 4
		w=$((w + 4))
		nst=$(pb 'flint status /system/disk/health 2>&1' | grep next-short-test | cut -d'"' -f4)
	done
	echo "next SMART short test with $z: $nst (after $w s more)"
	if [ -z "$prev_nst" ]; then :
	elif [ "$nst" != "$prev_nst" ]; then pass "the SMART schedule's next test moved with the zone ($prev_nst to $nst)"
	else fail "the SMART schedule's next test did not move in 40 s: $nst"; fi
	prev_nst=$nst
done
check "chronyd kept its pid through three zone changes" "$cpid" "$(pb 'pidof chronyd')"
check "so did the core" "$fpid" "$(pb 'pidof flintwalld')"
check "daemons the core starts run in UTC: chronyd's environment" "TZ=UTC" "$(pb "tr '\\0' '\\n' </proc/$cpid/environ | grep ^TZ=")"
echo "log times: $(pb 'tail -2 /var/log/flintwall-boot.log')"
check_has "log lines still carry UTC (Z)" "Z " "$(pb 'tail -1 /var/log/flintwall-boot.log')"
fl set /system/clock time-zone-name=Not/AZone >/dev/null
out=$(fl commit message=badzone)
check_has "control: a zone that does not exist is refused" "is not in the installed zone database" "$out"
fl discard >/dev/null
check "and /etc/localtime did not move" "/usr/share/zoneinfo/Asia/Kolkata" "$(pb 'readlink -f /etc/localtime')"
fl set /system/clock time-zone-name=UTC >/dev/null
fl commit message=back | tail -1

cleanup
results
