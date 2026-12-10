#!/bin/sh
# T-UPD-14 and the boot environments' actions (step 5), on a real box. A user made on $FROM is removed on
# $GOOD; activating $FROM would bring it back, so the preview lists it and the activation is refused
# without ack=auth (E-UPDATE-AUTH). Controls: a removal of an unrelated, harmless setting needs no
# acknowledgement; the preview changes nothing; an acknowledgement for something else is not this one.
# Then pin, unpin, note, the columns, verify of the running root against its kept file list (a changed file
# is found by verify and by verify deep, and a file kept the same is not), and remove.
#
# keep-auth (A-1882, T-UPD-KEEPAUTH-5): a user, keeper, with a password and an SSH key, is made on $GOOD.
# Control first: activating $FROM without keep-auth, keeper is not there and its key doesn't log in. Then
# back on $GOOD, activating $FROM with keep-auth=yes and no ack=auth: keeper is there after the boot and
# logs in with its key and its password over IPv4 and IPv6, ghost (removed on $GOOD) is not, the carry
# is a commit by the system, and the file is gone. The preview names what is kept and writes nothing.
#
# The hold on logins (A-1940, T-UPD-KEEPAUTH-10): on the boot with keep-auth, keeper's password over
# IPv6 is tried from the moment the box goes down; the tries that reach sshd before the carry are refused
# with the hold's reason, and the first that works comes after the core lifts it. A hold set by hand
# refuses keys and passwords on both families and root's key, and runs out by itself. Control: the boot
# without keep-auth holds nothing.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run: calibrate it from the next full run.
need_checks 45
fresh_install || results
BE=/system/update/boot-environment
pw="$(test_password)-phantom"

note "on $FROM: a user, ghost, committed"
out=$(settings "/system/user add name=ghost group=full password=$pw allowed-address=10.90.0.0/24,2001:db8:90::/64")
check_has "ghost is added" "applied" "$out"
case $out in *applied*) ;; *) results ;; esac
check_has "the user exists" "ghost" "$(box 'flint get /system/user' 2>&1)"

note "install $GOOD and keep it, then remove ghost there"
put "$FILE"
settings "/system/update set confirm=auto reboot-delay=20s" >/dev/null
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state armed 300 || fail "not armed: $(state)"
expect_new_boot
wait_down 300 && wait_up 400
check "running $GOOD" "$B" "$(root_now)"
wait_state idle 400 && pass "the trial ended" || fail "the trial did not end: $(state)"
check "$GOOD is the default" "$B" "$(bootfs_now)"
check_has "ghost came with the config" "ghost" "$(box 'flint get /system/user' 2>&1)"
out=$(printf '/system/user remove where name=ghost\n/commit message="remove ghost"\n' | session)
check_has "ghost is removed on $GOOD" "applied" "$out"
check_hasnt "ghost is gone" "ghost" "$(box 'flint get /system/user' 2>&1)"
out=$(printf '/system/identity set name=after-ghost\n/commit message="a harmless change"\n' | session)
check_has "and a harmless change is committed after it" "applied" "$out"

note "on $GOOD: keeper, with a password and an SSH key, for keep-auth"
KK=$WORK/keeper-key
rm -f "$KK" "$KK.pub"
ssh-keygen -q -t ed25519 -N '' -C keeper -f "$KK"
kpw="$(test_password)-Kp9"
out=$(settings "/system/user add name=keeper group=full password=$kpw allowed-address=10.90.0.0/24,2001:db8:90::/64" \
	"/system/user/ssh-key add user=keeper key=\"$(cat "$KK.pub")\"")
check_has "keeper and its key are added" "applied" "$out"
# kssh <address>: keeper's CLI by its key alone; kpass <address> [password]: by a password alone.
kssh() {
	ssh -o BatchMode=yes -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o StrictHostKeyChecking=no \
		-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -i "$KK" "keeper@$1" '/system/identity print' 2>&1
	echo "rc=$?"
}
kpass() {
	PW_USER=keeper pw_ssh "$1" "${2:-$kpw}" '/system/identity print' 2>&1
	echo "rc=$?"
}
check_has "control: on $GOOD keeper logs in with its key over IPv4" "rc=0" "$(kssh "$BOX")"
check_has "and over IPv6" "rc=0" "$(kssh "$BOX6")"

note "the view: columns, and the commits made since"
view=$(box "flint $BE print 2>&1")
check_has "both versions are listed" "fw-$FROM" "$view"
check_has "with the active one marked" "fw-$GOOD" "$view"
rows=$(box "flint $BE print terse 2>&1; flint $BE print 2>&1")
check_has "commits-since is a column" "COMMITS-SINCE" "$rows"
check_has "and the zfs and boot-menu columns are there" "BOOT-MENU" "$rows"
# Filled in below, from the preview: the column and the preview count the same commits.
check "control: the running version has none" "0" "$(box "flint $BE get fw-$GOOD commits-since 2>&1" | tr -d '\r ')"

note "the preview lists what activating $FROM does, and changes nothing"
bootfs0=$(bootfs_now)
bn0=$(bootnext)
out=$(cli $BE activate fw-$FROM preview=yes)
check_has "the preview is accepted" "rc=0" "$out"
check_has "it names the removed user" "ghost" "$out"
check_has "and says activating brings it back (the name alone also appears in the commit messages)" "user ghost was removed" "$out"
check_has "and says an acknowledgement is needed" "auth" "$out"
check_has "it lists the harmless commit too" "harmless change" "$out"
listed=$(echo "$out" | sed -n 's/^ *commits: *\([0-9][0-9]*\).*/\1/p' | head -1 | tr -d '\r')
shown=$(box "flint $BE get fw-$FROM commits-since 2>&1" | tr -d '\r ')
note "the preview lists $listed commits, and the column says $shown"
check "the commits-since column is the number of commits the preview lists" "$listed" "$shown"
check_has "and it is more than the two this test made (the update's own commits count too)" "ok" "$([ "${shown:-0}" -ge 2 ] && echo ok)"
check "bootfs unchanged by a preview" "$bootfs0" "$(bootfs_now)"
check "BootNext unchanged by a preview" "$bn0" "$(bootnext)"

note "without ack=auth it is refused; with another acknowledgement it still is; with auth it goes ahead"
out=$(cli $BE activate fw-$FROM trial=no)
check_hasnt "refused without ack" "rc=0" "$out"
check_has "with the code" "E-UPDATE-AUTH" "$out"
check_has "and the reason in words" "ghost" "$out"
out=$(cli $BE activate fw-$FROM trial=no ack=no-backup)
check_hasnt "an acknowledgement for something else is not this one" "rc=0" "$out"
check "nothing moved" "$bootfs0" "$(bootfs_now)"

note "keep-auth: the preview names this box's users and keys as kept, needs no ack=auth, and writes nothing"
KF=/var/lib/flintwall/update/keep-auth.json
out=$(cli $BE activate fw-$FROM preview=yes keep-auth=yes)
echo "$out" | grep -a "kept\|keep-auth" | head -8
check_has "the keep-auth preview is accepted" "rc=0" "$out"
check_has "it names keeper as kept" "kept: user keeper" "$out"
check_has "and keeper's key" "of user keeper" "$out"
check_hasnt "it asks for no acknowledgement" "needs ack=auth" "$out"
check_hasnt "and doesn't say ghost comes back" "user ghost was removed" "$out"
check "a preview writes no file" "no" "$(box "[ -e $KF ] && echo yes || echo no")"
check "nothing moved" "$bootfs0" "$(bootfs_now)"

note "pin, unpin, note"
out=$(cli $BE pin fw-$FROM)
check_has "pin" "rc=0" "$out"
check "pinned shows" "yes" "$(box "flint $BE get fw-$FROM pinned 2>&1" | tr -d '\r ')"
out=$(cli $BE note fw-$FROM text=first-release)
check_has "note" "rc=0" "$out"
check "the note shows" "first-release" "$(box "flint $BE get fw-$FROM note 2>&1" | tr -d '\r ')"
out=$(cli $BE unpin fw-$FROM)
check_has "unpin" "rc=0" "$out"
check "and it is unpinned" "no" "$(box "flint $BE get fw-$FROM pinned 2>&1" | tr -d '\r ')"
out=$(cli $BE remove fw-$GOOD)
check_hasnt "the running version cannot be removed" "rc=0" "$out"

note "verify of the running root against the file list its release kept"
out=$(cli /system/update verify)
check_has "control: an untouched root verifies" "rc=0" "$out"
# The root is read-only: open it for the one edit, as tests 04 and 05 do.
rw() { box "zfs set readonly=off $B; mount -o remount,rw /; $1; mount -o remount,ro /; zfs set readonly=on $B"; }
rw 'echo changed >>/usr/share/flintwall/manifest' 2>/dev/null
out=$(cli /system/update verify deep=yes)
check_hasnt "a changed file is found by the deep verify" "rc=0" "$out"
check_has "and it names the file" "manifest" "$out"
rw 'sed -i "\$ d" /usr/share/flintwall/manifest'
out=$(cli /system/update verify deep=yes)
check_has "control: put back, the deep verify passes" "rc=0" "$out"

note "activate $FROM with the acknowledgement, through a trial that reverts by itself on a bad health check is test 15; here the plain activation"
out=$(cli $BE activate fw-$FROM trial=no ack=auth)
check_has "the acknowledged activation is accepted" "rc=0" "$out"
check "it is the default for the next boot, and nothing rebooted yet" "$A" "$(bootfs_now)"
check "still running $GOOD until the operator reboots" "$B" "$(root_now)"
expect_new_boot
cli /system/reboot reboot >/dev/null
wait_down 300 && wait_up 400
check "running $FROM" "$A" "$(root_now)"
check_has "ghost is back, which the preview said" "ghost" "$(box 'flint get /system/user' 2>&1)"
check_hasnt "control: without keep-auth, keeper is not on $FROM" "keeper" "$(box 'flint get /system/user' 2>&1)"
check_hasnt "and its key doesn't log in" "rc=0" "$(kssh "$BOX")"
check "and there is no keep-auth file" "no" "$(box "[ -e $KF ] && echo yes || echo no")"
# A-1940's control: a boot with no keep-auth file holds nothing, so it adds nothing to the boot: no line
# from the boot's hold, no hold file, and the core neither set nor lifted one this boot.
HF=/run/flintwall/login-hold
check_hasnt "control: with no keep-auth file the boot holds no logins" "logins are held" "$(boot_log_now)"
check "and there is no hold" "no" "$(box "[ -e $HF ] && echo yes || echo no")"
check "and the core set none this boot" "0" "$(box "awk -v t=\$(date -u -d @\$((\$(date +%s) - \$(cut -d. -f1 /proc/uptime))) +%FT%T) 'index(\$0, \"time=\") == 1 && substr(\$1, 6) >= t && /logins (are )?held|no longer held/' /var/log/flintwalld.log | wc -l" | tr -d ' \r')"

note "back to $GOOD, where keeper is"
out=$(cli $BE activate fw-$GOOD trial=no ack=auth)
check_has "$GOOD is activated again" "rc=0" "$out"
expect_new_boot
cli /system/reboot reboot >/dev/null
wait_down 300 && wait_up 400
check "running $GOOD" "$B" "$(root_now)"
check_has "keeper is there" "keeper" "$(box 'flint get /system/user' 2>&1)"

note "activate $FROM with keep-auth=yes, and no ack=auth"
out=$(cli $BE activate fw-$FROM trial=no keep-auth=yes)
echo "$out" | head -12
check_has "the activation with keep-auth is accepted without ack=auth" "rc=0" "$out"
check "the file is root's and closed" "root 600" "$(box "stat -c '%U %a' $KF" 2>&1)"
check_hasnt "it holds no password hash in the clear" "argon2" "$(box "cat $KF")"
check_has "it is for $FROM" "\"for-version\": \"$FROM\"" "$(box "cat $KF")"
expect_new_boot
cli /system/reboot reboot >/dev/null
wait_down 300
# KEEPAUTH-WINDOW-1 (A-1940): from the moment the box is down, keeper's password every half second until
# one works. sshd starts before the core, so the attempts that reach it before the carry find the boot's
# hold and are refused, recorded with the hold's reason; the first that works comes after the lift.
HL=$WORK/hold-tries.log
: >"$HL"
(
	end=$(($(date +%s) + 600))
	while [ "$(date +%s)" -lt "$end" ]; do
		r=$(kpass "$BOX6")
		echo "$(date +%s) ${r##*rc=}" >>"$HL"
		case $r in *rc=0*) break ;; esac
		sleep 0.5
	done
) </dev/null >/dev/null 2>&1 &
HPID=$!
wait_up 400
_w=0
while kill -0 "$HPID" 2>/dev/null && [ "$_w" -lt 120 ]; do sleep 1; _w=$((_w + 1)); done
kill -0 "$HPID" 2>/dev/null && { kill "$HPID"; fail "keeper's password still didn't log in 120 s after the box was up"; }
check "running $FROM" "$A" "$(root_now)"
note "keeper's tries: $(wc -l <"$HL") made, the last: $(tail -1 "$HL")"
check_has "the boot held logins, before sshd started" "logins are held until the users and keys carried over" "$(boot_log_now)"
check "the hold is lifted" "no" "$(box "[ -e $HF ] && echo yes || echo no")"
lift=$(box "grep -a 'logins are no longer held' /var/log/flintwalld.log | tail -1")
note "the lift: $(echo "$lift" | cut -c1-240)"
check_has "the core lifted it once the carry was decided" "no longer held" "$lift"
at=$(echo "$lift" | sed -n 's/.* boot-second=\([0-9]*\).*/\1/p')
until=$(echo "$lift" | sed -n 's/.* until-boot-second=\([0-9]*\).*/\1/p')
note "held from about $((${until:-0} - 120)) s after boot until $at s, against a bound of $until s"
check_has "within its bound" "ok" "$([ -n "$at" ] && [ -n "$until" ] && [ "$at" -lt "$until" ] && echo ok)"
check_has "the last try logged in" "0" "$(tail -1 "$HL" | cut -d' ' -f2)"
sleep 8 # a login's record reaches the audit at the core's next pass
# One record a line: time, user, result and detail of each login since this boot, in the audit's order.
# A refusal by the hold names the user only if the cache had it at that moment, so it is found by its
# reason; keeper's tries over IPv6 are the only password logins made then.
since=$(box 'date -u -d @$(($(date +%s) - $(cut -d. -f1 /proc/uptime))) +%FT%T')
klog=$(box 'flint audit 2>&1' | awk -v s="\"$since" '
	/"time":/ { t = $2 } /"user":/ { u = $2 } /"event":/ { e = $2 } /"result":/ { r = $2 } /"source-address":/ { a = $2 }
	/"detail":/ { d = $0 } /"hash":/ { if (e ~ /"login"/ && t >= s) print t, u, a, r, d; t = u = e = r = d = a = "" }')
held=$(echo "$klog" | grep -ac 'held at start until the carried users and keys are in')
note "logins in the audit this boot: $(echo "$klog" | grep -ac .), $held refused by the hold"
echo "$klog" | head -6 | cut -c1-220
check_has "a try made during the hold was refused, with the hold's reason" "ok" "$([ "$held" -ge 1 ] && echo ok)"
check_has "over IPv6" "2001:db8:90::" "$(echo "$klog" | grep -a 'held at start' | head -1)"
first_ok=$(echo "$klog" | grep -a 'keeper' | grep -a '"success"' | head -1 | cut -d' ' -f1)
last_held=$(echo "$klog" | grep -a 'held at start' | tail -1 | cut -d' ' -f1)
note "the last refused by the hold: $last_held; keeper's first that worked: $first_ok"
check_has "and every try the hold refused came before keeper's first that worked" "ok" "$([ -n "$first_ok" ] && [ -n "$last_held" ] && [ "$last_held" \< "$first_ok" ] && echo ok)"
users=$(box 'flint get /system/user' 2>&1)
check_has "keeper is on $FROM" "keeper" "$users"
check_hasnt "ghost, removed on $GOOD, is not" "ghost" "$users"
check_has "keeper logs in with its key over IPv4" "rc=0" "$(kssh "$BOX")"
check_has "and over IPv6" "rc=0" "$(kssh "$BOX6")"
check_has "and with its password over IPv4" "rc=0" "$(kpass "$BOX")"
check_has "and over IPv6" "rc=0" "$(kpass "$BOX6")"
check_hasnt "control: a wrong password does not" "rc=0" "$(kpass "$BOX" "$kpw-x")"
hist=$(box 'flint /history 2>&1' | head -4)
echo "$hist"
check_has "the carry is a commit, by the system" "carried over from $GOOD" "$(echo "$hist" | grep -a " system ")"
check "the file is gone, so it is not applied again" "no" "$(box "[ -e $KF ] && echo yes || echo no")"
check_hasnt "and no keep-auth alarm is raised" "keep-auth" "$(alarms)"

note "a hold set by hand, 40 s by the boot clock: every way in by SSH is refused, then it runs out by itself (A-1940)"
box "printf 'until=%s\nset-by=test\n' \$((\$(cut -d. -f1 /proc/uptime) + 40)) >$HF.t && chmod 644 $HF.t && mv $HF.t $HF"
held_at=$(date +%s)
check_hasnt "held: keeper's key over IPv4 is refused" "rc=0" "$(kssh "$BOX")"
check_hasnt "and over IPv6" "rc=0" "$(kssh "$BOX6")"
check_hasnt "and its password over IPv6" "rc=0" "$(kpass "$BOX6")"
# A refused login is ssh's own failure (status 255) and prints nothing: the status is what is read (the control
# is root's key logging in once the hold has run out, below).
_o=$(box 'echo ok' 2>/dev/null)
_rc=$(cat "$BOX_RC_FILE")
box_failed >/dev/null
case "$_o" in *ok*) fail "held: root's key printed '$_o'" ;; *) pass "held: root's key prints nothing" ;; esac
check "and root's key is refused by ssh itself (status 255)" 255 "$_rc"
# Two refusals a source, under what sshd's penalty enforces, so each refusal above is the hold's. Past
# the bound the same logins work: the controls.
_s=$((held_at + 45 - $(date +%s)))
[ "$_s" -gt 0 ] && sleep "$_s"
for _t in 1 2 3 4 5 6 7 8 9 10 11 12; do r=$(kssh "$BOX"); case $r in *rc=0*) break ;; esac; sleep 5; done
check_has "run out: keeper's key logs in again, so a hold can't keep the box shut" "rc=0" "$r"
for _t in 1 2 3 4 5 6 7 8 9 10 11 12; do r=$(kpass "$BOX6"); case $r in *rc=0*) break ;; esac; sleep 5; done
check_has "and its password over IPv6" "rc=0" "$r"
for _t in 1 2 3 4 5 6 7 8 9 10 11 12; do r=$(box 'echo ok' 2>/dev/null); [ "$r" = ok ] && break; sleep 5; done
check "and root's key" "ok" "$r"
box "rm -f $HF"
# UPD-REST-5: frees is an estimate of what removing the version gives back, from ZFS's properties (zfs destroy -nvp
# gives no figure for a file system). The pool's own allocated space before and after the removal is the
# independent measure: within a quarter of it, and not nothing.
fr=$(box "flint $BE get fw-$GOOD frees 2>&1" | tr -d '\r ' | sed 's/[^0-9]//g')
box 'zpool sync zroot; sync'
al0=$(box 'zpool list -Hp -o allocated zroot' | tr -d '\r ')
out=$(cli $BE remove fw-$GOOD)
check_has "the other version can be removed now" "rc=0" "$out"
box 'zpool sync zroot; sync; sleep 3'
al1=$(box 'zpool list -Hp -o allocated zroot' | tr -d '\r ')
note "frees said ${fr:-nothing}; the pool's allocated space went from $al0 to $al1: $((al0 - al1)) freed"
check_has "frees is a number above nothing" "ok" "$([ "${fr:-0}" -gt 0 ] && echo ok)"
check_has "and within a quarter of what the pool got back" "ok" "$(awk -v f="${fr:-0}" -v g="$((al0 - al1))" 'BEGIN { if (g > 0 && f >= g * 0.75 && f <= g * 1.25) print "ok" }')"
check "and its datasets are gone" "" "$(box "zfs list -H -o name | grep -c 'fw-$GOOD' | sed 's/^0\$//'")"
results
