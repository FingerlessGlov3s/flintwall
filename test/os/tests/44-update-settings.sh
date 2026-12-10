#!/bin/sh
# The five /system/settings rows of the update flow (step 6) across a reboot, on a real box:
#   module-lock      yes: the kernel is sealed after boot (modules_disabled reads 1); no: it is not (reads 0)
#   preload-modules  in-use: the core set and what the config needs; all: every module the image allows
#   safe-mode-grace, candidate-retention, history-retention: read by the core; out of range is refused.
# The core writes /config/bootstrap/boot.conf only when a value differs and leaves every other line; the
# image's fw-seal and fw-modules read it at the next boot. Each setting is read back from the kernel, and
# each has its control: the other value, and the default after a reset to it.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run: calibrate it from the next full run.
need_checks 22
fresh_install || results
S=/system/settings
conf() { box 'cat /config/bootstrap/boot.conf 2>&1'; }
sealed() { box 'cat /proc/sys/kernel/modules_disabled'; }
nmods() { box 'wc -l </proc/modules' | tr -d ' '; }
sstatus() { box "flint status $S 2>&1"; }
# A value is a quoted word, or a bare true or false: a yes or no is a bool in status.
field() { sstatus | sed -n "s/^ *\"$1\": \"\{0,1\}\([^\",]*\)\"\{0,1\},* *$/\1/p" | head -1 | tr -d '\r'; }

note "the defaults: sealed, in-use"
check "sealed after boot" 1 "$(sealed)"
check "module-lock-active says so" true "$(field module-lock-active)"
check "the next boot will seal too" true "$(field module-lock-next-boot)"
check "preload-next-boot is in-use" in-use "$(field preload-next-boot)"
in_use_mods=$(nmods)
box 'echo "# the owner'"'"'s own line" >>/config/bootstrap/boot.conf'

note "module-lock=no: waits for a reboot, says so, and the reboot leaves the kernel open"
out=$(settings "$S set module-lock=no")
check_has "the commit is applied" "applied" "$out"
check "still sealed now" 1 "$(sealed)"
check "module-lock-active is still true" true "$(field module-lock-active)"
check "module-lock-next-boot is false" false "$(field module-lock-next-boot)"
check_has "the boot file has it" "MODULE_LOCK=no" "$(conf)"
check_has "and the other line is kept" "the owner's own line" "$(conf)"
reboot_box "module-lock=no"
wait_up 300 || { fail "no SSH"; results; }
check "NOT sealed after the reboot" 0 "$(sealed)"
check "module-lock-active is false" false "$(field module-lock-active)"
check "the setting is still no after the reboot" no "$(box "flint $S get module-lock 2>&1" | tr -d '"\r ')"

note "the control: yes seals again at the next boot"
settings "$S set module-lock=yes" >/dev/null
check "not sealed yet: it is the reboot that does it" 0 "$(sealed)"
reboot_box "module-lock=yes"
wait_up 300 || { fail "no SSH"; results; }
check "sealed again" 1 "$(sealed)"
check_has "the owner's line survived both rewrites" "the owner's own line" "$(conf)"

note "no change, no write: the file is not touched by a commit that leaves the settings alone"
m0=$(box 'stat -c %Y /config/bootstrap/boot.conf')
sleep 2
settings "$S set safe-mode-grace=45s" >/dev/null
check "boot.conf unchanged by an unrelated setting" "$m0" "$(box 'stat -c %Y /config/bootstrap/boot.conf')"

note "preload-modules=all loads every allowed module at the next boot; in-use loads fewer"
settings "$S set preload-modules=all" >/dev/null
check "preload-next-boot is all" all "$(field preload-next-boot)"
check "nothing loaded yet" "$in_use_mods" "$(nmods)"
reboot_box "preload-modules=all"
wait_up 300 || { fail "no SSH"; results; }
all_mods=$(nmods)
if [ "$all_mods" -gt "$in_use_mods" ]; then pass "all loads more modules: $all_mods against $in_use_mods"; else fail "all loaded $all_mods modules, in-use $in_use_mods"; fi
check "still sealed (the lock is a separate setting)" 1 "$(sealed)"
settings "$S set preload-modules=in-use" >/dev/null
reboot_box "preload-modules=in-use"
wait_up 300 || { fail "no SSH"; results; }
check "back to in-use: as few modules as the first boot" "$in_use_mods" "$(nmods)"

note "modules.in-use: written by the core at a commit, read by fw-modules, never past the allow list"
# A fresh config needs no module of its own, so the file is empty. A bridge needs the bridge driver, and the
# kernel is sealed after boot, so on a sealed box whose boot did not load the driver a first bridge cannot be
# made at all (the control). With the lock off for one boot the bridge is made and the list takes the driver;
# the next sealed boot then loads it from the list, which is all the list is for.
check "control: the bridge driver is not loaded while no bridge is configured" 0 "$(box 'grep -c "^bridge " /proc/modules')"
# UPD-MOD-1: the commit says so before it fails. A warning needs its acknowledgement, so the first commit,
# which gives only the firewall's, is held with W-SETTINGS-1 naming the driver and the way out; the second gives
# both, and the apply's own error then says the driver is not loaded and the kernel is sealed.
out=$(printf '/interface/bridge add name=br-lab\n/commit message="a bridge" acknowledge=W-FW-01\n' | session)
check_has "the commit is held with W-SETTINGS-1, naming the bridge driver" "bridge driver" "$out"
check_has "and the way out" "preload-modules=all" "$out"
check_hasnt "and it is not applied" "applied" "$out"
for _c in $(box 'flint /candidate print 2>&1' | grep -oE '[0-9A-Z]{26}'); do box "flint /candidate discard $_c" >/dev/null 2>&1; done
out=$(printf '/interface/bridge add name=br-lab\n/commit message="a bridge" acknowledge=W-FW-01,W-SETTINGS-1\n' | session)
check_has "control: acknowledged, on a sealed box the driver is not there, and the bridge is refused" "not supported" "$out"
check_has "and the refusal says the driver is not loaded and the kernel sealed" "isn't loaded and the kernel is sealed" "$out"
check_hasnt "and it is not applied" "applied" "$out"
# A commit that fails to apply keeps its candidate, so the operator can mend it; a candidate holds the
# revision it began from, and with it the history from there on (candidate-retention). Dropped here, or
# the retention count below would be held at the revision of this attempt.
note "candidates kept by the refused commit: $(box 'flint /candidate print 2>&1' | grep -cE '[0-9A-Z]{26}')"
for _c in $(box 'flint /candidate print 2>&1' | grep -oE '[0-9A-Z]{26}'); do box "flint /candidate discard $_c" >/dev/null 2>&1; done
check "and none is left" "0" "$(box 'flint /candidate print 2>&1' | grep -cE '[0-9A-Z]{26}')"
check "and the list holds nothing for it" "" "$(box 'cat /config/bootstrap/modules.in-use 2>/dev/null')"
settings "$S set module-lock=no" >/dev/null
reboot_box "an open kernel for one boot"
wait_up 300 || { fail "no SSH"; results; }
out=$(printf '/interface/bridge add name=br-lab\n/commit message="a bridge" acknowledge=W-FW-01\n' | session)
check_has "with the kernel open the bridge is made" "applied" "$out"
check "the list names the bridge driver, from the commit" "bridge" "$(box 'cat /config/bootstrap/modules.in-use' | tr -d '\r')"
settings "$S set module-lock=yes" >/dev/null
reboot_box "a bridge in the config"
wait_up 300 || { fail "no SSH"; results; }
check "the bridge driver was loaded at boot, from the list" 1 "$(box 'grep -c "^bridge " /proc/modules')"
check_has "and the bridge exists, with the kernel sealed" "br-lab" "$(box 'ip -o link show 2>&1')"
# The core owns this file and puts it right at its next pass (every 30 s, and at any commit), so the line is
# written with the core stopped: otherwise whether fw-modules ever sees it depends on which comes first, that
# pass or the shutdown. Control: the line is in the file, and no core is running, when the box goes down.
box 'rc-service flintwalld stop >/dev/null 2>&1; echo nosuchmodule_zz >>/config/bootstrap/modules.in-use'
check "control: the file holds the name the image does not allow" 1 "$(box 'grep -c nosuchmodule_zz /config/bootstrap/modules.in-use')"
check "and no core is running to put it right" "" "$(box 'pidof flintwalld')"
reboot_box "a name the image does not allow"
wait_up 300 || { fail "no SSH"; results; }
check_has "fw-modules refused it, and said so" "does not allow" "$(box 'cat /var/log/flintwall-boot.log 2>/dev/null; dmesg 2>/dev/null')"
check "and it is not a loaded module" 0 "$(box 'grep -c nosuchmodule_zz /proc/modules')"

note "the three internal settings: refused out of range, read back after a reboot"
# The CLI does not print an E- code on a refused commit, so each refusal is read by its message (the
# codes are in the REST problem and in the unit tests).
for bad in "safe-mode-grace=5s" "safe-mode-grace=11m" "candidate-retention=30m" "candidate-retention=400d"; do
	out=$(settings "$S set $bad")
	check_has "$bad is refused as out of range" "must be between" "$out"
	check_hasnt "$bad is not applied" "applied" "$out"
done
for bad in "history-retention=50" "history-retention=12h" "history-retention=5000d" "history-retention=banana"; do
	out=$(settings "$S set $bad")
	check_has "$bad is refused" "history-retention" "$out"
	check_hasnt "$bad is not applied" "applied" "$out"
done
out=$(settings "$S set safe-mode-grace=10s candidate-retention=1h history-retention=200")
check_has "values at the edges are accepted" "applied" "$out"
reboot_box "the internal settings"
wait_up 300 || { fail "no SSH"; results; }
check_has "safe-mode-grace survived the reboot" "10s" "$(box "flint get $S 2>&1" | grep -a safe-mode-grace)"
check_has "candidate-retention survived" "1h" "$(box "flint get $S 2>&1" | grep -a candidate-retention)"
check_has "history-retention survived" "200" "$(box "flint get $S 2>&1" | grep -a history-retention)"

note "history-retention=200 keeps 200 commits and no more (cut at a commit, and again after a start)"
i=0
while [ $i -lt 220 ]; do
	printf '/system/identity set name=ret-%s\n/commit message="retention %s"\n' "$i" "$i"
	i=$((i + 1))
done | session >/dev/null
before=$(box "flint history 2>&1" | grep -c '"rev"')
# The core cuts the history by count at a commit as well as after a start (the same loop on the older build read
# more than the limit before the restart): the limit holds at once, and the restart does not take it lower.
if [ "$before" -le 205 ] && [ "$before" -ge 150 ]; then pass "before the restart the history holds $before of the last 220 commits: the limit holds at a commit"; else fail "before the restart the history holds $before of the last 220 commits, and 200 are kept"; fi
reboot_box "history is tidied after a start"
wait_up 300 || { fail "no SSH"; results; }
sleep 170
count=$(box "flint history 2>&1" | grep -c '"rev"')
if [ "$count" -le 205 ] && [ "$count" -ge 150 ]; then pass "about 200 commits are kept after the restart: $count"; else fail "history holds $count of the last 220 commits, and 200 are kept"; fi
results
