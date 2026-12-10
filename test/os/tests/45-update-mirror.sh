#!/bin/sh
# T-UPD-15 on a real box, and `install version=` (step 3): the index is checked and the release downloaded
# from a mirror on the runner, over IPv4 alone and then IPv6 alone (the mirror listens on one family, the
# source is that family's literal address). The download runs as the updater's own user, and its
# progress is in status. Controls: a mirror that serves a changed file is refused by hash, and a
# mirror that is down fails the check with its code, not silently; the index signature is the same
# in both. The release is then installed from the download (check=yes), so the bytes that were fetched
# are the bytes that verify.
#
# Needs the updates stage's releases, including index/ signed by the lab key.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run: calibrate it from the next full run.
need_checks 9
fresh_install || results
[ -s "$REL/index/index.json" ] || { fail "no $REL/index: the updates stage makes it"; results; }
P4=${MIRROR_PORT4:-8751}
P6=${MIRROR_PORT6:-8752}
PBAD=${MIRROR_PORTBAD:-8753}
cp "$REL/$FILE" "$REL/index/$FILE"
# A mirror with the right index and a file changed in one byte.
BADDIR=$WORK/mirror-bad
rm -rf "$BADDIR"
mkdir -p "$BADDIR"
cp "$REL/index/index.json" "$REL/index/index.json.minisig" "$BADDIR/"
python3 - "$REL/$FILE" "$BADDIR/$FILE" <<'PY'
import sys
d = bytearray(open(sys.argv[1], 'rb').read())
d[len(d) // 2] ^= 1
open(sys.argv[2], 'wb').write(d)
PY
pid4=$(serve_dir "$REL/index" "$P4" 4)
pid6=$(serve_dir "$REL/index" "$P6" 6)
pidbad=$(serve_dir "$BADDIR" "$PBAD" 4)
trap 'stop_serving "$pid4"; stop_serving "$pid6"; stop_serving "$pidbad"' EXIT
sleep 1

# download-rate is in bits a second: 10M is 1.25 MB a second, so the 157 MB release takes 126 s a try. The updater tries
# a download three times (10 s and 20 s apart), a changed file included, so a refused file at that rate is three reads
# of the whole file and takes over 400 s: more than this test used to wait, which showed as a download "still at 90 %".
use_source() { # <url> [rate]
	printf '/system/update set source=%s channel=testing download-rate=%s\n/commit message="mirror" acknowledge=W-UPDATE-HTTP\n' "$1" "${2:-10M}" | session | grep -q 'rc=0'
}
last_log() { cat "$WORK/serve-$1.log"; }

for fam in 4 6; do
	if [ "$fam" = 4 ]; then URL=http://$HOST4:$P4 PORT=$P4; else URL="http://[$HOST6]:$P6" PORT=$P6; fi
	note "IPv$fam alone: $URL"
	use_source "$URL" && pass "source set" || fail "source not set"
	: >"$WORK/serve-$PORT.log"
	out=$(cli /system/update check)
	check_has "IPv$fam: check is accepted" "rc=0" "$out"
	sleep 5
	check_has "IPv$fam: the mirror saw the index and its signature" "index.json.minisig" "$(last_log $PORT)"
	check_has "IPv$fam: $GOOD is available" "$GOOD" "$(status)"
	check_has "IPv$fam: the same through the first user's CLI over IPv6" "$GOOD" "$(status6)"
	case $fam in
	4) check_hasnt "IPv4: the mirror's log has no IPv6 client" ":" "$(awk '{ print $1 }' "$WORK/serve-$PORT.log" | sort -u | tr -d '\n.0-9')" ;;
	6) check_has "IPv6: the mirror's client is an IPv6 address" ":" "$(awk '{ print $1 }' "$WORK/serve-$PORT.log" | sort -u)" ;;
	esac
	: >"$WORK/serve-$PORT.log"
	out=$(cli /system/update install version=$GOOD check=yes ack=no-watchdog)
	check_has "IPv$fam: install version= is accepted" "rc=0" "$out"
	seen=0
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 300 ]; do
		full=$(status)
		s=$(echo "$full" | sed -n 's/^ *"state": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r')
		case $s in downloading*) seen=1; check_has "IPv$fam: progress shows bytes and the source" "$PORT" "$(echo "$full" | grep -a -A3 progress)"; break ;; idle*) break ;; esac
		sleep 1
	done
	[ "$seen" = 1 ] && note "IPv$fam: caught downloading" || note "IPv$fam: the download was too quick to catch in progress"
	wait_state idle 400 && pass "IPv$fam: the check ends idle" || fail "IPv$fam: did not end: $(state)"
	check_has "IPv$fam: the mirror served the release" "GET $FILE 200" "$(last_log $PORT)"
	check_has "IPv$fam: the check's report passed (the downloaded bytes verified)" "passed" "$(status)"
	check "IPv$fam: still on $FROM" "$A" "$(root_now)"
	check "IPv$fam: nothing was prepared" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"
	# The download ran as the updater's own user: its files are owned by uid 994 while they exist.
	owner=$(box "ls -ln $STAGE/download 2>/dev/null | awk 'NR > 1 { print \$3 }' | sort -u | tr '\n' ' '")
	case $owner in "" | "994 ") pass "IPv$fam: staged by uid 994 (or already cleaned up): '$owner'" ;; *) fail "IPv$fam: files in download are owned by $owner" ;; esac
done

note "control: a mirror that serves a changed file is refused by hash"
# The good downloads above left their release staged: take it away, so what is staged afterwards is the bad download's alone.
check_has "the good release is staged from the downloads before" "$FILE" "$(box "ls $STAGE")"
out=$(cli /system/update remove-staged name=$FILE)
check_has "remove-staged takes it away" "rc=0" "$out"
check "nothing is staged now" "" "$(box "ls $STAGE | grep -c '\.fwi\$' | sed 's/^0\$//'")"
# The control does not need the slow rate (the rate limit is checked by the downloads above): 100M, so the three tries
# read the file in well under a minute, and a wait worked out from the size and the rate all the same, for a slower lab.
BADRATE=100000000
SIZE=$(stat -c %s "$REL/$FILE")
BADWAIT=$((3 * SIZE * 8 / BADRATE + 30 + 240))
use_source "http://$HOST4:$PBAD" 100M && pass "source set to the bad mirror" || fail "source not set"
cli /system/update check >/dev/null
sleep 5
check_has "the index (which is genuine) is accepted" "$GOOD" "$(status)"
cli /system/update install version=$GOOD check=yes ack=no-watchdog >/dev/null
wait_state failed $BADWAIT && pass "the download fails" || fail "the changed file was not refused: $(state)"
check_has "with the download's code" "E-UPDATE-DOWNLOAD" "$(status)"
check "nothing was prepared" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"
check "and no file of the bad download is kept as a release" "" "$(box "ls $STAGE | grep -c '\.fwi\$' | sed 's/^0\$//'")"

note "control: a mirror that is down fails the check with its code"
use_source "http://$HOST4:8799" && pass "source set to a port nothing listens on" || fail "source not set"
out=$(cli /system/update check)
sleep 8
check_has "the check says why" "E-UPDATE-INDEX-FETCH" "$(status)"
check_has "an alarm says no source answered" "update" "$(alarms)"
results
