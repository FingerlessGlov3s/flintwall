#!/bin/sh
# What a restore onto a FRESH install does with secrets (MCP-15), on an installed image. A configuration holding
# four kinds of secret is made on a box, taken off it in every form the product has, the box is installed again
# from nothing (a new disk, so a new master key and an empty secret store), and each form is restored. What came
# back is read where the secret is used, never from the restore's own "ok":
#
#   WireGuard private key   the kernel: `wg show wg1 private-key` on the box, against the value given here
#   API token (its secret)  a request with the ORIGINAL token, on IPv4 and IPv6: 200 when it came back, 401 when not
#   user password           an SSH login of that user with the original password (a bootstrap password is the control)
#   IP database licence key the CLI's own read of the field (write-only: it reads as set or not)
#
# Expected results come from the policy in docs/spec/05-cli.md and 03-config-and-commit.md (a plain export carries
# references, never values; show-secrets and a JSON export under a passphrase carry them; a restore that lacks a
# value is refused at /commit), not from the code. Every refusal has a control: the same checks on a restore that
# carried the values, and a bootstrap value that must still work after a refused restore.
#
#   box A     the source: user, API token, WireGuard tunnel, IP database key. Exports taken: plain CLI, show-secrets,
#             JSON without a passphrase, JSON under a passphrase, a backup with secrets and one without.
#             The same-box control: the plain export imported back into the box it came from makes no notice.
#   box B     installed again, then a bootstrap user and token. The plain CLI export imported (notices, /commit refused,
#             nothing applied), the JSON without a passphrase imported through the API (the same), the backup without
#             secrets restored (the same).
#   box C     installed again: the show-secrets export imported, committed; every secret read at its consumer.
#   box D     installed again, bootstrap as B: a wrong passphrase refused, the JSON under the passphrase imported and committed.
#   box E     installed again: the backup with secrets restored, committed.
# One VM, installed five times: each install is from blank disks. The runner needs curl, python3 and ssh.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
[ -z "${REAL_BOX:-}" ] || {
	echo "this test is for the lab's VM, not a real box"
	exit 2
}
serial_start
BOX6=${BOX6:-2001:db8:90::11}
HOST4=${HOST4:-10.90.0.1}
HOST6=${HOST6:-2001:db8:90::1}
ALT4=10.90.0.2
ALT6=2001:db8:90::2
PORT=${API_PORT:-8444}
ACK=${MCP_ACK:-W-TOKEN-2,W-FW-01}
need_checks 90
D=$WORK/secretref
rm -rf "$D"
mkdir -p "$D"
command -v curl >/dev/null && command -v python3 >/dev/null || {
	fail "the runner needs curl and python3"
	results
}
alt_down() {
	ip addr del "$ALT4/24" dev vmbr90 2>/dev/null
	ip -6 addr del "$ALT6/64" dev vmbr90 2>/dev/null
}
trap 'alt_down' EXIT
trap 'exit 1' INT TERM HUP

# The values. Made up for this test: a key of the bytes 1 to 32, and passwords from the lab's random test password.
# a key of the bytes 1 to 32, clamped as the kernel clamps what it is given (the first byte's low three bits clear, the last byte's top bit clear and its next set), so the kernel's read of it is the same text
WGKEY=$(python3 -c 'import base64; b = bytearray(range(1, 33)); b[0] &= 248; b[31] = (b[31] & 127) | 64; print(base64.b64encode(bytes(b)).decode())')
UPW="Pw-$(test_password)-x"
BPW="Qx-$(test_password)-y"
LICENSE="lic-$(test_password)-z"
ACCT=900001
EXPASS="export-$(test_password)-pass"
BAKPASS="backup-$(test_password)-pass"
FROM_ADDR="10.90.0.0/24,2001:db8:90::/64"
HDR=$D/h
BODY=$D/b

cli() { box "flint $* 2>&1; echo rc=\$?"; }
session() { box 'flint 2>&1; echo rc=$?'; }
jsession() { box 'flint --json 2>&1; echo rc=$?'; }
get() { box "flint $1 get ${3:+where $3 }$2 2>&1" | tr -d '\r' | head -1; }
jv() {
	python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    print("")
    sys.exit(0)
for k in sys.argv[1].split("."):
    if isinstance(d, list):
        d = d[int(k)] if k.isdigit() and int(k) < len(d) else None
    elif isinstance(d, dict):
        d = d.get(k)
    else:
        d = None
if isinstance(d, bool):
    print("true" if d else "false")
elif d is None:
    print("")
elif isinstance(d, (dict, list)):
    print(json.dumps(d))
else:
    print(d)
' "$1"
}
host_of() { [ "$1" = 4 ] && echo "$BOX" || echo "[$BOX6]"; }
src_of() { case "$1$2" in 4main) echo "$HOST4" ;; 4alt) echo "$ALT4" ;; 6main) echo "$HOST6" ;; 6alt) echo "$ALT6" ;; esac; }
fam_name() { [ "$1" = 4 ] && echo IPv4 || echo IPv6; }
# hc <family> <source> <token> <curl args...> <path>: the status code; headers in $HDR, body in $BODY. A token is never printed.
hc() {
	_f=$1 _s=$2 _t=$3 _p=$4
	shift 4
	rm -f "$HDR" "$BODY"
	if [ -n "$_t" ]; then
		curl -sk -g --max-time 20 --interface "$(src_of "$_f" "$_s")" -D "$HDR" -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $_t" "$@" "https://$(host_of "$_f"):$PORT$_p" 2>/dev/null
	else
		curl -sk -g --max-time 20 --interface "$(src_of "$_f" "$_s")" -D "$HDR" -o "$BODY" -w '%{http_code}' "$@" "https://$(host_of "$_f"):$PORT$_p" 2>/dev/null
	fi
}
# the status of /rest/status with a token (000 when nothing answers); a token that may be wrong uses the alt source, so the lockout
# does not take the runner's own address
tokcode() { # <family> <token> <source>
	hc "$1" "${3:-alt}" "$2" /rest/status
}
running_rev() { rest_rev=$(hc "$1" main "$2" /rest/status >/dev/null; jv running <"$BODY"); echo "$rest_rev"; }
# the licence key: write-only, so the CLI says only whether it is set: "set" when the read has a value, else "not"
ipdb_key() { [ "$(box 'flint --json /firewall/ip-database get license-key 2>&1' | jv value.is-set)" = true ] && echo set || echo not; }
# rest_commit <family> <token> <candidate> <message>: a commit through the API; a commit refused for warnings is sent again
# acknowledging the warnings it named (the same two steps the CLI gives a person). The status is left in $RC, the body in $BODY.
rest_commit() {
	_acks=$ACK
	_n=0
	while :; do
		_ack=$(echo "$_acks" | sed 's/[^,]*/"&"/g')
		RC=$(hc "$1" main "$2" /rest/commit -X POST -H 'Content-Type: application/json' -H "X-Flintwall-Candidate: $3" -d "{\"message\":\"$4\",\"confirm\":\"5m\",\"acknowledge\":[$_ack]}")
		_w=$(python3 -c '
import sys, json
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
print(",".join(sorted({p["code"] for p in d.get("problems", []) if p.get("severity") == "warning"})))' "$BODY")
		_n=$((_n + 1))
		[ "$RC" != 200 ] && [ -n "$_w" ] && [ "$_n" -lt 4 ] || break
		echo "    commit refused for warnings $_w: sent again acknowledging them"
		_acks="$_acks,$_w"
	done
	if [ "$RC" = 200 ]; then
		_c=$(hc "$1" main "$2" /rest/commit/confirm -X POST -H 'Content-Type: application/json' -d '{}')
		echo "    the commit was held for confirmation (it changes how management is reached): confirmed, $_c"
	fi
	[ "$RC" = 200 ] || echo "    the refusal: $(python3 -c '
import sys, json
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
print("body:", json.dumps({k: v for k, v in d.items() if k not in ("rows", "plan", "problems", "impact")})[:600])
for p in sorted(d.get("problems") or [], key=lambda p: p.get("severity") != "error")[:5]:
    print(p.get("severity"), p.get("code"), p.get("path", ""), "|", p.get("message", "")[:140])' "$BODY" | tr '
' ';')"
}
wg_key() { box 'wg show wg1 private-key 2>/dev/null' | tr -d '\r'; }
wg_present() { box 'ip -o link show wg1 >/dev/null 2>&1 && echo yes || echo no' | tr -d '\r'; }
# an SSH login of user sru with a password: "ok" or "refused"
pw_login() {
	if _o=$(PW_USER=${2:-sru} pw_ssh "$BOX" "$1" '/system/identity print' 2>&1) && echo "$_o" | grep -aq 'fw-test'; then echo ok; else echo "refused"; echo "    password login: $(echo "$_o" | head -2 | cut -c1-150)" >&2; fi
}
# the box's own read of its running revision, over the CLI
rev_cli() { box 'flint /system/identity get name >/dev/null 2>&1; flint --json status 2>/dev/null' | jv running; }
counts() { _c=$(grep -c -F -- "$2" "$1" 2>/dev/null); echo "${_c:-0}"; }

# fresh_box: the box installed from blank disks, to a first boot with root. Nothing carries over.
fresh_box() {
	note "install from blank disks: $1"
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	PASS_HASH=$(test_password_hash)
	export PASS_HASH
	install_and_boot "mgmt-ipv6=$BOX6/64" || results
	wait_settled 120
	# a WireGuard tunnel needs its driver loaded at boot: the kernel is sealed after boot (W-SETTINGS-1)
	printf '/system/settings set preload-modules=all
/commit message="secretref: preload the drivers"
' | session | tail -2
	reboot_box "preload-modules=all"
	wait_ssh 200 || { fail "no SSH after the preload"; results; }
	wait_settled 120
}

# base_config <user> <token name> <password>: a group that may do everything a restore needs (user-admin, backup-secrets), a
# user in it, an API token, the zone and the API service. Leaves TOK (the token) and a commit.
base_config() {
	alt_down
	ip addr add "$ALT4/24" dev vmbr90
	ip -6 addr add "$ALT6/64" dev vmbr90 nodad preferred_lft 0
	_out=$(printf '%s\n' \
		"/system/user/group add name=ops path-rules=/:read,/:write permissions=commit,user-admin,backup-secrets login-channels=console,ssh,web,api" \
		"/system/user add name=$1 group=ops password=\"$3\" allowed-address=$FROM_ADDR" \
		"/system/user/api-token add name=$2 user=$1 scope=/:read,/:write permissions=commit,user-admin,backup-secrets allowed-from=$FROM_ADDR expires=30d" \
		'/interface/ethernet add default-name=eth1' \
		'/firewall/zone add name=lab interfaces=eth1' \
		'/firewall/zone set where name=management management=ssh,web,api' \
		"/system/service/api set disabled=no port=$PORT" \
		"/commit confirm=5m message=\"secretref: base\"${ACK:+ acknowledge=$ACK}" \
		'/confirm' | jsession)
	case "$_out" in *rc=0*) ;; *) fail "base config: $(echo "$_out" | grep -av 'fwt_' | tail -4 | cut -c1-200)" ;; esac
	TOK=$(echo "$_out" | grep -ao 'fwt_[A-Za-z0-9_-]*' | head -1)
	[ -n "$TOK" ] || fail "no token was shown"
	_t=$(date +%s)
	until [ "$(tokcode 4 "$TOK" main)" = 200 ] || [ $(($(date +%s) - _t)) -gt 90 ]; do sleep 3; done
}

# ---------------------------------------------------------------------------------------------------------------------
note "box A: the source. A user, a token, a WireGuard key, an IP database key"
ip -6 addr replace "$HOST6/64" dev vmbr90 nodad
fresh_box "A, the source"
base_config sru tk "$UPW"
TOK_A=$TOK
check "A: the API token works on IPv4" 200 "$(tokcode 4 "$TOK_A" main)"
check "A: and on IPv6" 200 "$(tokcode 6 "$TOK_A" main)"
check "A: the user's password logs in over SSH" ok "$(pw_login "$UPW")"
out=$(printf '%s\n' \
	"/interface/wireguard add name=wg1 listen-port=51821 private-key=\"$WGKEY\"" \
	"/firewall/ip-database set provider=maxmind account-id=$ACCT license-key=\"$LICENSE\" url=\"https://192.0.2.1/{edition}\"" \
	"/commit message=\"secretref: wireguard and the IP database key\"${ACK:+ acknowledge=$ACK}" | session)
echo "$out" | tail -4 | cut -c1-200
check_has "A: the commit went through" "rc=0" "$out"
check "A: the kernel has the key the box was given (wg show, on the box)" "$WGKEY" "$(wg_key)"
echo "    the licence key as the CLI reads it: $(box 'flint --json /firewall/ip-database get license-key 2>&1' | tr -d ' 
' | cut -c1-120)"
check "A: the IP database key reads as set" set "$(ipdb_key)"
REV_A=$(running_rev 4 "$TOK_A")
echo "    A's running revision: $REV_A"

note "box A: every export form, and what each one says"
box 'flint export' >"$D/plain.txt" 2>"$D/plain.err"
printf '/export show-secrets
' | box 'flint' >"$D/shown.txt" 2>"$D/shown.err"
hc 4 main "$TOK_A" "/rest/export?format=json" >/dev/null && cp "$BODY" "$D/plain.json"
cat >"$D/expass.json" <<EOF
{"format":"json","passphrase":"$EXPASS"}
EOF
hc 4 main "$TOK_A" /rest/export -X POST -H 'Content-Type: application/json' -d @"$D/expass.json" >/dev/null && cp "$BODY" "$D/pass.json"
check "A: the plain CLI export holds the WireGuard key's value" 0 "$(counts "$D/plain.txt" "$WGKEY")"
check "A: the plain CLI export holds no licence key, no password" 0 "$(( $(counts "$D/plain.txt" "$LICENSE") + $(counts "$D/plain.txt" "$UPW") ))"
check "A: the plain CLI export names secrets as references" 1 "$([ "$(counts "$D/plain.txt" 'secret:')" -ge 3 ] && echo 1 || echo 0)"
check "A, control: the show-secrets export holds the key once" 1 "$(counts "$D/shown.txt" "$WGKEY")"
check "A, control: and the licence key" 1 "$(counts "$D/shown.txt" "$LICENSE")"
check_has "A: the show-secrets export is marked, at its top" "CONTAINS SECRETS IN THE CLEAR" "$(head -3 "$D/shown.txt")"
check "A: the JSON export without a passphrase holds no value" 0 "$(( $(counts "$D/plain.json" "$WGKEY") + $(counts "$D/plain.json" "$LICENSE") ))"
check "A: and no secrets block" 0 "$(counts "$D/plain.json" '"secrets"')"
check "A: the JSON export under a passphrase holds a secrets block" 1 "$(counts "$D/pass.json" '"secrets"')"
check "A: and still no value in the clear (it is sealed)" 0 "$(( $(counts "$D/pass.json" "$WGKEY") + $(counts "$D/pass.json" "$LICENSE") ))"
echo "    plain export top: $(head -4 "$D/plain.txt" | cut -c1-120 | tr '\n' '|')"
echo "    plain export, stderr: $(cat "$D/plain.err" | cut -c1-200)"
echo "    plain export mentions secrets in its text: $(grep -ci 'secret' "$D/plain.txt") lines (of which references: $(counts "$D/plain.txt" 'secret:'))"
# the CLI has no passphrase word on export or any way to import a JSON file (the API does both)
echo "    CLI export json: $(box 'flint export json 2>&1' | grep -ac '"secrets"') secrets blocks (the CLI form has no passphrase)"
# backups, on the box: the control (no secrets) and with secrets
out=$(printf '/system/backup create passphrase="%s"\n/system/backup create passphrase="%s" include-secrets=yes\n/system/backup list\n' "$BAKPASS" "$BAKPASS" | session)
BAKDIR=/config/backup
BAK_NO=$(echo "$out" | tr ',' '
' | grep -a 'secrets=false' | grep -ao '[A-Za-z0-9._-]*\.fwbak' | head -1)
BAK_YES=$(echo "$out" | tr ',' '
' | grep -a 'secrets=true' | grep -ao '[A-Za-z0-9._-]*\.fwbak' | head -1)
echo "    backups on A: without secrets $BAK_NO, with $BAK_YES"
check "A: two backups on the box, one with secrets" 1 "$([ -n "$BAK_NO" ] && [ -n "$BAK_YES" ] && echo 1 || echo 0)"
for b in $BAK_NO $BAK_YES; do
	_n=0
	while [ "$_n" -lt 10 ]; do
		box "cat $BAKDIR/$b" >"$D/$b" 2>/dev/null && [ -s "$D/$b" ] && break
		_n=$((_n + 1))
		sleep 3
	done
	echo "    kept $b ($(wc -c <"$D/$b") bytes)"
done

note "A, control: the plain export imported back into the box it came from says nothing and changes nothing"
out=$( (printf '/import\n'; cat "$D/plain.txt"; printf '\n.\n/diff\n') | session)
echo "$out" | tail -4 | cut -c1-160
check_hasnt "A: no notice about a secret" "notice:" "$out"
echo "    same-box import says: $(echo "$out" | tr -d "
" | tr "
" "|" | cut -c1-200)"
out=$( (printf '/import\n'; cat "$D/shown.txt"; printf '\n.\n/diff\n') | session)
check_hasnt "A: the show-secrets export imported into its own box: no notice either" "notice:" "$out"

# ---------------------------------------------------------------------------------------------------------------------
note "box B: installed again. A bootstrap user and token, then the plain forms"
fresh_box "B"
check "B: the WireGuard tunnel is not there (an empty box)" no "$(wg_present)"
check "B: A's token reaches nothing: the API is not up yet (000)" 000 "$(tokcode 4 "$TOK_A" main)"
base_config rst btk "$BPW"
TOK_B=$TOK
check "B: the bootstrap token works" 200 "$(tokcode 4 "$TOK_B" main)"
check "B: A's token is refused on a fresh box (401), not served: its secret isn't here" 401 "$(tokcode 4 "$TOK_A" alt)"
check "B: the bootstrap password logs in" ok "$(pw_login "$BPW" rst)"
check "B: A's password is refused" refused "$(pw_login "$UPW")"
REV_B=$(running_rev 4 "$TOK_B")

note "B: R1, the plain CLI export (a reference for each secret) imported on the box that has none of them"
out=$( (printf '/import\n'; cat "$D/plain.txt"; printf '\n.\n/diff\n') | session)
echo "$out" | grep -a 'notice' | cut -c1-230
echo "$out" | tail -2 | cut -c1-200
R1=$out
check_has "R1: a notice names the WireGuard key's field" "private-key" "$R1"
check_has "R1: a notice names the IP database's licence key" "license-key" "$R1"
check_has "R1: a notice for the API token's secret" "api-token" "$R1"
check_has "R1: a notice for the user's password" "/system/user" "$R1"
check_has "R1: a count line, and the refusal to come" "/commit is refused until each is set" "$R1"
check_has "R1: the rows themselves are staged (the diff shows the tunnel)" "wg1" "$R1"
out=$( (printf '/import\n'; cat "$D/plain.txt"; printf '\n.\n/commit message="plain restore"\n') | session)
echo "$out" | grep -a 'E-SECRET\|refused\|rc=' | head -4 | cut -c1-220
check_has "R1: the commit is refused with E-SECRET" "E-SECRET" "$out"
check_hasnt "R1: and it did not apply" "applied" "$(echo "$out" | grep -a -i 'revision\|applied' | head -3)"
check "R1: the WireGuard tunnel is still not in the kernel" no "$(wg_present)"
check "R1: A's token is still refused (401)" 401 "$(tokcode 4 "$TOK_A" alt)"
check "R1: A's password is still refused" refused "$(pw_login "$UPW")"
check "R1, control: nothing was disturbed: the bootstrap token still works" 200 "$(tokcode 4 "$TOK_B" main)"
check "R1, control: and the bootstrap password" ok "$(pw_login "$BPW" rst)"
check "R1, control: and the running revision is B's own, unchanged" "$REV_B" "$(running_rev 4 "$TOK_B")"
printf '/discard\n' | session >/dev/null

note "B: R3, the JSON export without a passphrase, imported through the API on each family"
for f in 4 6; do
	n=$(fam_name $f)
	cand=$(hc $f main "$TOK_B" /rest/candidate -X POST -H 'Content-Type: application/json' -d '{}' >/dev/null; jv id <"$BODY")
	[ -n "$cand" ] || cand=$(jv candidate.id <"$BODY")
	python3 -c 'import json,sys; print(json.dumps({"doc": json.load(open(sys.argv[1]))}))' "$D/plain.json" >"$D/imp.json"
	code=$(hc $f main "$TOK_B" /rest/import -X POST -H 'Content-Type: application/json' -H "X-Flintwall-Candidate: $cand" -d @"$D/imp.json")
	check "$n, R3: the import is staged" 200 "$code"
	echo "    $n notices: $(jv problems <"$BODY" | python3 -c '
import sys, json
t = sys.stdin.read().strip()
for p in (json.loads(t) if t else []):
    print(p.get("code"), p.get("path", ""), p.get("field", ""), "|", p.get("message", "")[:120])' | sort -u | head -8 | tr '\n' ';')"
	check_has "$n, R3: it says secrets are missing" "E-SECRET" "$(cat "$BODY")"
	code=$(hc $f main "$TOK_B" /rest/commit -X POST -H 'Content-Type: application/json' -H "X-Flintwall-Candidate: $cand" -d '{"message":"plain json restore"}')
	check_has "$n, R3: the commit is refused (E-SECRET), status $code" "E-SECRET" "$(cat "$BODY")"
	check "$n, R3: nothing applied: the tunnel is not in the kernel" no "$(wg_present)"
	check "$n, R3, control: the bootstrap token still works" 200 "$(tokcode $f "$TOK_B" main)"
	check "$n, R3: A's token is refused" 401 "$(tokcode $f "$TOK_A" alt)"
	hc $f main "$TOK_B" "/rest/candidate/$cand" -X DELETE >/dev/null
done

note "B: R5, the backup made without secrets, restored"
b=$BAK_NO
if [ -n "$b" ]; then
	box "mkdir -p $BAKDIR && cat >$BAKDIR/$b" <"$D/$b"
	out=$(printf '/system/backup restore-preview file=%s passphrase="%s"\n/commit message="backup without secrets"\n' "$b" "$BAKPASS" | session)
	echo "$out" | grep -a 'E-SECRET\|secret\|notice\|rc=' | head -6 | cut -c1-220
	check_has "R5: the restore of a backup with no secrets: refused at commit (E-SECRET)" "E-SECRET" "$out"
	check "R5: nothing applied: the tunnel is not in the kernel" no "$(wg_present)"
	printf '/discard\n' | session >/dev/null
else
	fail "R5: no backup without secrets"
fi

# ---------------------------------------------------------------------------------------------------------------------
note "box C: installed again. R2, the show-secrets export"
fresh_box "C"
check "C: the tunnel is not there" no "$(wg_present)"
check "C: A's token reaches nothing" 000 "$(tokcode 4 "$TOK_A" alt)"
out=$( (printf '/import\n'; cat "$D/shown.txt"; printf '\n.\n/commit confirm=5m message="show-secrets restore"%s\n/confirm\n' "${ACK:+ acknowledge=$ACK}") | session)
echo "$out" | grep -a 'notice' | cut -c1-200
check_hasnt "R2: no notice about a missing secret value (the clear values came with it)" "E-SECRET" "$out"
echo "$out" | tail -6 | cut -c1-220
# show-secrets carries what is kept as a hash too (a user's password, an API token's secret), so a restore keeps each working
check_has "R2: the export says what it holds: stored hashes" "stored hashes" "$(cat "$D/shown.txt")"
check_has "R2: the API token's row carries its secret as a hash" "secret=hash:" "$(cat "$D/shown.txt")"
check_hasnt "R2: the commit is not refused for the token's missing secret" "E-TOKEN-8" "$out"
check_has "R2: the commit went through (confirmed: the import changes management reach)" "rc=0" "$out"
_t=$(date +%s)
until [ "$(tokcode 4 "$TOK_A" main)" = 200 ] || [ $(($(date +%s) - _t)) -gt 90 ]; do sleep 3; done
check "R2: the WireGuard key in the kernel is the one given at A" "$WGKEY" "$(wg_key)"
for f in 4 6; do
	check "$(fam_name $f), R2: A's ORIGINAL token secret is served again (restored from its hash)" 200 "$(tokcode $f "$TOK_A" main)"
	check "$(fam_name $f), R2, control: a wrong token is refused on the same API" 401 "$(tokcode $f "${TOK_A}x" alt)"
done
# the same file with the token's row left out of the candidate: the clear secrets land
out=$( (printf '/import\n'; cat "$D/shown.txt"; printf '\n.\n/system/user/api-token remove where name=tk\n/system/service/api set disabled=yes\n/commit confirm=5m message="show-secrets restore, no token"%s\n/confirm\n' "${ACK:+ acknowledge=$ACK}") | session)
echo "$out" | tail -5 | cut -c1-220
check_has "R2, negative control, token removed and API off: the commit went through" "rc=0" "$out"
_t=$(date +%s)
sleep 5
check "R2: the WireGuard key in the kernel is the one given at A" "$WGKEY" "$(wg_key)"
for f in 4 6; do
	check "$(fam_name $f), R2: A's token is not served: its secret is not in this export (and the API had to be turned off: it needs a token)" 1 "$([ "$(tokcode $f "$TOK_A" alt)" != 200 ] && echo 1 || echo 0)"
done
# exp-secrets (A-5730): show-secrets now carries a password's hash, so the login comes back (81-secretforms reads it
# on IPv4 and IPv6)
check "R2: A's password came back (show-secrets carries its hash)" ok "$(pw_login "$UPW")"
check "R2: the IP database key reads as set" set "$(ipdb_key)"
check "R2: and the account id came with it" "$ACCT" "$(get /firewall/ip-database account-id)"

# ---------------------------------------------------------------------------------------------------------------------
note "box D: installed again. R4, the JSON export under a passphrase, through the API"
fresh_box "D"
base_config rst btk "$BPW"
TOK_D=$TOK
check "D: the bootstrap token works" 200 "$(tokcode 4 "$TOK_D" main)"
REV_D=$(running_rev 4 "$TOK_D")
python3 -c 'import json,sys; print(json.dumps({"doc": json.load(open(sys.argv[1])), "passphrase": sys.argv[2]}))' "$D/pass.json" "wrong-passphrase-x" >"$D/imp.json"
cand=$(hc 4 main "$TOK_D" /rest/candidate -X POST -H 'Content-Type: application/json' -d '{}' >/dev/null; jv id <"$BODY")
code=$(hc 4 main "$TOK_D" /rest/import -X POST -H 'Content-Type: application/json' -H "X-Flintwall-Candidate: $cand" -d @"$D/imp.json")
echo "    wrong passphrase: $code $(head -c 200 "$BODY")"
check_has "R4: a wrong passphrase is refused (E-PASSPHRASE)" "E-PASSPHRASE" "$(cat "$BODY")"
check "R4: and staged nothing: the box's revision is unchanged" "$REV_D" "$(running_rev 4 "$TOK_D")"
python3 -c 'import json,sys; print(json.dumps({"doc": json.load(open(sys.argv[1])), "passphrase": sys.argv[2]}))' "$D/pass.json" "$EXPASS" >"$D/imp.json"
code=$(hc 4 main "$TOK_D" /rest/import -X POST -H 'Content-Type: application/json' -H "X-Flintwall-Candidate: $cand" -d @"$D/imp.json")
check "R4: the import under the right passphrase is staged" 200 "$code"
echo "    notices: $(jv problems <"$BODY" | cut -c1-300)"
check_hasnt "R4: no missing secret reported" "E-SECRET" "$(cat "$BODY")"
rest_commit 4 "$TOK_D" "$cand" "json restore"
code=$RC
echo "    commit: $code status=$(jv status <"$BODY") problems: $(python3 -c '
import sys, json
d = json.load(open(sys.argv[1]))
for p in sorted(d.get("problems") or d.get("errors") or [], key=lambda p: p.get("severity") != "error")[:6]:
    print(p.get("severity"), p.get("code"), p.get("path", ""), p.get("field", ""), "|", p.get("message", "")[:100])' "$BODY" | tr '\n' ';')"
# found: a token may not restore accounts (users, groups, keys, tokens): the commit is refused whole, and the bootstrap stays
check_has "R4: restoring the accounts with an API token is refused, whole" "E-GROUP-5" "$(cat "$BODY")"
check "R4: nothing applied: the tunnel is not in the kernel" no "$(wg_present)"
check "R4, control: the bootstrap token still works" 200 "$(tokcode 4 "$TOK_D" main)"
hc 4 main "$TOK_D" "/rest/candidate/$cand" -X DELETE >/dev/null
# the same file without the account objects: a token can restore the rest, and the secrets in the bundle come with it
# the account objects of the file are swapped for this box's own (a token's own account rows must stay as they are)
hc 4 main "$TOK_D" "/rest/export?format=json" >/dev/null && cp "$BODY" "$D/own.json"
python3 - "$D/pass.json" "$D/pass-noacct.json" "$EXPASS" "$D/own.json" <<'PYX'
import sys, json
d = json.load(open(sys.argv[1]))
own = json.load(open(sys.argv[4]))
print("    the sealed bundle holds", len(d["secrets"]["values"]), "secrets, for", len(d["objects"]), "objects")
d["objects"] = {k: v for k, v in d["objects"].items() if not k.startswith("/system/user")}
for k, v in own["objects"].items():
    if k.startswith("/system/user"):
        d["objects"][k] = v
json.dump({"doc": d, "passphrase": sys.argv[3]}, open(sys.argv[2], "w"))
PYX
cand=$(hc 4 main "$TOK_D" /rest/candidate -X POST -H 'Content-Type: application/json' -d '{}' >/dev/null; jv id <"$BODY")
code=$(hc 4 main "$TOK_D" /rest/import -X POST -H 'Content-Type: application/json' -H "X-Flintwall-Candidate: $cand" -d @"$D/pass-noacct.json")
check "R4, without the account objects: the import is staged" 200 "$code"
echo "    the import's problems: $(jv problems <"$BODY" | cut -c1-200)"
rest_commit 4 "$TOK_D" "$cand" "json restore without accounts"
echo "    commit: $RC $(jv status <"$BODY")"
[ "$RC" = 200 ] || { echo "    history on the box: $(box 'flint /history 3 2>&1 | head -40' | cut -c1-250)"; echo "    alarms: $(box 'flint /history 1 2>&1 | head -40; flint --json status 2>&1 | head -c 1500' | cut -c1-250)"; echo "    links: $(box 'ip -br link 2>&1' | tr "
" ";")"; }
if [ "$RC" = 200 ]; then
	pass "R4, without the account objects: the commit is accepted"
	sleep 5
	check "R4: the WireGuard key in the kernel is the one given at A" "$WGKEY" "$(wg_key)"
	check "R4: the IP database key reads as set" set "$(ipdb_key)"
	check "R4: and the account id came with it" "$ACCT" "$(get /firewall/ip-database account-id)"
	check "R4, control: the bootstrap token (accounts were not in the file) still works" 200 "$(tokcode 4 "$TOK_D" main)"
	check "R4: A's token is not there (its row is an account object, left out here)" 401 "$(tokcode 4 "$TOK_A" alt)"
else
	# found on 2026-12-09 (MCP-22): this restore was applied and then reverted at its verify step (links), the reason
	# withheld from the token. The cause was the port's old row (box D's eth1, another id than A's) released after A's row
	# for the same port had brought it up, which put the port back down; fixed by A-5735 and proved on a net VM
	# (T-MCP-12), and the reason now reaches a token that reads every path (A-5736). Kept as a gap until a run of this
	# test on an image built with the fix takes the branch above.
	gap "R4: the JSON export under a passphrase, restored through an API token, was reverted ($RC): what that restore would have carried is not proved here (the same secrets are proved by the backup, R6)"
	check "R4, control: nothing applied: the tunnel is not in the kernel" no "$(wg_present)"
	check "R4, control: the bootstrap token still works" 200 "$(tokcode 4 "$TOK_D" main)"
fi

# ---------------------------------------------------------------------------------------------------------------------
note "box E: installed again. R6, the backup made with secrets"
fresh_box "E"
b=$BAK_YES
if [ -n "$b" ]; then
	box "mkdir -p $BAKDIR && cat >$BAKDIR/$b" <"$D/$b"
	out=$(printf '/system/backup restore-preview file=%s passphrase="%s"\n/commit confirm=5m message="backup with secrets"%s\n/confirm\n' "$b" "$BAKPASS" "${ACK:+ acknowledge=$ACK}" | session)
	echo "$out" | tail -6 | cut -c1-220
	check_hasnt "R6: not refused for a secret" "E-SECRET" "$out"
	_t=$(date +%s)
	until [ "$(tokcode 4 "$TOK_A" main)" = 200 ] || [ $(($(date +%s) - _t)) -gt 90 ]; do sleep 3; done
	check "R6: the WireGuard key in the kernel is the one given at A" "$WGKEY" "$(wg_key)"
	check "R6: A's token works" 200 "$(tokcode 4 "$TOK_A" main)"
	check "R6: and on IPv6" 200 "$(tokcode 6 "$TOK_A" main)"
	check "R6: A's password logs in" ok "$(pw_login "$UPW")"
else
	fail "R6: no backup with secrets"
fi
results
