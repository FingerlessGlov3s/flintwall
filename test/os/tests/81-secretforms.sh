#!/bin/sh
# What each CLI export form now carries across a restore onto a FRESH install (exp-secrets, after 80-secretref).
# A box holding five secrets (a WireGuard private key, an IP database licence key and its account id, a user's
# password, an API token's secret; and the installer's own admin password) is exported in the three CLI forms,
# installed again from nothing, and each form restored by the CLI. What came back is read where it is used:
#
#   WireGuard private key   the kernel: `wg show wg1 private-key`, against the value given here
#   licence key, account id the CLI's read of the field (write-only: set or not) and of the account id
#   user password           an SSH password login of that user, over IPv4 and IPv6
#   API token               a request with the ORIGINAL token on IPv4 and IPv6: 200 when it came back, 401 when not
#
# The expected results are the owner's policy of 2026-12-09 (docs/spec/05-cli.md, the table under Export and
# import), not the code: a plain export carries no value and says so at its top and in each notice, by kind; a user
# the box already has (the installer's admin) keeps its own password; show-secrets carries values and password
# hashes, never a token's secret; the JSON export under a passphrase carries all five, and a wrong passphrase stages
# nothing. Each refusal has a control that reads the opposite.
#
#   box A   the source. Exports: plain, show-secrets, JSON under a passphrase (the CLI's own, asked from stdin).
#   box B   installed again: the plain export imported (notices by kind, admin keeps its own, /commit refused).
#   box C   installed again: the show-secrets export imported, the token given a new secret as its notice says,
#           committed: key, licence key, account id and the password back; the old token refused, the new one works.
#   box D   installed again: the JSON export with a wrong passphrase refused, then the right one: all five back.
# One VM, installed four times from blank disks. The runner needs curl and python3.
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
need_checks 60
D=$WORK/secretforms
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

WGKEY=$(python3 -c 'import base64; b = bytearray(range(1, 33)); b[0] &= 248; b[31] = (b[31] & 127) | 64; print(base64.b64encode(bytes(b)).decode())')
UPW="Pw-$(test_password)-x"
LICENSE="lic-$(test_password)-z"
ACCT=900001
EXPASS="export-$(test_password)-pass"
FROM_ADDR="10.90.0.0/24,2001:db8:90::/64"
HDR=$D/h
BODY=$D/b

session() { box 'flint 2>&1; echo rc=$?'; }
jsession() { box 'flint --json 2>&1; echo rc=$?'; }
get() { box "flint $1 get $2 2>&1" | tr -d '\r' | head -1; }
jv() {
	python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    print("")
    sys.exit(0)
for k in sys.argv[1].split("."):
    d = d.get(k) if isinstance(d, dict) else None
print("true" if d is True else "false" if d is False else "" if d is None else d)
' "$1"
}
host_of() { [ "$1" = 4 ] && echo "$BOX" || echo "[$BOX6]"; }
src_of() { case "$1$2" in 4main) echo "$HOST4" ;; 4alt) echo "$ALT4" ;; 6main) echo "$HOST6" ;; 6alt) echo "$ALT6" ;; esac; }
# tokcode <family> <token> <source>: the status of /rest/status with that token; a token that may be wrong uses the alt
# source, so a lockout does not take the runner's own address. A token is never printed.
tokcode() {
	rm -f "$HDR" "$BODY"
	curl -sk -g --max-time 20 --interface "$(src_of "$1" "${3:-alt}")" -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $2" "https://$(host_of "$1"):$PORT/rest/status" 2>/dev/null
}
ipdb_key() { [ "$(box 'flint --json /firewall/ip-database get license-key 2>&1' | jv value.is-set)" = true ] && echo set || echo not; }
wg_key() { box 'wg show wg1 private-key 2>/dev/null' | tr -d '\r'; }
wg_present() { box 'ip -o link show wg1 >/dev/null 2>&1 && echo yes || echo no' | tr -d '\r'; }
# pw_login <password> <user> <address>: an SSH login with a password, "ok" or "refused"
pw_login() {
	if _o=$(PW_USER=${2:-sru} pw_ssh "${3:-$BOX}" "$1" '/system/identity print' 2>&1) && echo "$_o" | grep -aq 'fw-test'; then echo ok; else echo refused; fi
}
rev_cli() { box 'flint whoami-status 2>/dev/null' | jv running; }

fresh_box() {
	note "install from blank disks: $1"
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	PASS_HASH=$(test_password_hash)
	export PASS_HASH
	install_and_boot "mgmt-ipv6=$BOX6/64" || results
	wait_settled 120
	# a WireGuard tunnel needs its driver loaded at boot: the kernel is sealed after boot
	printf '/system/settings set preload-modules=all\n/commit message="secretforms: preload the drivers"\n' | session | tail -2
	reboot_box "preload-modules=all"
	wait_ssh 200 || { fail "no SSH after the preload"; results; }
	wait_settled 120
}

# ---------------------------------------------------------------------------------------------------------------------
note "box A: the source. A user, a token, a WireGuard key, an IP database key"
ip -6 addr replace "$HOST6/64" dev vmbr90 nodad
fresh_box "A, the source"
alt_down
ip addr add "$ALT4/24" dev vmbr90
ip -6 addr add "$ALT6/64" dev vmbr90 nodad preferred_lft 0
out=$(printf '%s\n' \
	"/system/user/group add name=ops path-rules=/:read,/:write permissions=commit,user-admin,backup-secrets login-channels=console,ssh,web,api" \
	"/system/user add name=sru group=ops password=\"$UPW\" allowed-address=$FROM_ADDR" \
	"/system/user/api-token add name=tk user=sru scope=/:read,/:write permissions=commit allowed-from=$FROM_ADDR expires=30d" \
	'/interface/ethernet add default-name=eth1' \
	'/firewall/zone add name=lab interfaces=eth1' \
	'/firewall/zone set where name=management management=ssh,web,api' \
	"/system/service/api set disabled=no port=$PORT" \
	"/interface/wireguard add name=wg1 listen-port=51821 private-key=\"$WGKEY\"" \
	"/firewall/ip-database set provider=maxmind account-id=$ACCT license-key=\"$LICENSE\" url=\"https://192.0.2.1/{edition}\"" \
	"/commit confirm=5m message=\"secretforms: source\"${ACK:+ acknowledge=$ACK}" \
	'/confirm' | jsession)
case "$out" in *rc=0*) ;; *) fail "A: the source config: $(echo "$out" | grep -av 'fwt_' | tail -4 | cut -c1-200)" ;; esac
TOK_A=$(echo "$out" | grep -ao 'fwt_[A-Za-z0-9_-]*' | head -1)
[ -n "$TOK_A" ] || fail "A: no token was shown"
_t=$(date +%s)
until [ "$(tokcode 4 "$TOK_A" main)" = 200 ] || [ $(($(date +%s) - _t)) -gt 90 ]; do sleep 3; done
check "A: the token works on IPv4" 200 "$(tokcode 4 "$TOK_A" main)"
check "A: and on IPv6" 200 "$(tokcode 6 "$TOK_A" main)"
check "A: sru's password logs in over SSH on IPv4" ok "$(pw_login "$UPW")"
check "A: and on IPv6" ok "$(pw_login "$UPW" sru "$BOX6")"
check "A: the kernel has the key" "$WGKEY" "$(wg_key)"
check "A: the IP database key reads as set" set "$(ipdb_key)"

note "box A: the three CLI export forms"
box 'flint export' >"$D/plain.txt" 2>"$D/plain.err"
printf '/export show-secrets\n' | box 'flint' >"$D/shown.txt" 2>"$D/shown.err"
# the CLI's own sealed JSON export (/export, not the root-only `flint export` verb): the passphrase is read from the next
# line of stdin, as with no terminal it need not be on the line
printf '/export json passphrase\n%s\n' "$EXPASS" | box 'flint' >"$D/pass.json" 2>"$D/pass.err"
echo "    plain export top: $(head -3 "$D/plain.txt" | cut -c1-260 | tr '\n' '|')"
echo "    show-secrets top: $(head -4 "$D/shown.txt" | cut -c1-200 | tr '\n' '|')"
echo "    sealed export: $(wc -c <"$D/pass.json") bytes, stderr: $(head -c 200 "$D/pass.err")"
check_has "A: the plain export's top says what it leaves out" "leaves out the values of" "$(head -3 "$D/plain.txt")"
check_has "A: by kind: user passwords" "user password" "$(head -3 "$D/plain.txt")"
check_has "A: and API token secrets" "API token secret" "$(head -3 "$D/plain.txt")"
check_has "A: and what carries them for a full restore" "/export json passphrase=" "$(head -3 "$D/plain.txt")"
check "A: the plain export holds no value" 0 "$(grep -c -F -e "$WGKEY" -e "$LICENSE" -e "$UPW" -e 'argon2id' "$D/plain.txt")"
check "A, control: the show-secrets export holds the WireGuard key and the licence key" 2 "$(grep -c -F -e "$WGKEY" -e "$LICENSE" "$D/shown.txt")"
check_has "A: the show-secrets export carries sru's password as a hash" "hash:\$argon2id\$" "$(grep -a 'name=sru' "$D/shown.txt")"
check "A: and never the password itself" 0 "$(grep -c -F -e "$UPW" "$D/shown.txt")"
check_has "A: its top says it holds stored hashes (the password's and the token's)" "stored hashes" "$(head -4 "$D/shown.txt")"
check_hasnt "A: and no longer says it leaves out the token's secret" "leaves out" "$(head -4 "$D/shown.txt")"
check_has "A: the show-secrets export carries the token's stored hash" "secret=hash:" "$(grep -a 'api-token' "$D/shown.txt")"
check "A: and the token's secret itself is not in it" 0 "$(grep -c -F -e "$(echo "$TOK_A" | cut -d_ -f3-)" "$D/shown.txt")"
check "A, control: the plain export holds no token hash" 0 "$(grep -c -F 'secret=hash:' "$D/plain.txt")"
check "A: the sealed export is a JSON configuration with a secrets block" "yes 5" "$(python3 -c '
import sys, json
d = json.load(open(sys.argv[1]))
print("yes" if d.get("format") == "flintwall-config" and d.get("objects") else "no", len(d.get("secrets", {}).get("values", {})))' "$D/pass.json" 2>&1 | tail -1)"
check "A: and no value in the clear" 0 "$(grep -c -F -e "$WGKEY" -e "$LICENSE" -e "$UPW" "$D/pass.json")"
check "A, control: the CLI's JSON export without a passphrase is a JSON configuration with no secrets block" "yes 0" "$(box 'flint /export json' | python3 -c '
import sys, json
d = json.load(sys.stdin)
print("yes" if d.get("format") == "flintwall-config" and d.get("objects") else "no", len(d.get("secrets", {}).get("values", {})))' 2>&1 | tail -1)"

# ---------------------------------------------------------------------------------------------------------------------
note "box B: installed again. The plain export imported by the CLI"
fresh_box "B"
check "B: the tunnel is not there (an empty box)" no "$(wg_present)"
check "B: the installer's admin logs in with its password" ok "$(pw_login "$(test_password)" admin)"
REV_B=$(rev_cli)
check "B: the running revision reads (for the control below)" yes "$([ -n "$REV_B" ] && echo yes)"
out=$( (printf '/import\n'; cat "$D/plain.txt"; printf '\n.\n/diff\n') | session)
echo "$out" | grep -a 'notice' | cut -c1-300
check_has "B: the WireGuard key's notice says what carries it" "/export show-secrets" "$(echo "$out" | grep -a 'notice: /interface/wireguard private-key')"
check_has "B: the token's notice says a plain export carries none, and what to do" "secret=auto" "$(echo "$out" | grep -a 'notice: /system/user/api-token secret')"
check_has "B: sru's password is missing, with the hint" "/export show-secrets" "$(echo "$out" | grep -a 'notice: /system/user password sru')"
check_has "B: the installer's admin keeps this box's own password" "admin keeps this box's own password" "$out"
check_hasnt "B: and admin's password is not counted missing" "notice: /system/user password admin has no value" "$out"
check_has "B: four secrets missing (key, licence key, sru's password, the token), not five" "notice: 4 secrets have no value" "$out"
out=$( (printf '/import\n'; cat "$D/plain.txt"; printf '\n.\n/commit message="plain restore"\n') | session)
check_has "B: the commit is refused with E-SECRET" "E-SECRET" "$out"
check "B: nothing applied: the tunnel is not in the kernel" no "$(wg_present)"
check "B, control: the running revision is B's own, unchanged" "$REV_B" "$(rev_cli)"
check "B, control: admin still logs in" ok "$(pw_login "$(test_password)" admin)"

# ---------------------------------------------------------------------------------------------------------------------
note "box C: installed again. The show-secrets export: the token comes back with its ORIGINAL secret"
fresh_box "C"
alt_down
ip addr add "$ALT4/24" dev vmbr90
ip -6 addr add "$ALT6/64" dev vmbr90 nodad preferred_lft 0
check "C: the tunnel is not there" no "$(wg_present)"
check "C, control: sru does not log in before the restore" refused "$(pw_login "$UPW")"
out=$( (printf '/import
'; cat "$D/shown.txt"; printf '
.
/commit confirm=5m message="show-secrets restore"%s
/confirm
' "${ACK:+ acknowledge=$ACK}") | session)
echo "$out" | grep -a 'notice\|E-TOKEN' | cut -c1-260
check_hasnt "C: no missing-secret notice at all" "notice: /system/user" "$out"
check_hasnt "C: and no E-TOKEN-8" "E-TOKEN-8" "$out"
TOK_C="$TOK_A"
_t=$(date +%s)
until [ "$(tokcode 4 "$TOK_C" main)" = 200 ] || [ $(($(date +%s) - _t)) -gt 90 ]; do sleep 3; done
check "C: the WireGuard key in the kernel is A's" "$WGKEY" "$(wg_key)"
check "C: the IP database key reads as set" set "$(ipdb_key)"
check "C: and the account id came with it" "$ACCT" "$(get /firewall/ip-database account-id)"
check "C: sru's password came back: an SSH password login on IPv4" ok "$(pw_login "$UPW")"
check "C: and on IPv6" ok "$(pw_login "$UPW" sru "$BOX6")"
check "C, control: a wrong password is refused" refused "$(pw_login "$UPW-wrong")"
check "C: A's ORIGINAL token works on IPv4" 200 "$(tokcode 4 "$TOK_A" main)"
check "C: and on IPv6" 200 "$(tokcode 6 "$TOK_A" main)"
check "C, control: the same token id with a wrong secret is refused on IPv4" 401 "$(tokcode 4 "$(echo "$TOK_A" | cut -d_ -f1,2)_$(printf 'x%.0s' $(seq 1 43))" main)"
check "C: and on IPv6" 401 "$(tokcode 6 "$(echo "$TOK_A" | cut -d_ -f1,2)_$(printf 'x%.0s' $(seq 1 43))" main)"

# ---------------------------------------------------------------------------------------------------------------------
note "box D: installed again. The CLI's JSON export under a passphrase"
fresh_box "D"
alt_down
ip addr add "$ALT4/24" dev vmbr90
ip -6 addr add "$ALT6/64" dev vmbr90 nodad preferred_lft 0
REV_D=$(rev_cli)
check "D: the running revision reads (for the control below)" yes "$([ -n "$REV_D" ] && echo yes)"
out=$( (printf '/import passphrase=wrong-passphrase-x\n'; cat "$D/pass.json"; printf '\n.\n/commit message="json restore, wrong passphrase"\n') | session)
echo "    wrong passphrase: $(echo "$out" | grep -a 'E-\|rc=' | head -3 | cut -c1-200 | tr '\n' '|')"
check_has "D: a wrong passphrase is refused (E-PASSPHRASE)" "E-PASSPHRASE" "$out"
check_hasnt "D: and the session stopped there: nothing was committed" "applied" "$out"
check "D: nothing applied: the tunnel is not there" no "$(wg_present)"
check "D: the running revision is unchanged" "$REV_D" "$(rev_cli)"
check "D: sru does not log in" refused "$(pw_login "$UPW")"
out=$( (printf '/import\n'; cat "$D/pass.json"; printf '\n.\n%s\n/commit confirm=5m message="json restore"%s\n/confirm\n' "$EXPASS" "${ACK:+ acknowledge=$ACK}") | session)
echo "$out" | grep -a 'notice\|E-\|rc=' | head -8 | cut -c1-220
check_hasnt "D: no missing secret with the right passphrase" "has no value" "$out"
check_has "D: the restore was committed" "rc=0" "$out"
_t=$(date +%s)
until [ "$(tokcode 4 "$TOK_A" main)" = 200 ] || [ $(($(date +%s) - _t)) -gt 90 ]; do sleep 3; done
check "D: the WireGuard key in the kernel is A's" "$WGKEY" "$(wg_key)"
check "D: the IP database key reads as set" set "$(ipdb_key)"
check "D: and the account id came with it" "$ACCT" "$(get /firewall/ip-database account-id)"
check "D: sru's password came back: an SSH login on IPv4" ok "$(pw_login "$UPW")"
check "D: and on IPv6" ok "$(pw_login "$UPW" sru "$BOX6")"
check "D: A's original token came back: 200 on IPv4" 200 "$(tokcode 4 "$TOK_A" main)"
check "D: and on IPv6" 200 "$(tokcode 6 "$TOK_A" main)"
check "D, control: a made-up token is refused while the API answers" 401 "$(tokcode 4 "fwt_AAAAAAAAAAAAAAAA_$(printf 'x%.0s' $(seq 43))" alt)"
check "D, control: a wrong password is refused" refused "$(pw_login "$UPW-wrong")"
results
