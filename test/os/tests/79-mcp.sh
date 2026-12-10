#!/bin/sh
# MCP on an installed image (M8-MCP-IMAGE): the /mcp endpoint of the API listener on a fresh install, on IPv4 and IPv6.
# Written from the policy each token and setting is given, not from the product's own checks; what a change did is
# read from the box's running configuration (the CLI) and the kernel (ip, ss), never from a reply. Every refusal has a
# control (the same request that is served once the setting is on or the token is right).
#
#   fresh install     mcp reads off (the default) and the API service disabled; the kernel listens on 22 and 443
#                     (the web service) and nothing on the API's port; mcp=yes with the API service disabled is
#                     refused (E-WEB-12), and the same commit with it enabled is the control
#   first user's CLI a user in the built-in full group and two API tokens made through the CLI (full: read, write and
#                     commit; ro: read), the management zone naming the API service, the API service on its own port,
#                     mcp still off, and a loopback interface in no zone that the staged changes put addresses on
#   mcp off           POST /mcp is 404 for the full, the read-only, a bad and no token, and GET is 404, with the body
#                     saying nothing of tools; /rest/status with the same token is 200 (control) and a bad token's is 401
#   mcp on            by a commit, read back; tools/list by curl is 200 with the tools; the official SDK's client
#                     (test/mcpconform/cmd/mcpclient, built by run-all.sh's binaries stage, copied by sync) runs on this
#                     runner against the box on each family: discover, fw_status (its running revision is the box's own),
#                     a staged candidate, fw_diff, a dry run (nobody asked, nothing applied), a declined confirmation, an
#                     accepted one with the box unticked, a client that cannot ask, and the confirmed commit, which lands
#                     in the running configuration and in the kernel; the others left nothing in either
#   read-only token   no write tools in tools/list, the write calls refused as unknown tools, fw_status works; REST
#                     refuses the same token a candidate (403)
#   bad token         401 with WWW-Authenticate: Bearer, from a source of its own, so the lockout does not take the
#                     runner's address; the good token from that source is the control
#   audit             a commit.applied for each confirmed commit, by the token, via api, from the runner's address, with
#                     the revision the box reports; token.refused for the bad token's source; no secret in the log;
#                     the audit's verify is ok
#   mcp off again     by a commit, read back: 404 again for full and read-only, /rest/status still 200
#   API service off   the API's port is no longer listened on, either family (the control for "listening" above)
# The runner needs curl, python3, ss and the mcpclient binary in $WORK (run-all.sh sync puts it there).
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
ALT4=10.90.0.2 # a second source of the runner's, for the bad tokens, so the lockout does not take HOST4
ALT6=2001:db8:90::2
PORT=${API_PORT:-8444}
PROTO=2026-07-28
MCPCLIENT=$WORK/mcpclient
ACK=${MCP_ACK:-}
DEV=eth1 # the box test port, in a zone of its own, so the staged changes touch no management
need_checks 90

[ -x "$MCPCLIENT" ] || {
	fail "no $MCPCLIENT: run run-all.sh's binaries and sync stages (the SDK client is built there)"
	results
}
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

cli() { box "flint $* 2>&1; echo rc=\$?"; }
session() { box 'flint 2>&1; echo rc=$?'; }
# --json: the CLI prints a reply's revealed values (a new token's secret, shown once) only in its JSON form
jsession() { box 'flint --json 2>&1; echo rc=$?'; }
get() { box "flint $1 get ${3:+where $3 }$2 2>&1" | tr -d '\r' | head -1; }
# jv <dotted path>: one value of the JSON on stdin, empty when missing, true/false for booleans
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
url() { echo "https://$(host_of "$1"):$PORT$2"; }
src_of() { # <family> <source: main|alt>
	case "$1$2" in
	4main) echo "$HOST4" ;; 4alt) echo "$ALT4" ;; 6main) echo "$HOST6" ;; 6alt) echo "$ALT6" ;;
	esac
}
HDR=$WORK/mcp79.hdr
BODY=$WORK/mcp79.body
# hc <family> <source> <token> <curl args...> <path>: the status code; headers in $HDR, body in $BODY. A token is
# never printed.
hc() {
	_f=$1 _s=$2 _t=$3
	shift 3
	rm -f "$HDR" "$BODY"
	if [ -n "$_t" ]; then
		curl -sk -g --max-time 10 --interface "$(src_of "$_f" "$_s")" -D "$HDR" -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $_t" "$@" 2>/dev/null
	else
		curl -sk -g --max-time 10 --interface "$(src_of "$_f" "$_s")" -D "$HDR" -o "$BODY" -w '%{http_code}' "$@" 2>/dev/null
	fi
}
# rest <family> <source> <token> <path> [curl args]: GET (or the given method) of a REST path
rest() {
	_f=$1 _s=$2 _t=$3 _path=$4
	shift 4
	hc "$_f" "$_s" "$_t" "$@" "$(url "$_f" "$_path")"
}
# mcp <family> <source> <token> <method> [curl args]: a JSON-RPC request by curl, as a conforming client sends it, so a
# header can be wrong on purpose
mcp() {
	_f=$1 _s=$2 _t=$3 _m=$4
	shift 4
	_body=$(printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"%s","io.modelcontextprotocol/clientCapabilities":{}}}}' "$_m" "$PROTO")
	hc "$_f" "$_s" "$_t" -X POST -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' 		-H "MCP-Protocol-Version: $PROTO" -H "Mcp-Method: $_m" -d "$_body" "$@" "$(url "$_f" /mcp)"
}
tools_of() { jv result.tools <"$BODY" | python3 -c '
import sys, json
t = sys.stdin.read().strip()
print(" ".join(sorted(x["name"] for x in json.loads(t))) if t else "")'; }
sdk() { # <family> <token> <answer> <args...>: the SDK client from this runner, one JSON document
	_f=$1 _t=$2 _a=$3
	shift 3
	"$MCPCLIENT" -url "$(url "$_f" /mcp)" -token "$_t" -answer "$_a" "$@" 2>&1
}
fam_name() { [ "$1" = 4 ] && echo IPv4 || echo IPv6; }
has_word() { case " $2 " in *" $1 "*) return 0 ;; esac; return 1; }
# What the box has, from the box: the CLI's running configuration and the kernel's addresses
cfg_has() { # <ip|ipv6> <address>
	box "flint /$1/address print 2>&1" | tr -d '\r' | grep -qF -- "$2"
}
kern_has() { # <4|6> <address without length>
	box "ip -$1 -o addr show dev $DEV 2>&1" | tr -d '\r' | grep -qF -- " $2/"
}
listening() { box "ss -H -ltn | awk '{ print \$4 }' | grep -vE '^(127\\.0\\.0\\.1|\\[::1\\]):' | sort | tr '\n' ' '" | sed 's/ $//; s/0.0.0.0:/*:/g'; }

note "a fresh install, static management on IPv4 and IPv6"
ip -6 addr replace "$HOST6/64" dev vmbr90 nodad
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
PASS_HASH=$(test_password_hash)
export PASS_HASH
install_and_boot "mgmt-ipv6=$BOX6/64" || results
wait_settled 120

note "the default: the API service is off, mcp is off, and nothing is listening on the API's port"
check "the API service is disabled by default" yes "$(get /system/service/api disabled)"
check "mcp reads off by default" no "$(get /system/service/api mcp)"
check "the kernel listens on SSH and the web service only (TCP, both families)" "*:22 *:443 [::]:22 [::]:443" "$(listening)"
check "nothing is listening on the API's port $PORT, either family" 0 "$(box "ss -H -ltn | grep -c ':$PORT '" | tr -d '\r')"
check "the API service's own state reads disabled" disabled "$(box 'flint status /system/service/api 2>&1' | sed -n 's/^ *"state": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r')"
out=$(printf '/system/service/api set mcp=yes\n/commit message="mcp with the api off"\n' | session)
check_has "mcp=yes with the API service disabled is refused (E-WEB-12)" "E-WEB-12" "$out"
check "and mcp still reads off" no "$(get /system/service/api mcp)"

note "the first user's CLI: a user, two tokens, the zone, the API service on its own port, mcp left off"
alt_down
ip addr add "$ALT4/24" dev vmbr90
# deprecated (preferred_lft 0), so a connection that picks its own source (the SDK client) uses HOST6, and one that binds ALT6 (curl --interface) still can
ip -6 addr add "$ALT6/64" dev vmbr90 nodad preferred_lft 0
UPW="Mcp-$(test_password)-x"
FROM_ADDR="10.90.0.0/24,2001:db8:90::/64"
out=$(printf '%s\n' \
	"/system/user add name=mcpu group=full password=\"$UPW\" allowed-address=$FROM_ADDR" \
	"/system/user/api-token add name=full user=mcpu scope=/:read,/:write permissions=commit allowed-from=$FROM_ADDR expires=30d" \
	"/system/user/api-token add name=ro user=mcpu scope=/:read allowed-from=$FROM_ADDR expires=30d" \
	'/interface/ethernet add default-name=eth1' \
	'/firewall/zone add name=lab interfaces=eth1' \
	'/firewall/zone set where name=management management=ssh,web,api' \
	"/system/service/api set disabled=no port=$PORT" \
	"/commit confirm=5m message=\"mcp lab: user, tokens, api service\"${ACK:+ acknowledge=$ACK}" \
	'/confirm' | jsession)
echo "$out" | grep -av 'fwt_' | tail -8 | cut -c1-200
check_has "the commit went through" "rc=0" "$out"
check_hasnt "and nothing was refused" "E-" "$(echo "$out" | grep -av 'fwt_')"
TOKS=$(echo "$out" | grep -ao 'fwt_[A-Za-z0-9_-]*')
check "two tokens were shown, once each" 2 "$(echo "$TOKS" | grep -c .)"
FULL=$(echo "$TOKS" | sed -n 1p)
RO=$(echo "$TOKS" | sed -n 2p)
[ -n "$FULL" ] && [ -n "$RO" ] || { fail "no tokens to test with"; results; }
BAD="fwt_AAAAAAAAAAAAAAAA_notatokennotatokennotatokennotatokennotatoke"
check "the tokens differ" 1 "$([ -n "$FULL" ] && [ "$FULL" != "$RO" ] && echo 1 || echo 0)"
state() { box 'flint status /system/service/api 2>&1' | sed -n 's/^ *"state": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r'; }
_t=$(date +%s)
until [ "$(state)" = running ] || [ $(($(date +%s) - _t)) -gt 90 ]; do sleep 3; done
check "the API service runs" running "$(state)"
check "mcp still reads off" no "$(get /system/service/api mcp)"
check "the kernel listens on the API's port on both families now (the control for the check before)" "*:$PORT [::]:$PORT" "$(box "ss -H -ltn | awk '{ print \$4 }' | grep ':$PORT\$' | sort | tr '\n' ' '" | sed 's/ $//; s/0.0.0.0:/*:/' | tr -d '\r')"
check "a token read back is a row of the API-token table with its user" mcpu "$(get /system/user/api-token user name=full)"

note "mcp off, the default: /mcp does not exist, with the REST API as the control"
for f in 4 6; do
	n=$(fam_name $f)
	for who in full ro bad none; do
		case $who in full) t=$FULL ;; ro) t=$RO ;; bad) t=$BAD ;; none) t= ;; esac
		# a bad token from the alt source: a 404 is answered before the token is looked at, so this adds no failure
		s=main
		[ "$who" = bad ] && s=alt
		code=$(mcp $f $s "$t" tools/list)
		if [ "$code" = 404 ] && ! grep -qa 'tools' "$BODY"; then pass "$n, mcp off, $who token: POST /mcp is 404 and says nothing of tools"; else fail "$n, mcp off, $who token: POST /mcp $code, body $(head -c 80 "$BODY" 2>/dev/null)"; fi
	done
	check "$n, mcp off: GET /mcp is 404" 404 "$(rest $f main "$FULL" /mcp -X GET)"
	check "$n, control: /rest/status with the same full token is 200" 200 "$(rest $f main "$FULL" /rest/status)"
	check "$n, control: and with the read-only token" 200 "$(rest $f main "$RO" /rest/status)"
	check "$n, control: a bad token on /rest/status is 401 (the listener is up, and does look at tokens)" 401 "$(rest $f alt "$BAD" /rest/status)"
done

note "mcp on, by a commit"
printf '/system/service/api set mcp=yes\n/commit message="mcp on"\n' | session | tail -3 | cut -c1-160
check "mcp reads on" yes "$(get /system/service/api mcp)"
_t=$(date +%s)
until [ "$(mcp 4 main "$FULL" tools/list)" = 200 ] && [ "$(mcp 6 main "$FULL" tools/list)" = 200 ] || [ $(($(date +%s) - _t)) -gt 60 ]; do sleep 2; done
for f in 4 6; do
	n=$(fam_name $f)
	check "$n, mcp on: the same full token now gets 200 from tools/list" 200 "$(mcp $f main "$FULL" tools/list)"
	names=$(tools_of)
	for want in fw_status fw_set fw_add fw_commit fw_diff fw_candidate_create; do
		has_word $want "$names" && pass "$n: tools/list has $want" || fail "$n: tools/list lacks $want: $names"
	done
	check "$n: the response is JSON-RPC from the server called flintwall" "flintwall" "$(sdk $f "$FULL" none info | jv server)"
done

note "the SDK's client: discover, status, and the staged flow"
REVS=
k=0
for f in 4 6; do
	n=$(fam_name $f)
	info=$(sdk $f "$FULL" none info)
	check "$n, discover: the protocol version" "$PROTO" "$(echo "$info" | jv protocol)"
	check "$n, discover: the server's name" flintwall "$(echo "$info" | jv server)"
	ntools=$(echo "$info" | python3 -c 'import sys,json; print(len(json.load(sys.stdin).get("tools",[])))' 2>/dev/null)
	check "$n, discover: more than 20 tools" 1 "$([ "${ntools:-0}" -gt 20 ] && echo 1 || echo 0)"
	st=$(sdk $f "$FULL" none call fw_status '{}')
	check "$n, fw_status is not an error" false "$(echo "$st" | jv is-error)"
	want=$(rest $f main "$FULL" /rest/status >/dev/null; jv running <"$BODY")
	check "$n, fw_status's running revision is the box's own (read over REST)" "$want" "$(echo "$st" | jv structured.running)"
	check "$n, and it is a number, not nothing" 1 "$(echo "$want" | grep -cE '^[0-9]+$')"
	A=198.51.100
	V6=2001:db8:79
	# a different pair of addresses for each family's run, for each outcome: .7x / :7x::1 (committed), .8x (declined), .9x (not asked)
	b=$((70 + k))
	d=$((80 + k))
	e=$((90 + k))
	rows() { printf '{"message":"mcp lab","acknowledge":[%s],"rows":[{"path":"/ip/address","fields":{"address":"%s.%s/32","interface":"eth1"}},{"path":"/ipv6/address","fields":{"address":"%s:%s::1/128","interface":"eth1","no-dad":true}}]}' "${ACK:+\"$ACK\"}" "$A" "$1" "$V6" "$1"; }
	in_box() { # <suffix> what
		_a4="$A.$1" _a6="$V6:$1::1"
		_c4=0 _c6=0 _k4=0 _k6=0
		cfg_has ip "$_a4/32" && _c4=1
		cfg_has ipv6 "$_a6/128" && _c6=1
		kern_has 4 "$_a4" && _k4=1
		kern_has 6 "$_a6" && _k6=1
		echo "$_c4$_c6$_k4$_k6"
	}
	check "$n, before: none of the three addresses is in the box's configuration or the kernel" "0000 0000 0000" "$(in_box $b) $(in_box $d) $(in_box $e)"
	# declined: asked once, nothing applied; the dry run asked nobody and applied nothing
	dec=$(sdk $f "$FULL" decline flow "$(rows $d)")
	check_has "$n, declined: fw_diff shows the staged address" "$A.$d/32" "$(echo "$dec" | jv diff.text)"
	check "$n, declined: the dry run is not an error" false "$(echo "$dec" | jv dry-run.is-error)"
	check "$n, declined: the dry run asked nobody" 0 "$(echo "$dec" | jv asked-after-dry-run)"
	check "$n, declined: the user was asked once" 1 "$(echo "$dec" | jv asked)"
	check "$n, declined: the commit is an error" true "$(echo "$dec" | jv commit.is-error)"
	check_has "$n, declined: and says so" declined "$(echo "$dec" | jv commit.text)"
	check_has "$n, declined: the user was shown the change they were asked about" "$A.$d/32" "$(echo "$dec" | jv shown)"
	check "$n, declined: nothing in the configuration or the kernel (and the dry run left none)" 0000 "$(in_box $d)"
	# accepted without ticking confirm
	unt=$(sdk $f "$FULL" unticked -candidate "$(echo "$dec" | jv candidate)" flow '{}')
	check "$n, accepted with the box unticked: the commit is an error" true "$(echo "$unt" | jv commit.is-error)"
	check "$n, accepted with the box unticked: nothing in the box" 0000 "$(in_box $d)"
	# a client that cannot ask
	non=$(sdk $f "$FULL" none flow "$(rows $e)")
	check "$n, a client that cannot ask: the commit is an error" true "$(echo "$non" | jv commit.is-error)"
	check "$n, a client that cannot ask: nothing in the box" 0000 "$(in_box $e)"
	# accepted and ticked: the control for all of the above
	acc=$(sdk $f "$FULL" accept flow "$(rows $b)")
	echo "    $n, the confirmed commit: $(echo "$acc" | jv commit.text | head -c 200)"
	check "$n, accepted and ticked: the commit is not an error" false "$(echo "$acc" | jv commit.is-error)"
	check "$n, accepted and ticked: the user was asked once" 1 "$(echo "$acc" | jv asked)"
	check "$n, accepted and ticked: both rows in the running configuration and the kernel (config ip, ipv6, kernel 4, 6)" 1111 "$(in_box $b)"
	REVS="$REVS $(rest $f main "$FULL" /rest/status >/dev/null; jv running <"$BODY")"
	check "$n, after the landing: the earlier attempts are still not in the box" "0000 0000" "$(in_box $d) $(in_box $e)"
	k=$((k + 1))
done
# the kernel on the box, read by the box's own ip with no CLI between: the test port addresses as a whole
note "kernel: $(box "ip -o addr show dev $DEV" | tr -d '\r' | awk '{ print $4 }' | tr '\n' ' ')"

note "a read-only token"
for f in 4 6; do
	n=$(fam_name $f)
	mcp $f main "$FULL" tools/list >/dev/null
	fulln=$(tools_of)
	code=$(mcp $f main "$RO" tools/list)
	ron=$(tools_of)
	check "$n, the read-only token lists tools" 200 "$code"
	check "$n, the read-only token sees fw_status" 1 "$(has_word fw_status "$ron" && echo 1 || echo 0)"
	for hidden in fw_set fw_add fw_commit fw_candidate_create fw_delete; do
		has_word $hidden "$ron" && fail "$n: the read-only token sees $hidden" || pass "$n: the read-only token does not see $hidden"
		has_word $hidden "$fulln" && pass "$n, control: the full token lists $hidden" || fail "$n, control: the full token lacks $hidden"
	done
	check "$n, control: the read-only token's fw_status works" false "$(sdk $f "$RO" accept call fw_status '{}' | jv is-error)"
	for call in 'fw_candidate_create {}' 'fw_commit {"candidate":"x"}'; do
		res=$(sdk $f "$RO" accept call ${call%% *} "${call#* }")
		check_has "$n, the read-only token's ${call%% *} is refused as an unknown tool" "unknown tool" "$(echo "$res" | jv rpc-error)"
	done
	check "$n, control for the same refusal: REST refuses the read-only token a candidate" 403 "$(rest $f main "$RO" /rest/candidate -X POST -H 'Content-Type: application/json' -d '{}')"
	check "$n, control: and REST lets the full token make one" 201 "$(rest $f main "$FULL" /rest/candidate -X POST -H 'Content-Type: application/json' -d '{}')"
done

note "a bad token, a wrong secret, no token: 401 with WWW-Authenticate, from a source of its own"
for f in 4 6; do
	n=$(fam_name $f)
	for what in "a bad token:$BAD" "a wrong secret:${FULL%?}X" "no token:"; do
		label=${what%%:*}
		t=${what#*:}
		code=$(mcp $f alt "$t" tools/list)
		wa=$(tr -d '\r' <"$HDR" | grep -ai '^www-authenticate:' | head -1 | cut -d: -f2- | tr -d ' ')
		case "$wa" in Bearer*) w=Bearer ;; *) w=$wa ;; esac
		check "$n, $label on /mcp: 401 with WWW-Authenticate: Bearer" "401 Bearer" "$code $w"
	done
	check "$n, control: the good token from the same source" 200 "$(mcp $f alt "$FULL" tools/list)"
	check "$n, a wrong Host is 421" 421 "$(mcp $f main "$FULL" tools/list -H 'Host: evil.example')"
	check "$n, a cross-site Origin is 403" 403 "$(mcp $f main "$FULL" tools/list -H 'Origin: https://evil.example')"
	check "$n, control: no extra header is 200" 200 "$(mcp $f main "$FULL" tools/list)"
done

note "the audit log"
audit() { rest 4 main "$FULL" "/rest/audit?limit=500" >/dev/null; cat "$BODY"; }
AUD=$(audit)
check "the audit log was read through the API with the full token" 1 "$([ -n "$(echo "$AUD" | jv entries.0.event)" ] && echo 1 || echo 0)"
k=0
for f in 4 6; do
	n=$(fam_name $f)
	src=$(src_of $f main)
	rev=$(echo "$REVS" | awk -v i=$((k + 1)) '{ print $i }')
	found=$(echo "$AUD" | python3 -c '
import sys, json
src, rev = sys.argv[1], sys.argv[2]
d = json.load(sys.stdin)
print(sum(1 for e in d.get("entries", []) if e.get("event") == "commit.applied" and e.get("via") == "api" and e.get("token-name") == "mcpu/full" and e.get("user") == "mcpu" and e.get("source-address") == src and e.get("result") == "success" and str(e.get("commit-id")) == rev))' "$src" "$rev")
	check "$n: one commit.applied for revision $rev by mcpu/full, via api, from $src" 1 "$found"
	refused=$(echo "$AUD" | python3 -c '
import sys, json
src = sys.argv[1]
d = json.load(sys.stdin)
print(sum(1 for e in d.get("entries", []) if e.get("event") == "token.refused" and e.get("via") == "api" and e.get("source-address") == src))' "$(src_of $f alt)")
	check "$n: a token.refused entry for the bad token's source $(src_of $f alt)" 1 "$([ "$refused" -ge 1 ] && echo 1 || echo 0)"
	k=$((k + 1))
done
started=$(echo "$AUD" | python3 -c '
import sys, json
d = json.load(sys.stdin)
print(sum(1 for e in d.get("entries", []) if e.get("event") == "commit.start" and e.get("token-name") == "mcpu/full"))')
check "the token started exactly 2 commits (the two confirmed ones: the declined, unticked and unasked reached none)" 2 "$started"
check "the audit's verify is ok" true "$(rest 4 main "$FULL" /rest/audit/verify >/dev/null; jv ok <"$BODY")"
secret=${FULL#fwt_}
secret=${secret#*_}
check "no token secret in the audit entries" 0 "$(echo "$AUD" | grep -cF -- "$secret")"
# regular files only: a recursive grep of /run/flintwall blocks on its sockets. The second number is the control: the
# daemon's log is there and not empty, so a 0 is a read of something.
check "no token secret in the box's log files (count, then: the daemon's log is there)" "0 1" "$(box "find /var/log /run/flintwall -type f 2>/dev/null | xargs grep -lF -- '$secret' 2>/dev/null | wc -l; [ -s /var/log/flintwalld.log ] && echo 1 || echo 0" | tr -d '\r' | tr '\n' ' ' | sed 's/ $//')"

note "mcp off again, by a commit"
printf '/system/service/api set mcp=no\n/commit message="mcp off"\n' | session | tail -3 | cut -c1-160
check "mcp reads off again" no "$(get /system/service/api mcp)"
_t=$(date +%s)
until [ "$(mcp 4 main "$FULL" tools/list)" = 404 ] && [ "$(mcp 6 main "$FULL" tools/list)" = 404 ] || [ $(($(date +%s) - _t)) -gt 60 ]; do sleep 2; done
for f in 4 6; do
	n=$(fam_name $f)
	check "$n, mcp off again: the full token's /mcp is 404" 404 "$(mcp $f main "$FULL" tools/list)"
	check "$n, mcp off again: the read-only token's /mcp is 404" 404 "$(mcp $f main "$RO" tools/list)"
	check "$n, control: /rest/status with the full token is still 200" 200 "$(rest $f main "$FULL" /rest/status)"
done
check "the commits' addresses are still in the kernel (turning mcp off changed nothing else)" 1111 "$(cfg_has ip 198.51.100.70/32 && echo 1 || echo 0)$(cfg_has ipv6 2001:db8:79:70::1/128 && echo 1 || echo 0)$(kern_has 4 198.51.100.70 && echo 1 || echo 0)$(kern_has 6 2001:db8:79:70::1 && echo 1 || echo 0)"

note "the API service off again: its port goes"
printf '/system/service/api set mcp=no disabled=yes\n/commit message="api off"\n' | session | tail -3 | cut -c1-160
_t=$(date +%s)
until [ "$(box "ss -H -ltn | grep -c ':$PORT '" | tr -d '\r')" = 0 ] || [ $(($(date +%s) - _t)) -gt 60 ]; do sleep 2; done
check "nothing listens on the API's port again, either family" 0 "$(box "ss -H -ltn | grep -c ':$PORT '" | tr -d '\r')"
check "the kernel listens on SSH and the web service only again" "*:22 *:443 [::]:22 [::]:443" "$(listening)"
for f in 4 6; do
	check "$(fam_name $f), the API service off: /mcp gets no answer" 000 "$(mcp $f main "$FULL" tools/list)"
done

results
