#!/bin/sh
# A-4373, A-4590 to A-4596: the docs site the image carries, served by the web process on the address the page was
# loaded from, with no internet, on IPv4 and IPv6. On one fresh install of the image as built:
#   the site is on the image under /usr/share/flintwall/docs/<version>/, on a root nobody can write, and is small
#   (the size is read from the box: under the budget the build sets itself, 15 MB)
#   /docs and /docs/<version>/ need a session (a visitor is sent to log in, and what the site holds is not told), and
#   with one the pages, a stylesheet, the search index and its WebAssembly are served with the right types
#   the box's own policy is on every page; only the search page adds 'wasm-unsafe-eval'
#   compressed copies are sent to a client that takes them, and the bytes are the same once unpacked; HEAD has no
#   body; a range is answered; a directory is not listed; a path out of the site is refused (the box's passwd file
#   as the bait); an object the site has no page for is the interface's own page
# Each deny has a control: the same request with a session, or the clean form of the same path.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
need_checks 60

MGMT4=$BOX
BOX6=${BOX6:-2001:db8:90::11}
MGMT6=$BOX6
PW=$(test_password)
# Tests 13 and 16 take the runner's IPv6 address off the bridge at their end: put it back, or every IPv6 read says "Network unreachable".
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad
install_and_boot "mgmt-ipv6=$BOX6/64" || results
# The first config, with the web service on, is committed a little after boot.
up=0
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 240 ]; do
	[ "$(curl -sk -m 5 -o /dev/null -w '%{http_code}' "https://$MGMT4/login-info")" = 200 ] && { up=1; break; }
	sleep 3
done
[ "$up" = 1 ] && pass "the web service answers on IPv4" || { fail "the web service never answered"; results; }
check "and on IPv6" 200 "$(curl -sk -m 10 -o /dev/null -w '%{http_code}' "https://[$MGMT6]/login-info")"

# The version this image is, from its own manifest.
sh_admin() { box "$1" 2>&1 | tr -d '\r'; }
V=$(sh_admin 'sed -n s/^version=//p /usr/share/flintwall/manifest' | tail -1)
echo "    image version: $V"
case "$V" in '' | *[!A-Za-z0-9._+-]*) fail "no version from the manifest: '$V'"; results ;; *) pass "the manifest names version $V" ;; esac
D=/usr/share/flintwall/docs

note "the site is on the image, read-only, and small"
check "the docs folder holds one directory, the version's" "$V" "$(sh_admin "ls $D")"
check_has "with a home page" "index.html" "$(sh_admin "ls $D/$V")"
check_has "and its search index" "pagefind-entry.json" "$(sh_admin "ls $D/$V/pagefind")"
bytes=$(sh_admin "du -sb $D" | awk '{print $1}' | tail -1)
echo "    docs on disk: $bytes bytes"
case "$bytes" in '' | *[!0-9]*) fail "no size read: '$bytes'" ;; *) [ "$bytes" -gt 1000000 ] && [ "$bytes" -lt 15000000 ] && pass "the site is between 1 MB and 15 MB on the image ($bytes)" || fail "the site is $bytes bytes" ;; esac
w=$(sh_admin "touch $D/$V/x 2>&1; echo rc=\$?" | tail -1)
case "$w" in rc=0) fail "the docs folder is writable" ;; *) pass "control: nothing can be written there ($w)" ;; esac
check_has "a compressed copy sits beside a page" ".gz" "$(sh_admin "ls $D/$V/reference/objects/firewall/nat")"
check_has "and a brotli one" ".br" "$(sh_admin "ls $D/$V/reference/objects/firewall/nat")"
wp=$(sh_admin 'pidof flintwall-web' | awk '{print $1}')
check "the web process is held down (Seccomp: 2)" 2 "$(sh_admin "sed -n 's/^Seccomp:[[:space:]]*//p' /proc/${wp:-0}/status" | tail -1)"

for FAM in 4 6; do
	if [ "$FAM" = 4 ]; then B="https://$MGMT4"; else B="https://[$MGMT6]"; fi
	note "IPv$FAM: $B"
	jar=$WORK/docs-jar-$FAM
	rm -f "$jar"
	cu() { curl -sk -m 20 "$@"; }
	hdr() { cu -D - -o /dev/null "$@" | tr -d '\r'; }
	# No session: sent to log in, and nothing of the site in the answer.
	h=$(hdr "$B/docs/")
	check_has "no session: /docs/ is sent to log in" " 303" "$(echo "$h" | head -1)"
	check_has "to /login" "location: /login" "$(echo "$h" | tr 'A-Z' 'a-z')"
	check_hasnt "and the version is not in the answer" "$V" "$h"
	body=$(cu "$B/docs/$V/")
	check_hasnt "no session: the home page is not served" "Flintwall documentation" "$body"
	body=$(cu "$B/docs/$V/style.css")
	check_hasnt "no session: nor the stylesheet" "font" "$body"
	# The control: a session.
	code=$(cu -c "$jar" -o /dev/null -w '%{http_code}' --data-urlencode "name=admin" --data-urlencode "password=$PW" "$B/login")
	case $code in 200 | 303) pass "control: a login with the right password is taken ($code)" ;; *) fail "the login answered $code"; continue ;; esac
	h=$(hdr -b "$jar" "$B/docs")
	check_has "with a session: /docs goes to the version" "location: /docs/$V/" "$(echo "$h" | tr 'A-Z' 'a-z')"
	h=$(hdr -b "$jar" "$B/docs/")
	check_has "and /docs/ too" "location: /docs/$V/" "$(echo "$h" | tr 'A-Z' 'a-z')"
	h=$(hdr -b "$jar" "$B/docs/$V/")
	check_has "the home page is served" " 200" "$(echo "$h" | head -1)"
	check_has "as html" "content-type: text/html; charset=utf-8" "$(echo "$h" | tr 'A-Z' 'a-z')"
	csp=$(echo "$h" | grep -i '^content-security-policy')
	check_has "under the box's own policy" "default-src 'self'" "$csp"
	check_hasnt "with no script allowance beyond the page's own host" "script-src" "$csp"
	check_hasnt "and no wasm word on an ordinary page" "wasm-unsafe-eval" "$csp"
	check_has "never cached outside the browser's own" "cache-control: private" "$(echo "$h" | tr 'A-Z' 'a-z')"
	page=$(cu -b "$jar" "$B/docs/$V/")
	check_has "the page is the docs' home" "Flintwall documentation" "$page"
	check_has "its stylesheet link is under the version" "/docs/$V/style.css" "$page"
	check_hasnt "and it holds no inline script" "<script>" "$page"
	# A link the page makes is served, with its type.
	h=$(hdr -b "$jar" "$B/docs/$V/style.css")
	check_has "the stylesheet is css" "content-type: text/css; charset=utf-8" "$(echo "$h" | tr 'A-Z' 'a-z')"
	h=$(hdr -b "$jar" "$B/docs/$V/site.js")
	check_has "the site script is javascript" "content-type: text/javascript; charset=utf-8" "$(echo "$h" | tr 'A-Z' 'a-z')"
	# An object's page, with its field anchors.
	nat=$(cu -b "$jar" "$B/docs/$V/reference/objects/firewall/nat/")
	check_has "an object's page is there (the NAT rule's)" "Path: <code>/firewall/nat</code>" "$nat"
	check_has "and a field's anchor is on it (the link the interface makes for action)" 'id=action' "$nat"
	check_has "and one for the status field, apart from the field's" 'id=status-packets' "$nat"
	check_has "the sidebar tree is drawn (every object page is in it)" "reference/objects/firewall/nat/" "$(echo "$nat" | grep -o '<nav aria-label=Documentation class=tree>.*' | head -c 400000)"
	# The search page: the one page with the wasm word.
	h=$(hdr -b "$jar" "$B/docs/$V/search/")
	csp=$(echo "$h" | grep -i '^content-security-policy')
	check_has "the search page may run the index's WebAssembly" "script-src 'self' 'wasm-unsafe-eval'" "$csp"
	check_hasnt "and nothing wider (no unsafe-eval, no inline)" "'unsafe-" "$csp"
	h=$(hdr -b "$jar" "$B/docs/$V/pagefind/pagefind-worker.js")
	csp=$(echo "$h" | grep -i '^content-security-policy')
	check_has "the search worker, which takes its script's policy, may run the WebAssembly" "script-src 'self' 'wasm-unsafe-eval'" "$csp"
	check_hasnt "and nothing wider" "'unsafe-" "$csp"
	h=$(hdr -b "$jar" "$B/docs/$V/pagefind/pagefind.js")
	check_hasnt "control: another search file has no wasm word" "wasm-unsafe-eval" "$(echo "$h" | grep -i '^content-security-policy')"
	check_has "the search script is served" " 200" "$(echo "$h" | head -1)"
	wasm=$(sh_admin "ls $D/$V/pagefind" | grep -m1 '^wasm\.en')
	h=$(hdr -b "$jar" "$B/docs/$V/pagefind/$wasm")
	check_has "the search index's WebAssembly is served ($wasm)" " 200" "$(echo "$h" | head -1)"
	# Encodings, HEAD and ranges.
	h=$(hdr -b "$jar" -H 'Accept-Encoding: br' "$B/docs/$V/reference/objects/firewall/nat/")
	check_has "a client that takes brotli gets it" "content-encoding: br" "$(echo "$h" | tr 'A-Z' 'a-z')"
	h=$(hdr -b "$jar" -H 'Accept-Encoding: gzip' "$B/docs/$V/reference/objects/firewall/nat/")
	check_has "one that takes gzip gets it" "content-encoding: gzip" "$(echo "$h" | tr 'A-Z' 'a-z')"
	un=$(cu -b "$jar" -H 'Accept-Encoding: gzip' --compressed "$B/docs/$V/reference/objects/firewall/nat/")
	check "and it unpacks to the same page" "$(echo "$nat" | md5sum | cut -c1-32)" "$(echo "$un" | md5sum | cut -c1-32)"
	h=$(hdr -b "$jar" -H 'Accept-Encoding: identity' "$B/docs/$V/reference/objects/firewall/nat/")
	check_hasnt "control: one that takes nothing gets the page as it is" "content-encoding" "$(echo "$h" | tr 'A-Z' 'a-z')"
	h=$(cu -I -b "$jar" "$B/docs/$V/" | tr -d '\r')
	check_has "HEAD answers" " 200" "$(echo "$h" | head -1)"
	check_has "HEAD has the length and no body" "ontent-length" "$h"
	h=$(cu -D - -o /dev/null -b "$jar" -r 0-9 "$B/docs/$V/style.css" | tr -d '\r')
	check_has "a range is answered with 206" " 206" "$(echo "$h" | head -1)"
	check_has "and says what it holds" "ontent-range: bytes 0-9/" "$h"
	# What is not there.
	check "a page that is not there is 404" 404 "$(cu -b "$jar" -o /dev/null -w '%{http_code}' "$B/docs/$V/no/such/page/")"
	check "a directory with no page is not listed (404)" 404 "$(cu -b "$jar" -o /dev/null -w '%{http_code}' "$B/docs/$V/pagefind/fragment/")"
	check "a directory without its slash gets one (301)" 301 "$(cu -b "$jar" -o /dev/null -w '%{http_code}' "$B/docs/$V/reference")"
	check "a write is refused (405)" 405 "$(cu -b "$jar" -o /dev/null -w '%{http_code}' -X POST -H "Origin: $B" -H 'Sec-Fetch-Site: same-origin' --data x=1 "$B/docs/$V/")"
	# Out of the site.
	for p in '../../../../etc/passwd' '..%2f..%2f..%2f..%2fetc%2fpasswd' '%2e%2e/%2e%2e/%2e%2e/etc/passwd' 'reference/../../../../etc/passwd' '..%5c..%5cetc%5cpasswd'; do
		out=$(cu -b "$jar" --path-as-is "$B/docs/$V/$p")
		check_hasnt "a path out of the site is not answered ($p)" "root:" "$out"
	done
	out=$(cu -b "$jar" --path-as-is "$B/docs/../etc/passwd")
	check_hasnt "nor one that leaves /docs" "root:" "$out"
	# Another version's link: this box's own page of the path; the interface's page for one the site has not.
	h=$(hdr -b "$jar" "$B/docs/development/reference/objects/firewall/nat/")
	check_has "a link of another version goes to this one's page" "location: /docs/$V/reference/objects/firewall/nat/" "$(echo "$h" | tr 'A-Z' 'a-z')"
	out=$(cu -b "$jar" "$B/docs/$V/reference/objects/addon/nothing/")
	check_has "an object the site has not (an addon's) is the interface's own page" "/assets/index." "$out"
done
results
