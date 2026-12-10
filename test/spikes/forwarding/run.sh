#!/bin/sh
# Runs every scenario from a dev machine. Hosts come from the environment:
#   BOX=root@<box> GEN=root@<vm> JUMP=root@<proxmox> sh run.sh [scenario...]
: "${BOX:?}" "${GEN:?}" "${JUMP:?}"
SSH=${SSH:-ssh}
HERE=$(cd "$(dirname "$0")" && pwd)
b() { "$SSH" -o BatchMode=yes -o ConnectTimeout=15 "$BOX" "$@"; }
g() { "$SSH" -o BatchMode=yes -o ConnectTimeout=15 -o "ProxyJump=$JUMP" "$GEN" "$@"; }

b 'cat > /root/fw-box.sh' <"$HERE/box.sh"
b 'cat > /root/fw-cpu.sh' <"$HERE/cpu.sh"
g 'cat > /root/fw-gen.sh' <"$HERE/gen.sh"
g 'sh /root/fw-gen.sh up' | tail -1

scen=${*:-route firewall firewall-nat firewall-nat-offload firewall-nat-alias ppp-nat ppp-nat-cake}
for s in $scen; do
	case "$s" in ppp*) t=203.0.113.20 ;; *) t=203.0.113.10 ;; esac
	r=$(b "sh /root/fw-box.sh $s" 2>&1 | tail -1)
	# CPU on the box during the download half
	( sleep 19; b "sh /root/fw-cpu.sh 6 ${PORT:-eth5}" >"/tmp/fw-cpu.$$" ) &
	out=$(g "sh /root/fw-gen.sh test $t" 2>&1)
	wait
	printf '%-22s %s\n' "$s" "$out"
	printf '%-22s %s [%s]\n' "" "$(cat "/tmp/fw-cpu.$$" 2>/dev/null)" "$r"
done
rm -f "/tmp/fw-cpu.$$"
