#!/bin/sh
# Undoes setup.sh (A-2540): the far end's namespaces, the throwaway key, the box's tmpfs. Same variables.
set -eu
: "${BM_BOX:?}" "${BM_KEY:?}" "${BM_KNOWN:?}" "${BM_PEER:?}" "${BM_PEER_KEY:?}" "${BM_PEER_KNOWN:?}"
SSH=ssh
[ -x /c/Windows/System32/OpenSSH/ssh.exe ] && SSH=/c/Windows/System32/OpenSSH/ssh.exe
box() { $SSH -i "$BM_KEY" -o BatchMode=yes -o UserKnownHostsFile="$BM_KNOWN" "$BM_BOX" "$@"; }
peer() { $SSH -i "$BM_PEER_KEY" -o BatchMode=yes -o UserKnownHostsFile="$BM_PEER_KNOWN" "$BM_PEER" "$@"; }
peer '/root/fw-bm/peer.sh clear; sed -i "/fw-bm-temp/d" /root/.ssh/authorized_keys; rm -rf /root/fw-bm /run/fw-bm'
box 'for n in $(ip netns list | sed -n "s/^\(ft[^ ]*\).*/\1/p"); do ip netns del $n; done; umount /mnt 2>/dev/null || true'
echo "cleaned"
