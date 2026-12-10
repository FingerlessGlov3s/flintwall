#!/bin/sh
# Source this to point test/lab/run-net-tests.sh at the physical test box (A-2540).
#   BM_BOX=root@<box> BM_KEY=<private key> BM_KNOWN=<known_hosts file> . test/lab/baremetal-env.sh
# Run from the repository root. Then: sh test/lab/run-net-tests.sh -test.run 'TestEthernetDriverSettings'
# The box's root is read-only and /tmp is noexec: a tmpfs is mounted on /mnt for the binaries and the tests' own
# directories, and unmounted by test/lab/baremetal/cleanup.sh.
: "${BM_BOX:?}" "${BM_KEY:?}" "${BM_KNOWN:?}"
_o="-i $BM_KEY -o BatchMode=yes -o UserKnownHostsFile=$BM_KNOWN"
_ssh=ssh; [ -x /c/Windows/System32/OpenSSH/ssh.exe ] && _ssh=/c/Windows/System32/OpenSSH/ssh.exe
# The box has no scp: files go over ssh with tar.
export VM=$BM_BOX SSH="$_ssh $_o" SSH_CMD="$_ssh $_o" SCP="sh test/lab/baremetal/scp-tar.sh"
export DIR=/mnt/fw VM_TMPDIR=/mnt/tmp NET_ONLY=1 ALLOW_SKIPS=${ALLOW_SKIPS:-1}
$SSH "$VM" 'mountpoint -q /mnt || { mount -t tmpfs -o size=1800m,mode=755 tmpfs /mnt; }; mkdir -p /mnt/tmp /mnt/fw'
