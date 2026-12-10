#!/bin/sh
# A stand-in for scp on a box that has no scp or sftp: copies files over ssh with tar (A-2540).
# Understands the scp forms run-net-tests.sh uses: [-O] [-o opt] [-i key] files... host:dir/
# SSH_CMD is the ssh command line to use, key and known-hosts options included.
: "${SSH_CMD:?}"
files=""
while [ $# -gt 0 ]; do
	case "$1" in
	-O) ;;
	-o|-i|-P) shift ;;
	*) files="$files $1" ;;
	esac
	shift
done
dest=${files##* }
files=${files% *}
host=${dest%%:*}
dir=${dest#*:}
# shellcheck disable=SC2086
set -- $files
d=$(dirname "$1")
names=""
for f in "$@"; do names="$names $(basename "$f")"; done
# shellcheck disable=SC2086
tar -cf - -C "$d" $names | $SSH_CMD "$host" "tar -xf - -C '$dir'"
