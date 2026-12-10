#!/bin/sh
# CPU use and packet rate over a few seconds, from /proc, so nothing depends on another tool's output.
#   cpu.sh <seconds> <interface>
snap() {
	awk '/^cpu / {print $2+$3+$4+$5+$6+$7+$8+$9, $5, $8, $4}' /proc/stat
	awk -v i="$1:" '$1 == i {print $3}' /proc/net/dev
}
a=$(snap "$2" | tr "
" " "); sleep "$1"; b=$(snap "$2" | tr "
" " ")
echo "$a $b" | awk -v s="$1" '{
	t=$6-$1; printf "busy=%.1f%% softirq=%.1f%% sys=%.1f%% rx=%dkpps", 100*(t-($7-$2))/t, 100*($8-$3)/t, 100*($9-$4)/t, ($10-$5)/s/1000 }'
