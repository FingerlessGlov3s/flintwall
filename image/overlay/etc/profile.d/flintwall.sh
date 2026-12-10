# History is kept only in a home that is the user's own: a real directory, writable by no one else.
# Never a fixed name in the shared /tmp (a link or a pre-made file there would be followed). The
# rescue and /system/shell homes are under /run/flintwall/shell and cleared each boot (A-139,
# A-807); /root is on the read-only root, so a shell there keeps none.
if [ -n "$HOME" ] && [ -d "$HOME" ] && [ ! -L "$HOME" ] && [ -O "$HOME" ] &&
	[ -z "$(find "$HOME" -maxdepth 0 -perm /022 2>/dev/null)" ]; then
	# BusyBox's test -w says yes to root on a read-only filesystem, so the write itself is tried.
	if ( : >>"$HOME/.shell_history" ) 2>/dev/null; then export HISTFILE="$HOME/.shell_history"; else export HISTFILE=/dev/null; fi
else
	export HISTFILE=/dev/null
fi

# Anyone logging in hears what's wrong with the firewall, as the kernel has it now. Nothing if it's fine.
_fw_state=$(/usr/libexec/flintwall/core-state 2>/dev/null)
if [ -n "$_fw_state" ]; then
	echo
	echo "*** FLINTWALL ALARM ***"
	echo "$_fw_state"
	echo "See /var/log/flintwalld.log (or /run/flintwall/flintwalld.log, when the log dataset is not mounted) and /var/log/flintwall-boot.log"
	echo
fi
unset _fw_state
