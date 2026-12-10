# What the box answers while the installer runs, sorted into one word (sourced by phase.sh, tested by
# test/repo/realboxinstall_test.go). The installer is its own system: it keeps its log at /run/flintwall/install.log, which
# neither the old system nor the new one has. So a box that answers with that log is the installer, one that answers
# with a different boot and the old system's pool is the old system back (the installer refused, or failed, and
# rebooted: the answer was not taken), and one with Flintwall's files and another pool is the new system. The first
# user's answering is no evidence of either: the old system has the same first user (INT-PHASE-PASS).
#
#   install_state <state line> <boot id before the reboot> <old pool guid, or empty> <1 if the installer was seen> \
#     <1 if the box refused root's login>
#
# The state line is what the harness's one SSH call, as root, printed: "installer", or "os <boot id> <pool guid> <conf|->".
# Prints: waiting (still the old boot, or no answer), root-off, installer, new, refused, or unknown.
#
# root-off: the box answered and refused root's key. The old system (Alpine, or a Flintwall system whose root login the
# harness turned on) and the installer (root by the answer's keys) both let root in, so this is a Flintwall system that
# has not turned root's login on: a fresh install, where root logs in only once the first user's CLI turns it on
# (A-300). It is not "new" by itself: the caller turns root on through admin and reads the state again, and the pool
# decides (A-5580). Before that, the loop waited for root's own answer to call it new, which a fresh system never gives.
install_state() {
	_line=$1 _before=$2 _old=$3 _seen=$4 _denied=${5:-0}
	case "$_line" in
	"") if [ "$_denied" = 1 ]; then echo root-off; else echo waiting; fi ;;
	installer*) echo installer ;;
	os\ *)
		set -- $_line
		_bid=$2 _guid=${3:--} _conf=${4:--}
		[ "$_bid" = "$_before" ] && {
			echo waiting
			return
		}
		if [ "$_conf" = conf ] && [ "$_guid" != - ] && [ "$_guid" != "$_old" ]; then
			echo new
		elif [ "$_conf" = conf ] && [ -z "$_old" ]; then
			echo new
		elif [ "$_seen" = 1 ] && { [ "$_guid" = "$_old" ] || [ "$_conf" != conf ]; }; then
			echo refused
		else
			echo waiting
		fi
		;;
	*) echo unknown ;;
	esac
}
