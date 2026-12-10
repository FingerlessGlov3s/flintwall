# Sourced by the build scripts that stamp a time into what they build. build_epoch prints
# SOURCE_DATE_EPOCH, or when it is unset the time of the commit being built, and refuses anything
# that is not a plausible time (a number, not before 2020-01-01). It never invents one: a release
# stamped 1970 reads as ancient to the update index, which then rates it critical on day one.
#
#   EPOCH=$(build_epoch "$HERE") || exit 1
build_epoch() {
	_e=${SOURCE_DATE_EPOCH:-}
	if [ -z "$_e" ]; then
		_e=$(git -C "$1" log -1 --format=%ct 2>/dev/null) || _e=
		[ -n "$_e" ] || {
			echo "build_epoch: SOURCE_DATE_EPOCH is not set and there is no git commit to take the time from: set SOURCE_DATE_EPOCH" >&2
			return 1
		}
	fi
	case $_e in
	'' | *[!0-9]*)
		echo "build_epoch: SOURCE_DATE_EPOCH=$_e isn't a number of seconds" >&2
		return 1
		;;
	esac
	[ "$_e" -ge 1577836800 ] || {
		echo "build_epoch: SOURCE_DATE_EPOCH=$_e is before 2020: a release stamped with it would read as ancient" >&2
		return 1
	}
	echo "$_e"
}
