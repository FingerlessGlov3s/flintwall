# Functions for the scripts the overlay ships. Sourced by build-rootfs.sh.
#
# A script is a file that starts with "#!" under etc/init.d or usr/libexec/flintwall. The build makes every
# one executable and parses every one, rather than a list of names that a new script is left off: git keeps
# these files at mode 644, and a build from a Linux checkout, unlike one staged on a PC that marks every
# "#!" file executable, would otherwise ship a script that cannot be run.

# fw_scripts <root>: the scripts under it, one path a line.
fw_scripts() {
	find "$1/etc/init.d" "$1/usr/libexec/flintwall" -type f 2>/dev/null | sort | while read -r f; do
		head -c 2 "$f" | grep -q '#!' && printf '%s\n' "$f"
	done
}

# fw_mark_scripts <root>: makes each of them executable.
fw_mark_scripts() {
	fw_scripts "$1" | while read -r f; do
		chmod +x "$f"
	done
}

# fw_parse_scripts <root> [shell]: fails, naming the first, if one does not parse as a shell script. A stray
# carriage return or a missing "fi" boots as "started" nowhere and says nothing. A script whose
# interpreter is not a shell (a "#!" line naming another) is not parsed.
fw_parse_scripts() {
	sh_=${2:-sh}
	fw_scripts "$1" | while read -r f; do
		case "$(head -n 1 "$f")" in
		*sh | *sh\ * | *openrc-run*) ;;
		*) continue ;;
		esac
		"$sh_" -n "$f" 2>/dev/null || { echo "$f"; exit 1; }
	done
}
