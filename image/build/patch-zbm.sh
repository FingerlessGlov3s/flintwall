#!/bin/sh
# Puts Flintwall's name on ZFSBootMenu's screens (A-840). make-zbm.sh runs it on the pinned upstream
# tree it unpacked, before the build. It also runs alone on a copy, to check a new upstream tag before
# platform.conf moves to it:
#
#   sh image/build/patch-zbm.sh <zfsbootmenu source tree> "<build stamp>"
#
# The stamp says which Flintwall build made the menu, such as "Flintwall 1.0.0, commit 0123456789ab".
# The menu outlives an update (a release pins its hash unless it carries a new one), so the version a
# screen gives as the boot environment's is read from that boot environment at boot, not from here.
#
# Each change names one line of upstream's text, which must be there exactly once. If upstream's text
# has moved, the patch stops and says which file and text, with the lines it does have that are
# nearest, as patch-init.sh does for Alpine's init (A-82). Nothing is fuzzy.
#
# What changes (and what doesn't) is in A-840 and 08-os-platform.md's boot section.
set -eu
t=${1:?usage: patch-zbm.sh <zfsbootmenu source tree> <build stamp>}
stamp=${2:?usage: patch-zbm.sh <zfsbootmenu source tree> <build stamp>}
die() {
	echo "patch-zbm: $*" >&2
	exit 1
}
[ -f "$t/zfsbootmenu/zbm-release" ] || die "$t isn't a ZFSBootMenu source tree: no zfsbootmenu/zbm-release"
[ -f "$t/LICENSE" ] || die "$t has no LICENSE, which the menu's help carries"
# The stamp goes into a shell-sourced file and onto a serial console: printable ASCII, no quotes.
case "$stamp" in
*[!A-Za-z0-9\ .,:+_/-]*) die "the build stamp '$stamp' may only have letters, digits, spaces and .,:+_/-" ;;
esac
grep -q '^FLINTWALL_BUILD=' "$t/zfsbootmenu/zbm-release" && die "$t is already patched: unpack a fresh copy"

# swap <file under zfsbootmenu/> <upstream's text> <ours>: the one line holding upstream's text has
# that text replaced by ours, which may be several lines.
swap() {
	f=$t/zfsbootmenu/$1
	[ -f "$f" ] || die "upstream has no zfsbootmenu/$1"
	n=$(OLD=$2 awk 'index($0, ENVIRON["OLD"]) { n++ } END { print n + 0 }' "$f")
	if [ "$n" -ne 1 ]; then
		word=$(printf '%s' "$2" | tr -s ' \t' '\n\n' | awk 'length > 6' | head -n 1)
		die "zfsbootmenu/$1 has $n lines with
    $2
where 1 was expected: upstream's text has moved. Lines with '$word': $(grep -nF -- "$word" "$f" | head -n 5 | tr '\n' ';')"
	fi
	OLD=$2 NEW=$3 awk '{ i = index($0, ENVIRON["OLD"]); if (i) $0 = substr($0, 1, i - 1) ENVIRON["NEW"] substr($0, i + length(ENVIRON["OLD"])); print }' "$f" >"$f.fw"
	cat "$f.fw" >"$f"
	rm -f "$f.fw"
	first=$(printf '%s\n' "$3" | head -n 1)
	grep -qF -- "$first" "$f" || die "zfsbootmenu/$1: the new text isn't there after the swap"
	changed=$((changed + 1))
}
changed=0

# Helpers the screens below call. core.sh is sourced by every screen, behind its include guard.
core=$t/zfsbootmenu/lib/zfsbootmenu-core.sh
grep -qx 'readonly _ZFSBOOTMENU_CORE=1' "$core" || die "zfsbootmenu/lib/zfsbootmenu-core.sh has no include guard: upstream has moved"
cat >>"$core" <<'EOF'

# Flintwall (A-840), added by Flintwall's build: image/build/patch-zbm.sh.

# arg1: boot environment
# prints: "Flintwall <version>", from org.flintwall:version or else the name fw-<version>, as the
#         OS reads it; nothing for a dataset that isn't one of Flintwall's
# returns: 1 for a dataset that isn't one of Flintwall's
fw_be_name() {
  local v
  v="$( zfs get -H -o value org.flintwall:version "${1}" 2>/dev/null )"
  if [ -z "${v}" ] || [ "${v}" = "-" ]; then
    case "${1##*/}" in
      fw-?*) v="${1##*/fw-}" ;;
      *) return 1 ;;
    esac
  fi
  echo "Flintwall ${v}"
}

# arg1: boot environment, may be empty
# prints: the screen's title: the boot environment's name and version, or just "Flintwall"
fw_title() {
  fw_be_name "${1}" 2>/dev/null || echo "Flintwall"
}

# prints: the credit line, ZFSBootMenu's version and the Flintwall build that made this menu
fw_credit() {
  (
    # shellcheck disable=SC1091
    [ -f /etc/zbm-release ] && source /etc/zbm-release
    echo "ZFSBootMenu ${VERSION:-unknown}${FLINTWALL_BUILD:+ - built by ${FLINTWALL_BUILD}}"
  )
}
EOF
changed=$((changed + 1))

# The countdown: Flintwall and the version above upstream's lines, which stay as they are.
swap libexec/zfsbootmenu-init \
	'  if timed_prompt -d "${menu_timeout}" \' \
	'  if timed_prompt -d "${menu_timeout}" -m "$( fw_title "${BOOTFS}" )" -m "" \'

# Every timed prompt, the countdown among them: the credit on the screen's last line.
swap lib/zfsbootmenu-core.sh \
	'  x=$(( ( (HEIGHT - 0 ) / 2 ) - lines ))' \
	'  # Flintwall (A-840): the credit, on the last line
  local fw_c
  fw_c="$( fw_credit )"
  tput cup $(( HEIGHT - 1 )) $(( WIDTH > ${#fw_c} ? (WIDTH - ${#fw_c}) / 2 : 0 ))
  echo -n "${fw_c}"

  x=$(( ( (HEIGHT - 0 ) / 2 ) - lines ))'

# Every list screen's key help ends with the credit, centred like the keys.
swap lib/zfsbootmenu-ui.sh \
	'  echo -e "${footer//^/${pad}}"' \
	'  echo -e "${footer//^/${pad}}"
  center_string "$( fw_credit )"'

# The tab line over every list screen.
swap lib/zfsbootmenu-ui.sh \
	'header="\\033[0;37m Boot Environments - Snapshots - Kernels - Pool Status \\033[0m"' \
	'header="\\033[0;37m Flintwall - Boot Environments - Snapshots - Kernels - Pool Status \\033[0m"'
swap lib/zfsbootmenu-ui.sh \
	'header="\\033[0;37m Help \\033[0m"' \
	'header="\\033[0;37m Flintwall - Help \\033[0m"'
swap lib/zfsbootmenu-ui.sh \
	'header="\\033[0;37m Logs \\033[0m"' \
	'header="\\033[0;37m Flintwall - Logs \\033[0m"'

# The boot environment's line, over the boot environment, kernel and snapshot lists.
swap libexec/zfsbootmenu-preview \
	'selected_env_str="$( center_string "${ENV} (${_EXTRAS[*]}) - ${selected_kernel}" )"' \
	'fw_name="$( fw_be_name "${ENV}" 2>/dev/null )"
selected_env_str="$( center_string "${fw_name:+${fw_name} - }${ENV} (${_EXTRAS[*]}) - ${selected_kernel}" )"'

# The recovery shell: its banner and its prompt. Its help stays ZFSBootMenu's, which it is.
swap lib/zfsbootmenu-core.sh \
	"type '\$( colorize red \"exit\")' to return to ZFSBootMenu" \
	"type '\$( colorize red \"exit\")' to return to the Flintwall boot menu"
swap install-helpers.sh \
	"export PS1='\\[\\033[0;33m\\]zfsbootmenu\\[\\033[0m\\] \\w > '" \
	"export PS1='\\[\\033[0;33m\\]flintwall-recovery\\[\\033[0m\\] \\w > '"

# The system report keeps upstream's line, and says what built this menu after it.
swap lib/zfsbootmenu-core.sh \
	'    echo -e "${ZBM_PRETTY_NAME} ${ZBM_VERSION} with ${INITRD_VERSION} and ${UNAME}"' \
	'    echo -e "${ZBM_PRETTY_NAME} ${ZBM_VERSION} with ${INITRD_VERSION} and ${UNAME}"
    echo "The Flintwall boot menu${FLINTWALL_BUILD:+, built by ${FLINTWALL_BUILD}}"'

# What built it, beside upstream's version, which stays upstream's.
zver=$(sed -n 's/^VERSION="\(.*\)"$/\1/p' "$t/zfsbootmenu/zbm-release")
[ -n "$zver" ] || die "zfsbootmenu/zbm-release has no VERSION=\"...\" line: upstream has moved"
echo "FLINTWALL_BUILD=\"$stamp\"" >>"$t/zfsbootmenu/zbm-release"
changed=$((changed + 1))

# A help topic, beside upstream's: what this menu is, and ZFSBootMenu's licence, whole.
for d in "$t"/zfsbootmenu/help-files/*/; do
	[ -f "$d/main-screen.ansi" ] || die "$d has no main-screen.ansi: upstream's help has moved"
	{
		echo "About this boot menu"
		echo
		echo "This is the Flintwall boot menu: ZFSBootMenu $zver, built by $stamp."
		echo "Flintwall's build adds its name to these screens, its watchdog and"
		echo "pool hooks, and drivers. Everything else is ZFSBootMenu's own, and"
		echo "its help topics here are upstream's. https://zfsbootmenu.org"
		echo
		echo "ZFSBootMenu is distributed under the following licence."
		echo
		cat "$t/LICENSE"
	} >"$d/zz-about.ansi"
done
ls "$t"/zfsbootmenu/help-files/*/zz-about.ansi >/dev/null 2>&1 || die "no help-files directories to add the about topic to"
changed=$((changed + 1))

echo "patch-zbm: $changed changes made to ZFSBootMenu $zver in $t, stamped '$stamp'"
cd "$t/zfsbootmenu"
grep -n 'Flintwall\|flintwall-recovery' install-helpers.sh lib/zfsbootmenu-core.sh lib/zfsbootmenu-ui.sh \
	libexec/zfsbootmenu-init libexec/zfsbootmenu-preview zbm-release | grep -v '# ' | cut -c1-160
