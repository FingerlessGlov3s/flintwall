#!/bin/sh
# Where the Alpine branch the image is built on stands in Alpine's own release calendar. Read-only; needs
# curl and python3 (both on a hosted runner).
#
#   sh scripts/alpine-lifecycle.sh
#
# Prints one line per finding, each starting with its level:
#   FAIL  the branch, or one of its repositories, is past its end of support (exit status 1)
#   WARN  end of support is within WARN_DAYS (90), or a newer stable branch exists (exit status 0)
#   OK / INFO  nothing to do
# Exit status 2 means the calendar couldn't be read: that is never a pass.
#
# The pinned branch is ALPINE_BRANCH in image/platform.conf. The calendar is https://alpinelinux.org/releases.json:
# release_branches[] each have rel_branch ("v3.24" or "edge"), eol_date for the branch, and repos[], of which a
# repository may carry its own, earlier eol_date (community ends before main).
#
# To prove the alerts fire (a positive control), override the inputs:
#   ALPINE_BRANCH=v3.21 sh scripts/alpine-lifecycle.sh               an old branch: past end of support
#   ALPINE_TODAY=2028-04-15 sh scripts/alpine-lifecycle.sh           the date the check treats as today
#   ALPINE_RELEASES_JSON=file.json sh scripts/alpine-lifecycle.sh    read the calendar from a file
#   WARN_DAYS=90 sets the warning window.
set -eu
REPO=$(git -C "$(dirname "$0")" rev-parse --show-toplevel) || exit 1
BRANCH=${ALPINE_BRANCH:-$(sed -n 's/^ALPINE_BRANCH=//p' "$REPO/image/platform.conf" | head -1)}
[ -n "$BRANCH" ] || { echo "FAIL could not read ALPINE_BRANCH from image/platform.conf" >&2; exit 2; }

PYTHON=
for p in python3 python; do "$p" -c "import sys" >/dev/null 2>&1 && { PYTHON=$p; break; }; done
[ -n "$PYTHON" ] || { echo "FAIL python3 is not installed" >&2; exit 2; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
if [ -n "${ALPINE_RELEASES_JSON:-}" ]; then
	cp "$ALPINE_RELEASES_JSON" "$TMP/releases.json" || exit 2
else
	curl -fsSL --retry 3 -m 60 https://alpinelinux.org/releases.json -o "$TMP/releases.json" ||
		{ echo "FAIL could not fetch https://alpinelinux.org/releases.json" >&2; exit 2; }
fi

# The image takes packages from main only. The exceptions, asked for as name@community in image/packages.txt,
# are the phone-tethering stack; the community repository's end of support only warns, naming them.
COMMUNITY=$(sed -n 's/^\([^#[:space:]]*\)@community.*/\1/p' "$REPO/image/packages.txt" | tr '\n' ' ')
COMMUNITY=$COMMUNITY BRANCH=$BRANCH TODAY=${ALPINE_TODAY:-} WARN_DAYS=${WARN_DAYS:-90} "$PYTHON" -I - "$TMP/releases.json" <<'PY'
import datetime, json, os, re, sys

branch = os.environ["BRANCH"]
warn_days = int(os.environ["WARN_DAYS"])
today = datetime.date.fromisoformat(os.environ["TODAY"]) if os.environ["TODAY"] else datetime.date.today()
try:
    cal = json.load(open(sys.argv[1]))
    branches = {b["rel_branch"]: b for b in cal["release_branches"]}
    latest = cal["latest_stable"]
except (OSError, ValueError, KeyError, TypeError) as e:
    print(f"FAIL the release calendar is not the shape this check expects: {e!r}")
    sys.exit(2)

def vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))

status = 0
print(f"INFO pinned branch {branch}, today {today}, latest stable {latest}")
b = branches.get(branch)
if b is None:
    print(f"FAIL {branch} is not in Alpine's release calendar")
    sys.exit(1)

# The branch's own end of support, then each repository's, when it has one.
ends = []
if "eol_date" in b:
    ends.append((f"{branch}", b["eol_date"]))
for r in b.get("repos", []):
    if "eol_date" in r:
        ends.append((f"{branch} {r['name']} repository", r["eol_date"]))
if not ends:
    print(f"FAIL no end-of-support date for {branch} in the calendar")
    sys.exit(2)
for what, d in ends:
    eol = datetime.date.fromisoformat(d)
    days = (eol - today).days
    community = what.endswith(" community repository")
    if days < 0 and community:
        took = os.environ.get("COMMUNITY", "").split()
        if took:
            print(f"WARN {what}: support ended {d} ({-days} days ago); the image's community exceptions: {' '.join(took)}")
        else:
            print(f"OK   {what}: support ended {d}, and the image takes nothing from it")
    elif days < 0:
        print(f"FAIL {what}: support ended {d} ({-days} days ago)")
        status = 1
    elif days <= warn_days:
        print(f"WARN {what}: support ends {d}, in {days} days")
    else:
        print(f"OK   {what}: support ends {d}, in {days} days")

# A newer stable branch: the plan is to follow a new release within about 8 weeks (D-18).
stable = [n for n in branches if re.fullmatch(r"v\d+\.\d+", n)]
newer = sorted((n for n in stable if vkey(n) > vkey(branch)), key=vkey)
if newer:
    print(f"WARN newer stable branch available: {', '.join(newer)} (latest stable {latest}); pinned {branch}")
else:
    print(f"OK   {branch} is the newest stable branch")
sys.exit(status)
PY
