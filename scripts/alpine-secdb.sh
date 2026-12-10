#!/bin/sh
# Packages in the lockfile that Alpine's security database says have a fixed version newer than the one the
# image pins. Read-only; needs curl and python3.
#
#   sh scripts/alpine-secdb.sh               each locked package with a newer fix, and its CVE ids
#   ALPINE_BRANCH=v3.23 sh scripts/alpine-secdb.sh   another branch (its lockfile is image/branches/<branch>/packages.lock)
#   ALPINE_LOCK=file sh scripts/alpine-secdb.sh      another lockfile: with a deliberately old package it is the positive control
#
# Source: https://secdb.alpinelinux.org/<branch>/{main,community}.json, packages[].pkg.{name,secfixes}, where
# secfixes maps a fixed version to its CVE ids. Version order here is a close approximation of apk's (numbers
# and letters compared piece by piece, then the -rN), good enough to raise a flag; a human reads the finding.
# Exit status 0 is "ran" (findings are printed as FIX lines); 2 is "could not read the database".
set -eu
REPO=$(git -C "$(dirname "$0")" rev-parse --show-toplevel) || exit 1
DEFAULT=$(sed -n 's/^ALPINE_BRANCH=//p' "$REPO/image/platform.conf" | head -1)
BRANCH=${ALPINE_BRANCH:-$DEFAULT}
if [ "$BRANCH" = "$DEFAULT" ]; then LOCK=$REPO/image/packages.lock; else LOCK=$REPO/image/branches/$BRANCH/packages.lock; fi
LOCK=${ALPINE_LOCK:-$LOCK}
[ -f "$LOCK" ] || { echo "FAIL no lockfile for $BRANCH" >&2; exit 2; }
PYTHON=
for p in python3 python; do "$p" -c "import sys" >/dev/null 2>&1 && { PYTHON=$p; break; }; done
[ -n "$PYTHON" ] || { echo "FAIL python3 is not installed" >&2; exit 2; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for repo in main community; do
	curl -fsSL --retry 3 -m 120 "https://secdb.alpinelinux.org/$BRANCH/$repo.json" -o "$TMP/$repo.json" ||
		{ echo "FAIL could not fetch secdb for $BRANCH/$repo" >&2; exit 2; }
done
"$PYTHON" -I - "$LOCK" "$TMP/main.json" "$TMP/community.json" <<'PY'
import json, re, sys

lock = [l.strip() for l in open(sys.argv[1]) if l.strip()]
fixes = {}
for path in sys.argv[2:]:
    for e in json.load(open(path))["packages"]:
        p = e["pkg"]
        fixes.setdefault(p["name"], {}).update(p.get("secfixes") or {})

def key(v):
    ver, _, rel = v.partition("-r")
    toks = re.findall(r"\d+|[A-Za-z]+", ver)
    return ([(0, int(t), "") if t.isdigit() else (1, 0, t) for t in toks], int(rel) if rel.isdigit() else 0)

n = 0
for l in lock:
    m = re.fullmatch(r"(.+?)-(\d[^-]*-r\d+)", l)
    if not m:
        print(f"INFO cannot split {l!r} into name and version")
        continue
    name, have = m.groups()
    for fixed, cves in sorted((fixes.get(name) or {}).items(), key=lambda kv: key(kv[0])):
        if fixed == "0" or key(fixed) <= key(have):
            continue
        n += 1
        print(f"FIX  {name} {have} -> fixed in {fixed}: {' '.join(cves)}")
print(f"INFO {n} fix(es) newer than the lockfile, {len(lock)} packages checked")
PY
