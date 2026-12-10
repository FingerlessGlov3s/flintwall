# Alpine branches

The image is built from one Alpine branch, `ALPINE_BRANCH` in [platform.conf](../platform.conf), with the lockfile, package manifest and size budget in `image/` itself. Another branch can be built from the same commit with `BUILD_BRANCH=<branch>`, from its own `packages.lock`, `packages.manifest` and `budget.conf` in a directory here named for it, and a `packages.replace` for packages it names differently (A-603). The build stops on a branch with no directory, and nothing falls back to the default branch's files.

That's how M10's exit crossing is built: v3.23 and v3.24 from one Flintwall commit (A-348). When the default moves to a new branch, its files move up into `image/` and the old branch's come here, for as long as boxes on it are supported.

| Branch | Support ends | Files |
|---|---|---|
| v3.24 | 2028-06-01 | `image/` (the default) |
| v3.23 | 2027-11-01 | [v3.23/](v3.23/), its `packages.replace` (v3.23 has one `chrony`, with NTS built in, where v3.24 has `chrony-nts`), its lockfile and manifest made on the builder with `UPDATE_MANIFEST=1`, and `helpers.absent`: it leaves out BIRD and keepalived, our v3.24 builds, which the helper check then warns about rather than fails on (A-1699) |

[support.conf](support.conf) has the dates, which a release's manifest carries as `alpine-eol`, so a box can raise its alarm as its branch's support ends. They're from Alpine's releases page, read 2026-11-06.
