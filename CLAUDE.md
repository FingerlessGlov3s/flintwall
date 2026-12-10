# Flintwall

Open source firewall appliance: Alpine Linux, ZFS, Go. In development. The image (M1), core engine (M2), interfaces (M3), routing (M4), firewall (M5), users and the CLI (M6), WAN (M7, mostly), the web UI (M8, confirmation owed), addons (M9), updates (M10), dynamic routing (M11), high availability (M12) and containers (M13) are built. Hardening (M14) is not started. See [Progress](docs/spec/13-roadmap.md#progress). Start at [docs/spec/00-overview.md](docs/spec/00-overview.md). Decisions are in [docs/spec/14-decisions.md](docs/spec/14-decisions.md). [AGENTS.md](AGENTS.md) is the short version of these rules for any coding agent.

## Rules

- **This repo is public.** Nothing from a real network goes in: no real addresses, hostnames, keys, credentials or personal details. Use documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and private ASNs.
- **Keep the catalogue true.** A setting in [docs/spec/settings/](docs/spec/settings/README.md) is implemented or listed as omitted with a reason. Expose everything the backend can do: a missing setting, like a tunnel with no MTU, is a bug. Before a milestone builds an area, audit it against the backend's own documentation and mature platforms, and ask the owner about what's missing (A-114).
- **Keep the principles.** Fail closed, nothing silent, show the kernel's truth, don't disturb what didn't change.
- **Tests must be able to fail.** Expected results come from an independent policy, and each deny test has a positive control. See [docs/spec/12-testing.md](docs/spec/12-testing.md).
- **Test IPv6 as well as IPv4.** Different kernel code runs, and things that work on IPv4 can fail or leak on IPv6. A result that only covered IPv4 says so. See [IPv6 edge cases](docs/spec/12-testing.md#ipv6-edge-cases).
- **Write results down when they happen.** Decisions go in [14-decisions.md](docs/spec/14-decisions.md), spike results in [test/spikes/README.md](test/spikes/README.md), and milestone state in [Progress](docs/spec/13-roadmap.md#progress). Nothing important should exist only in a conversation.

## Where things are

| What | Where |
|---|---|
| Progress, and what still needs real hardware | [13-roadmap.md](docs/spec/13-roadmap.md#progress) |
| Design notes behind the larger features | [docs/design/](docs/design/) |
| How to work on Flintwall | [docs/ways-of-working.md](docs/ways-of-working.md) |
| Every setting | [docs/spec/settings/](docs/spec/settings/README.md) |
| Spikes and their results | [test/spikes/](test/spikes/README.md) |
| Go code, module `flintwall.org/flintwall` | [internal/](internal/) |
