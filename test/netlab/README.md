# The network lab

A Flintwall box with real networks behind it, and simulated hosts on each one sending steady, low-rate traffic, so
the box's log, connections (with NAT), counters, history, dashboard and network map fill with real data to look at.
It also runs the [policy matrix](../../docs/spec/12-testing.md#policy-matrix) on IPv4 and IPv6. The spec's section
is [Network lab](../../docs/spec/12-testing.md#network-lab); the decisions are A-4700 to A-4706.

This is **v1, the small lab** (`netlab-small`): six networks. The full ~18-zone [reference
topology](../../docs/spec/12-testing.md#reference-topology) is phase 2, described at the end.

## What it is

Two VMs on the lab's Proxmox node, on a lab bridge with no uplink, VLANs 2200 to 2206:

| VM | What | Size |
|---|---|---|
| 9200, the box | The Flintwall image, installed from its ISO with an answer file. `net0` management (VLAN 2200), `net1` to `net6` the six test ports (VLANs 2201 to 2206) | 2 vCPU, 3 GB, 16 GB thin disk |
| 9201, the farm | A linked clone of the lab's Alpine template. One NIC on the lab's management network, one trunk carrying VLANs 2200 to 2206. Every simulated host is a network namespace here, with its own MAC and addresses, so the box sees separate hosts | 2 vCPU, 1 GB |

| Network | Zone, colour | IPv4 | IPv6 | Box | Addressing | Hosts |
|---|---|---|---|---|---|---|
| LAN | LAN, green | 192.0.2.0/26 | 2001:db8:10::/64 | .1, ::1 | DHCP from the box (the NAS has a static lease, .10), static IPv6 | laptop, desktop, phone, NAS |
| DMZ | DMZ, orange | 192.0.2.192/26 | 2001:db8:20::/64 | .193, ::1 | static | web server, mail server |
| PUBLIC | PUBLIC, yellow | 203.0.113.0/26 | 2001:db8:30::/64 | .1, ::1 | static, routed, no NAT | web server, DNS server |
| IOT | IOT, teal | 192.0.2.64/26 | 2001:db8:40::/64 | .65, ::1 | DHCP, static IPv6 | plug, TV, thermostat |
| CCTV | CCTV, pink | 192.0.2.128/26 | 2001:db8:50::/64 | .129, ::1 | static | two cameras, the recorder |
| WAN | WAN, red | 198.51.100.0/26 | 2001:db8:ff::/64 | .2, ::2 | static; the ISP is .1, ::1 | the ISP's router |
| the internet | (behind the ISP) | 198.51.100.128/25, 203.0.113.128/26 | 2001:db8:f0::/64 | | static | two web servers, a "cloud" server, a DNS server (dnsmasq, names under `example.net` and `example.org`), a visitor and a scanner |
| management | the box's management port | 203.0.113.240/28 | 2001:db8:fd::/64 | .242, ::2 | static | the farm itself (.241, ::1) |

The three IPv4 documentation /24s cannot hold six /24s and an internet, so the networks are /26s (A-4701). Every
address is a documentation address. The box's config is the `netlab-small` fixture,
[internal/testbox/netlabsmall](../../internal/testbox/netlabsmall/netlabsmall.go): zones with colours; host, network,
range, country (GB) and nested aliases with comments; services and service groups; rules between the zones using
them, some commented, one rejecting and logging; four policies that log their default; a masquerade on the WAN and
two IPv4 port forwards to the DMZ's web server (8080 to 80, 8443 to 443); DHCP on the LAN and IoT networks with a
static lease; the resolver for both, forwarding to the simulated internet's DNS; three users (`alice` full, `bob`
read, `carol` in the group `operators`, which may change the firewall).

## Files

| File | What |
|---|---|
| `netlab.sh` | Run on the dev machine: makes the VMs through the Proxmox API, installs and configures the box, drives the farm |
| `farm.sh` | Run on the farm by `netlab.sh`: the namespaces, the services, the traffic, the relay |
| `hosts.conf` | The simulated hosts: name, network, MAC, addresses, gateways, services |
| `profiles.conf` | The traffic: who talks to whom, how, how often |
| `matrix.conf` | The policy matrix, written by hand from the intent, with a positive control for every deny |
| `agent/` | `netlab-agent`, the one program that plays every host (Go, built for Linux by `netlab.sh push`) |
| `udhcpc.script` | The DHCP client's script for a simulated host |

## Using it

From the repo, with Git Bash, Windows OpenSSH, Go and Python:

```sh
export PVE_API_ENV=<credentials file> SSH=/c/Windows/System32/OpenSSH/ssh.exe SCP="/c/Windows/System32/OpenSSH/scp.exe -O"
# ~/.flintwall-lab/netlab.env (never in the repo): FARM_IP=<addr>/<len> FARM_GW=<gw> MGMT_TAG=<management VLAN> NAMESERVER=<resolver>
sh test/netlab/netlab.sh create         # the two VMs
sh test/netlab/netlab.sh setup          # the farm's packages and namespaces (reboots it once if apk brought a new kernel)
sh test/os/run-all.sh binaries ...      # once, for fw-platform (the admin's password hash); an image built by test/os
ISO=local:iso/<the image> sh test/netlab/netlab.sh install-box   # default ISO local:iso/flintwall-netlab.iso
sh test/netlab/netlab.sh configure      # the fixture, one commit, confirmed
sh test/netlab/netlab.sh start          # services and traffic; start 2 doubles every rate, start 0.5 halves it
sh test/netlab/netlab.sh relay          # the web interface at https://<farm>:8443/
sh test/netlab/netlab.sh status         # namespaces, leases, every traffic profile's counts, the farm's load
sh test/netlab/netlab.sh matrix         # the policy matrix, IPv4 and IPv6
sh test/netlab/netlab.sh cli '/firewall/connection print'   # the box's CLI as admin, through the farm
sh test/netlab/netlab.sh stop           # traffic and services off, namespaces kept
sh test/netlab/netlab.sh down           # everything on the farm removed, both VMs shut down
sh test/netlab/netlab.sh up             # both VMs on again, namespaces, relay and traffic
sh test/netlab/netlab.sh destroy        # both VMs and the lab's ISOs removed: nothing left
```

The passwords `netlab.sh` makes (the admin's and the three users') are in `~/.flintwall-lab/netlab-secrets.env`,
never in the repo. The users may log in from the management network, which is where the relay's connections come
from; the web interface's allowed hosts include the farm's lab address for the relay. Every step is idempotent:
`setup`, `start`, `relay` and `farm.sh up` again change nothing that is already there.

**Resource use:** the box 2 vCPU and 3 GB, the farm 2 vCPU and 1 GB; on disk the box's thin 16 GB volume (about
1.5 GB written), the farm's linked clone (a few hundred MB), and two ISOs (about 360 MB). With the default rates the
farm makes about 40 new connections a minute and a few Mbit/s at most; see the results file for measured numbers.

## The traffic

`profiles.conf`, one loop per line, with 30 % jitter: browsing (HTTP and HTTPS to the internet's web servers), DNS
through the box's resolver, a 20 MB download every 5 minutes at 256 KB/s, long-lived streams (a TV, a backup
trickle, camera streams to the recorder on the cameras' own switch), a call (UDP at 50 packets a second for 40 s),
IoT chatter (HTTPS and MQTT over TLS to a cloud server, NTP, mDNS and SSDP on the local link), pings, the DMZ and
public servers' updates, visitors from the internet to the DMZ (IPv4 by the port forwards, IPv6 directly) and the
public servers, and a scanner. Lines marked `expect=deny` are what the firewall should stop: cameras phoning home,
IoT reaching the NAS, the LAN on the DMZ's port 80, the scanner, so the log has drops as well as accepts on every
family. `netlab.sh status` counts each line's successes and failures, and how many were as expected.

Every probe gets back a line from the host that answered, `netlab token=<host> port=<port> peer=<address>`, the
address being the source the answering host saw: the box's WAN address for the LAN's IPv4 (the masquerade), the
host's own for IPv6 and the public network, and the visitor's own through a port forward.

## What it does not emulate

- **DHCPv6 and router advertisements:** the hosts' IPv6 is static; the box serves DHCPv4 only here.
- **PPPoE, L2TP, BGP and an LTE fallback:** the WAN is a static address on a simulated ISP. The ISP side of those
  belongs to phase 2 (the lab's existing PPPoE and L2TP peer is not touched by this lab).
- **WireGuard site-to-site and road-warrior tunnels, a VPN provider's egress and its API:** phase 2.
- **The real internet:** the internet is simulated. Sending the box's NAT traffic out through the lab's real
  network was left out on purpose (it would mix test traffic into a real network)
  (`M8-NETLAB-REALNET`).
- **Real devices:** the hosts are namespaces running one small program; their traffic has the shapes above, not a
  real browser's or camera's. Multicast discovery is one query at a time.
- **Wi-Fi, switches and their VLANs:** the box's six ports are six virtual NICs on six VLANs.
- **An IP database:** the GB alias stays empty (its rule matches nothing) until `/firewall/ip-database` is set up.

## Phase 2: the reference topology

The full [reference topology](../../docs/spec/12-testing.md#reference-topology) (about 18 zones, WireGuard
site-to-site and road-warrior tunnels, VPN egress, public stateless VLANs, a simulated ISP with PPPoE, L2TP and BGP,
an LTE fallback, remote sites and a fake VPN provider API) is the same design with more of everything, configured
from `internal/testbox/reftopo`'s lines:

- The box gets 16 NICs (management and the reference's 15 ports by `FLINTWALL_REFTOPO_PORTS`), added with the VM
  stopped (`M8-6-VMPORTS`); the trunk's VLANs 30 to 61 become lab VLANs on the same bridge (an untagged trunk NIC
  with `trunks=`), as nested tags do not survive a VLAN-aware bridge.
- The farm's namespaces grow to one or two hosts per zone. The internet side gains the remote site's and the road
  warriors' WireGuard namespaces (keys made by the run, the peers' public keys fed into the reference's lines), a
  VPN provider namespace on `e-vpn` that masquerades to the internet (the VPN client zone's traffic must arrive with
  its address), and a small HTTP server standing in for the provider's API.
- The ISP namespace gains BIRD for a BGP session with the box (private ASNs), and a PPPoE and L2TP server of its own
  (accel-ppp, as `test/lab/make-isp-vm.sh` uses), on a seventh port, for a WAN client with the static WAN as backup.
  An "LTE router" namespace on another port is a NAT router with DHCP, the last-resort WAN.
- The reference's policy is already a matrix in `internal/recon/fw` (`matrix-reftopo.json`); the lab's
  `matrix.conf` for it is written by hand from `docs/spec/12-testing.md`'s intent, as here.
