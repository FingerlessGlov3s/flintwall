# iPhone pairing: design note

Decisions A-3302 to A-3310. What a test with a real iPhone found: the box already picks the iPhone's network configuration and `ipheth` binds, but the link has no carrier until the host is paired with the phone (usbmuxd running and `idevicepair pair`, the phone unlocked, one tap on Trust). After that the carrier, DHCP and IPv4 work. At every reconnect the pairing must be checked again (usbmuxd running, `idevicepair validate`), with no tap, or the phone asks again and the link is dead. Once the link is up it survives usbmuxd stopping. The record must outlive reboots.

## Built in, not an addon (A-3302)

The first plan was an addon. It was changed: a box whose only uplink is a tethered iPhone has no internet to fetch an addon with, and needs the pairing to get internet. So it is in the image. An addon would also have needed a new sandbox grant for USB devices and a seccomp allowance for the USB ioctls, a netlink socket and a C program's system calls: a lot of widening of the addon sandbox for the one addon that needs it.

## What is in the image

Alpine 3.24 has all of it, so nothing is built and nothing is pinned by hand: `usbmuxd` (1.1.1 git snapshot of 2025-02-01), `libimobiledevice-progs` (`idevicepair`, 1.4.0), and what they pull in (`libimobiledevice`, `libimobiledevice-glue`, `libplist`, `libusbmuxd`, `libusb`, `libtatsu`, which links `libcurl` and its libraries). They go in `image/packages.txt` as `name@community` (they are in Alpine's `community` repository, which the image otherwise leaves out and builds the few it needs from: an exception to the package rule, recorded in A-3302) and in `packages.lock` and `packages.manifest` like every package, so a moved version is a reviewed change. The build adds `community` as a tagged repository, so only what is asked for by tag, and what it needs, comes from it. The package's init script is removed, as BIRD's is: the core runs it. Not on the v3.23 test branch, which only exists to test an upgrade: `packages.replace` leaves them out and `helpers.absent` says so.

## What runs when (A-3303, A-3304, A-3308)

In `internal/recon/netdev`, in the link pass that already switches an iPhone's USB configuration: for a tether row's claimed link on `ipheth` with Apple's vendor id (`05ac`) and no carrier, if the phone has not been asked since it was plugged in, the plan has one op: check. The check

1. gives the `usbmux` account the phone's device node, `/dev/bus/usb/<bus>/<dev>` (from `busnum` and `devnum` in sysfs), and makes its two directories;
2. stops any usbmuxd of ours and starts a fresh one: `usbmuxd -U usbmux -p -S /run/flintwall/usbmuxd/sock -P /run/flintwall/usbmuxd/pid` (drops to `usbmux` after it starts; `-p` leaves out the preflight pairing, which would raise the phone's Trust prompt by itself);
3. runs `idevicepair validate` as `usbmux`, asking again while the daemon has not yet seen the phone;
4. keeps the answer, against the phone's port and serial.

When the link has a carrier and the daemon is up, a second op stops it: the link stays up without it, and the daemon parses what a phone sends, so it does not stay (the choice recorded in A-3303). The stop goes by the pid in the file after reading the process's command line, never by name.

A phone found not paired (or one whose owner refused Trust) is not asked again until it is plugged in anew or paired; a locked phone, an error and a phone with no carrier after a good check are asked again after 30 seconds. Nothing starts for a phone no row has, for an Android phone, or for any Apple device that is not an iPhone on `ipheth`.

## The record (A-3307)

`/var/lib/flintwall/lockdown` on the state dataset, owner `usbmux`, mode 0700, handed back to the account at each boot by the image's `state-dirs` list. `HOME` and `XDG_CONFIG_HOME` for both programs point at it, and `/var/lib/lockdown` in the image is a link to it, so whichever of those the libraries use, it is the persistent one. The `usbmux` account is made after the others (`LATE`) so no existing uid moves.

## The pairing command (A-3305)

The tether row's `pair` action. It starts a fresh usbmuxd, runs `idevicepair pair`, asks again every two seconds while the phone says it is waiting for a tap or is locked (a minute at most), then runs the check; it answers paired only if the check passes. The errors say what to do: no device matches the row, not an iPhone, the phone is locked, nobody tapped Trust in time, Trust was refused, the image has no pairing tools. The CLI shows the error.

## Status and alarm (A-3306)

Before this the status said only `no-carrier`. The row's status now has `iphone-pairing` and `iphone-message` (plain words, no ids). An enabled row whose iPhone is plugged in, has no carrier and was found not paired or refused raises the warning `iphone-not-paired:<row>`.

## Not covered

No real phone: the pair action's tap, the reconnect check, that the link comes up, that `usbmuxd` opens the phone as `usbmux` through the node it is given, which directory `idevicepair` writes to, and IPv6 are owed (A-3309).
