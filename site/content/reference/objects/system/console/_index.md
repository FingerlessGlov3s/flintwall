---
title: "Console"
description: "The local consoles, serial and display, both at once: a login and kernel messages when the network is gone."
object: "/system/console"
generated: true
---

Path: `/system/console`

The local consoles, serial and display, both at once: a login and kernel messages when the network is gone.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `kernel-messages` | one of emerg, alert, crit, err, warn, notice, info | `err` | live | The least severe kernel message shown on the console (kernel.printk), so it stays usable. Everything still reaches the kernel's log and logd. |
| `primary` | one of serial, display | `serial` | restart | Where the boot menu and the kernel's own messages go. Serial when it's enabled, otherwise the display. A USB serial port shows neither the boot menu nor the earliest kernel messages, so the display is where the menu is then. Applies at the next reboot. |
| `idle-timeout` | duration, 1m to 1d, or one of unlimited | `15m` | live | Logs out an idle console session. The CLI uses the shorter of this and the user's inactivity-timeout, counting input only. |
| `display` | yes or no | `true` | restart | A login on the HDMI or VGA display, with a USB or PS/2 keyboard. Applies at the next reboot. |

### Serial {#group-serial}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `serial` | yes or no | `true` | restart | A login on the serial port, and the kernel's and the boot menu's messages there (a USB port has the login only). The command line the next boot reads is changed at once, and the console follows at the next reboot. |
| `serial-port` | text, up to 32 characters |  | restart | Such as ttyS0, ttyS1, ttyUSB0 or ttyACM0, which ports-found lists. Empty keeps the serial console the kernel's command line has, which the install chose: the first built-in port found, else the first USB one, else ttyS0. A port found later does not move it, and a USB device plugged in later never becomes the console. A name the box does not have is warned at commit, and kept off the boot menu's line. Only the login is on a USB port (ttyUSB, ttyACM): the boot menu has no USB serial driver and the kernel has no console there, so both are on the display. Applies at the next reboot. |
| `serial-speed` | one of 9600, 19200, 38400, 57600, 115200 | `115200` | restart | The serial login's speed in baud. The terminal on the other end must match. Applies at the next reboot. |
| `serial-data-bits` | one of 7, 8 | `8` | restart | Data bits per character on the serial port: 7 or 8. Applies at the next reboot. |
| `serial-parity` | one of none, even, odd | `none` | restart | Parity on the serial port: none, even or odd. Applies at the next reboot. |
| `serial-stop-bits` | one of 1, 2 | `1` | restart | Stop bits on the serial login: 1 or 2. The kernel's own messages and the boot menu always use 1, which a terminal set to 1 or 2 both read. Applies at the next reboot. |
| `serial-flow-control` | one of none, hardware | `none` | restart | none, or hardware for RTS/CTS flow control (getty -h). Applies at the next reboot. |
| `serial-terminal` | one of vt100, vt102, xterm | `vt100` | live | The terminal type the serial login assumes, as TERM. Match the program on the other end. |
| `serial-color` | yes or no | `false` | live | Colour on the serial console's boot steps and login screen, as on the display. Off is plain text, for a terminal or program that would show the codes. |

### Boot {#group-boot}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `boot-menu` | yes or no | `true` | restart | Show the boot menu on the primary console, to pick what boots. no boots the default at once, with no way to pick another from the console. Applies at the next reboot. |
| `boot-menu-timeout` | int, -1 to 600 s | `5` | restart | Seconds the boot menu waits before the default boots, 0 to 600. 0 boots at once. -1 waits for a key for ever, so the box does not boot until someone is at the console. Applies at the next reboot. |

### Keys {#group-keys}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ctrl-alt-del` | one of reboot, ignore | `reboot` | live | What Ctrl-Alt-Del on the display keyboard does: reboot the box, or ignore it. |
| `sysrq` | one of no, safe, all | `safe` | live | Magic SysRq, from a serial BREAK or Alt-SysRq: safe is sync, remount read-only and reboot, kernel.sysrq 176. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `ports-found` | list of text, up to 128 characters | Serial ports, with driver and type, from /sys/class/tty. |
| `active-kernel-consoles` | list of text, up to 128 characters | From /proc/consoles: what's in use, which may differ from config until a reboot. |
| `sessions` | list of text, up to 128 characters | Who's logged in on a console. |
| `next-boot-consoles` | text, up to 256 characters | The consoles the kernel's command line holds for the next boot, in order, as it reads them, the last being primary. Read back from the boot partitions' own copy, not from this config. |
| `next-boot-stop-bits` | text, up to 8 characters | The stop bits the serial login uses at the next boot, 1 or 2, from the command line. |
| `next-boot-menu` | list of text, up to 256 characters | What each boot menu file holds for the next boot, per disk: whether it is shown, how long it waits, and its consoles. They should all say the same. |
| `reboot-pending` | text, up to 8 characters | yes when the next boot's consoles differ from the ones this boot started with, so a console setting is waiting for a reboot; no when they match. Empty when this daemon can't read the command line. |
| `boot-state` | text, up to 4096 characters | A problem reading the command line or a boot menu, or a disk of the pool this machine doesn't have. Empty when everything was read. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/console` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/console` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/console` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/console/status` | Read the live status. |

### Changing a row

`PATCH /rest/system/console` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

