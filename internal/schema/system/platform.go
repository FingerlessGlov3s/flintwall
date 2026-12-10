package system

import (
	"fmt"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Paths of the platform objects M6 builds.
const (
	NotePath        = "/system/note"
	ResourcePath    = "/system/resource"
	RebootPath      = "/system/reboot"
	ConsolePath     = "/system/console"
	PreferencesPath = "/system/user/preferences"
	UIStatePath     = "/system/user/ui-state"
	SettingsPath    = "/system/settings"
)

var text4k = schema.Text(4096)

// settingsDuration is a duration the engine range-checks itself (E-SETTINGS-2), so the refusal names the
// setting and its range.
var settingsGrace = sample(schema.Matching(16, `^[0-9]+(ms|s|m|h|d|w)$`, "must be a duration such as 30s, 10m or 7d"), "30s")

var settingsRetention = sample(schema.Matching(16, `^[0-9]+(ms|s|m|h|d|w)$`, "must be a duration such as 30s, 10m or 7d"), "7d")

// settingsHistory is history-retention: a number of commits, or a duration.
var settingsHistory = sample(schema.Matching(16, `^[0-9]+(ms|s|m|h|d|w)?$`, "must be a number of commits such as 2000, or a duration such as 90d"), "2000")

// Note is /system/note: text around login (platform.md).
var Note = schema.Object{
	Path: NotePath, Title: "Note", Kind: schema.Singleton,
	Help: "Text shown around login: a banner before it, on SSH and the console, and a note after it, in the CLI's login summary.",
	Fields: []schema.Field{
		{Name: "login-banner", Type: text4k, Impact: live, Group: general,
			Help: "Shown before login, such as a legal notice: sshd's Banner, and the console's login prompt."},
		{Name: "note", Type: text4k, Impact: live, Group: general,
			Help: "An operator's note, shown after login in the CLI's summary."},
		{Name: "show-at-login", Type: schema.Bool, Default: true, Impact: live, Group: general,
			Help: "Show the note after login."},
	},
}

// Resource is /system/resource: what the box is and how it's doing, status only.
var Resource = schema.Object{
	Path: ResourcePath, Title: "Resources", Kind: schema.Singleton,
	Help: "What the box is and how it's doing, in one place. The login summary and the CLI's rescue set read it.",
	Status: []schema.StatusField{
		{Name: "uptime", Type: schema.Timespan("s"), Help: "How long the box has been running since its last boot."},
		{Name: "version", Type: schema.String(64), Help: "The image's version."},
		{Name: "kernel", Type: schema.String(128), Help: "The running kernel's release."},
		{Name: "cpu-count", Type: schema.Gauge("count"), Help: "How many processors (threads) the kernel runs on."},
		{Name: "cpu-usage", Type: schema.Gauge("percent").Places(1), Help: "How busy the processors were, all of them together, over the time since the last reading (at least a second; the first reading covers the time since boot). Time waiting for disk is not counted as busy."},
		{Name: "cpu-core-usage", Type: schema.List(schema.Gauge("percent").Places(1), 0), Help: "The same for each processor, in the kernel's order, so the first is processor 0."},
		{Name: "cpu-load", Type: schema.String(64), Help: "The 1, 5 and 15 minute load averages, from /proc/loadavg."},
		{Name: "memory-total", Type: schema.Gauge("bytes"), Help: "The box's memory the kernel can use."},
		{Name: "memory-free", Type: schema.Gauge("bytes"), Help: "Memory available to start programs without swapping (MemAvailable), which counts reclaimable cache as free."},
		{Name: "storage", Type: schema.List(schema.String(256), 0), Help: "Each pool's size, free space and health, from /system/disk."},
		{Name: "temperatures", Type: schema.List(schema.String(128), 0), Help: "Each temperature sensor the kernel has, in degrees Celsius."},
		{Name: "core-state", Type: schema.String(4096), Help: "A problem the core found reading the kernel's state for this page. Left out when everything read."},
	},
}

// Reboot is /system/reboot: actions only.
var Reboot = schema.Object{
	Path: RebootPath, Title: "Reboot", Kind: schema.Singleton,
	Help: "Reboots or shuts the box down. Needs the reboot permission. While a commit waits for /confirm it's refused unless force, as either reverts that commit.",
	Actions: []schema.Action{
		{Name: "reboot", Needs: "reboot", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Reboots. The CLI asks first on a terminal.", Args: []schema.Field{
			{Name: "force", Type: schema.Bool, Default: false, Help: "Even with a commit waiting for /confirm, which the reboot then reverts."},
		}},
		{Name: "shutdown", Needs: "reboot", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Powers off, with the same checks.", Args: []schema.Field{
			{Name: "force", Type: schema.Bool, Default: false, Help: "Even with a commit waiting for /confirm, which the next boot then reverts."},
		}},
	},
}

// Console is /system/console: the serial and display consoles (platform.md).
var Console = schema.Object{
	Path: ConsolePath, Title: "Console", Kind: schema.Singleton,
	Help: "The local consoles, serial and display, both at once: a login and kernel messages when the network is gone.",
	Fields: []schema.Field{
		{Name: "kernel-messages", Type: schema.Enum("emerg", "alert", "crit", "err", "warn", "notice", "info"), Default: "err", Impact: live, Group: general,
			Help: "The least severe kernel message shown on the console (kernel.printk), so it stays usable. Everything still reaches the kernel's log and logd."},
		{Name: "serial", Type: schema.Bool, Default: true, Impact: schema.Restart, Group: "Serial", Help: "A login on the serial port, and the kernel's and the boot menu's messages there (a USB port has the login only). The command line the next boot reads is changed at once, and the console follows at the next reboot."},
		{Name: "serial-port", Type: sample(schema.Matching(32, `^tty[A-Za-z]+[0-9]+$`, "must be a serial device, such as ttyS0, ttyUSB0 or ttyACM0 (tty1 and the like are the display)"), "ttyS0"), Impact: schema.Restart, Group: "Serial",
			Help: "Such as ttyS0, ttyS1, ttyUSB0 or ttyACM0, which ports-found lists. Empty keeps the serial console the kernel's command line has, which the install chose: the first built-in port found, else the first USB one, else ttyS0. A port found later does not move it, and a USB device plugged in later never becomes the console. A name the box does not have is warned at commit, and kept off the boot menu's line. Only the login is on a USB port (ttyUSB, ttyACM): the boot menu has no USB serial driver and the kernel has no console there, so both are on the display. Applies at the next reboot."},
		{Name: "serial-speed", Type: schema.Enum("9600", "19200", "38400", "57600", "115200"), Default: "115200", Impact: schema.Restart, Group: "Serial", Help: "The serial login's speed in baud. The terminal on the other end must match. Applies at the next reboot."},
		{Name: "serial-data-bits", Type: schema.Enum("7", "8"), Default: "8", Impact: schema.Restart, Group: "Serial", Help: "Data bits per character on the serial port: 7 or 8. Applies at the next reboot."},
		{Name: "serial-parity", Type: schema.Enum("none", "even", "odd"), Default: "none", Impact: schema.Restart, Group: "Serial", Help: "Parity on the serial port: none, even or odd. Applies at the next reboot."},
		{Name: "serial-stop-bits", Type: schema.Enum("1", "2"), Default: "1", Impact: schema.Restart, Group: "Serial", Help: "Stop bits on the serial login: 1 or 2. The kernel's own messages and the boot menu always use 1, which a terminal set to 1 or 2 both read. Applies at the next reboot."},
		{Name: "serial-flow-control", Type: schema.Enum("none", "hardware"), Default: "none", Impact: schema.Restart, Group: "Serial", Help: "none, or hardware for RTS/CTS flow control (getty -h). Applies at the next reboot."},
		{Name: "serial-terminal", Type: schema.Enum("vt100", "vt102", "xterm"), Default: "vt100", Impact: live, Group: "Serial", Help: "The terminal type the serial login assumes, as TERM. Match the program on the other end."},
		{Name: "serial-color", Type: schema.Bool, Default: false, Impact: live, Group: "Serial",
			Help: "Colour on the serial console's boot steps and login screen, as on the display. Off is plain text, for a terminal or program that would show the codes."},
		{Name: "display", Type: schema.Bool, Default: true, Impact: schema.Restart, Group: "Display", Help: "A login on the HDMI or VGA display, with a USB or PS/2 keyboard. Applies at the next reboot."},
		{Name: "primary", Type: schema.Enum("serial", "display"), Default: "serial", Impact: schema.Restart, Group: general,
			Help: "Where the boot menu and the kernel's own messages go. Serial when it's enabled, otherwise the display. A USB serial port shows neither the boot menu nor the earliest kernel messages, so the display is where the menu is then. Applies at the next reboot."},
		{Name: "boot-menu", Type: schema.Bool, Default: true, Impact: schema.Restart, Group: "Boot", Help: "Show the boot menu on the primary console, to pick what boots. no boots the default at once, with no way to pick another from the console. Applies at the next reboot."},
		{Name: "boot-menu-timeout", Type: schema.Int(-1, 600).In("s"), Default: 5, Impact: schema.Restart, Group: "Boot", Help: "Seconds the boot menu waits before the default boots, 0 to 600. 0 boots at once. -1 waits for a key for ever, so the box does not boot until someone is at the console. Applies at the next reboot."},
		{Name: "idle-timeout", Type: schema.Or(schema.Duration(time.Minute, 24*time.Hour), "unlimited"), Default: "15m", Impact: live, Group: general,
			Help: "Logs out an idle console session. The CLI uses the shorter of this and the user's inactivity-timeout, counting input only."},
		{Name: "ctrl-alt-del", Type: schema.Enum("reboot", "ignore"), Default: "reboot", Impact: live, Group: "Keys", Help: "What Ctrl-Alt-Del on the display keyboard does: reboot the box, or ignore it."},
		{Name: "sysrq", Type: schema.Enum("no", "safe", "all"), Default: "safe", Impact: live, Group: "Keys",
			Help: "Magic SysRq, from a serial BREAK or Alt-SysRq: safe is sync, remount read-only and reboot, kernel.sysrq 176."},
	},
	Status: []schema.StatusField{
		{Name: "ports-found", Type: schema.List(schema.String(128), 0), Help: "Serial ports, with driver and type, from /sys/class/tty."},
		{Name: "active-kernel-consoles", Type: schema.List(schema.String(128), 0), Help: "From /proc/consoles: what's in use, which may differ from config until a reboot."},
		{Name: "sessions", Type: schema.List(schema.String(128), 0), Help: "Who's logged in on a console."},
		{Name: "next-boot-consoles", Type: schema.String(256), Help: "The consoles the kernel's command line holds for the next boot, in order, as it reads them, the last being primary. Read back from the boot partitions' own copy, not from this config."},
		{Name: "next-boot-stop-bits", Type: schema.String(8), Help: "The stop bits the serial login uses at the next boot, 1 or 2, from the command line."},
		{Name: "next-boot-menu", Type: schema.List(schema.String(256), 0), Help: "What each boot menu file holds for the next boot, per disk: whether it is shown, how long it waits, and its consoles. They should all say the same."},
		{Name: "reboot-pending", Type: schema.String(8), Help: "yes when the next boot's consoles differ from the ones this boot started with, so a console setting is waiting for a reboot; no when they match. Empty when this daemon can't read the command line."},
		{Name: "boot-state", Type: schema.String(4096), Help: "A problem reading the command line or a boot menu, or a disk of the pool this machine doesn't have. Empty when everything was read."},
	},
	Validate: func(c *schema.RowCheck) {
		if !c.Get("serial").Bool() && !c.Get("display").Bool() {
			c.Warn("W-CONSOLE-1", "serial", "no-console", "with serial and display both off, the box has no local console, so a network mistake has no way back but a boot USB")
		}
		if !c.Get("boot-menu").Bool() {
			c.Warn("W-CONSOLE-2", "boot-menu", "no-menu", "with the boot menu off, the default boot environment boots at once and no other can be picked from the console, so a bad boot can't be rolled back there, only from the firmware's boot menu or a boot USB")
		}
		// A primary of display with the display off falls to serial, which says so. The default, serial,
		// with serial off is not a mistake, and not told apart from a written one: the display is the
		// primary then.
		if p := c.Row.Get("primary"); !p.IsZero() && p.Str() == "display" && !c.Get("display").Bool() && c.Get("serial").Bool() {
			c.Warn("W-CONSOLE-3", "primary", "primary-off", "primary is display, but the display is off, so the boot menu and the kernel's own messages go to serial")
		}
		// The boot menu is its own kernel with no USB serial driver, and the box's kernel has no console on a USB
		// serial port either: only the login is there. The menu's line leaves a USB port out, so the menu is on the
		// display (the reference box, 2026-11-27: a USB port last on the menu's line stopped it starting).
		port := c.Get("serial-port").Str()
		if (strings.HasPrefix(port, "ttyUSB") || strings.HasPrefix(port, "ttyACM")) && c.Get("serial").Bool() &&
			!(c.Get("display").Bool() && c.Get("primary").Str() == "display") {
			if !c.Get("display").Bool() && c.Get("boot-menu").Bool() && c.Get("boot-menu-timeout").Int() < 0 {
				c.Warn("W-CONSOLE-5", "boot-menu-timeout", "menu-unseen", "the boot menu waits for a key for ever and the serial port is a USB one, which the boot menu cannot use, so the menu is on the display (a monitor and a keyboard on it, even with the display setting off) and the box never boots unattended: give the menu a timeout")
			} else {
				c.Warn("W-CONSOLE-4", "serial-port", "usb-menu", "only the login is on a USB serial port: the boot menu is on the display and takes a key from a keyboard there, whether or not the display setting is on, and the kernel's messages are on the display if it is on and nowhere if it is off")
			}
		}
	},
}

// Settings is /system/settings: box-wide settings with no better home (platform.md). Only smt is
// built. The catalogue's other rows wait for M10 (A-469).
var Settings = schema.Object{
	Path: SettingsPath, Title: "System settings", Kind: schema.Singleton,
	Help: "Box-wide settings that have no better home.",
	Fields: []schema.Field{
		{Name: "smt", Type: schema.Bool, Default: true, Impact: schema.Restart, Group: "CPU",
			Help: "Simultaneous multithreading: two threads on each core. no puts nosmt on the kernel's command line, from the next boot, " +
				"so code on one thread can't read what its sibling leaves in the core's shared buffers, at the cost of half the threads. " +
				"yes keeps every thread, and the kernel warns at each boot about MDS, MMIO Stale Data and VMSCAPE."},
		{Name: "module-lock", Type: schema.Bool, Default: true, Impact: schema.Restart, Group: "Kernel",
			Help: "yes seals kernel module loading once the box is up (kernel.modules_disabled), so code can't be loaded into a running kernel. Turning it off, and turning it on again, take a reboot. It is set after the watchdog driver has loaded."},
		{Name: "preload-modules", Type: schema.Enum("in-use", "all"), Default: "in-use", Impact: schema.Restart, Group: "Kernel",
			Help: "Modules loaded before the lock. in-use is the core set and the modules the running config needs. all is every module the image allows, so a first GRE or VXLAN tunnel needs no reboot, in exchange for code loaded whether it is used or not."},
		{Name: "safe-mode-grace", Type: settingsGrace, Default: "30s", Impact: live, Group: "Sessions",
			Help: "How long a lost session has before safe mode reverts what it changed, 10s to 10m. Read at each commit."},
		{Name: "candidate-retention", Type: settingsRetention, Default: "7d", Impact: live, Group: "History",
			Help: "How long a candidate nobody has touched is kept, 1h to 365d."},
		{Name: "history-retention", Type: settingsHistory, Default: "2000", Impact: live, Group: "History",
			Help: "How much commit history is kept: a number of commits (100 to 1000000), or a duration (1d to 3650d, such as 90d). Commits a safe-mode checkpoint, a confirmation or a candidate still needs are kept past it."},
	},
	Status: []schema.StatusField{
		{Name: "smt-active", Type: schema.Bool, Help: "Whether sibling threads run now, from /sys/devices/system/cpu/smt/active. Left out when the kernel doesn't say."},
		{Name: "smt-control", Type: schema.String(32), Help: "The kernel's own word, from /sys/devices/system/cpu/smt/control: on, off, forceoff, notsupported or notimplemented. Empty when the kernel doesn't say."},
		{Name: "smt-next-boot", Type: schema.String(8), Help: "on or off: what the kernel's command line holds for the next boot, from fw-platform. Empty when this daemon has no fw-platform."},
		{Name: "module-lock-active", Type: schema.Bool, Help: "Whether the kernel is sealed now, from /proc/sys/kernel/modules_disabled. Left out when the kernel doesn't say."},
		{Name: "module-lock-next-boot", Type: schema.Bool, Help: "Whether the next boot will seal the kernel, from the box's boot file, so a change waiting for a reboot shows beside module-lock-active. Left out when this daemon keeps no boot file."},
		{Name: "preload-next-boot", Type: schema.String(16), Help: "in-use or all: what the next boot will load before the lock, from the same file."},
	},
}

// Preferences is /system/user/preferences: one user's own, outside the commit model.
var Preferences = schema.Object{
	Path: PreferencesPath, Title: "Preferences", Kind: schema.Singleton, Personal: true,
	Help: "Your own settings, for the CLI and the web UI. They're yours alone, stored outside the commit model, and take effect at once: nothing here changes the firewall.",
	Fields: []schema.Field{
		{Name: "density", Type: schema.Enum("compact", "comfortable"), Default: "compact", Impact: live, Group: "Web UI", Help: "How close together the web UI lays out rows and controls: compact fits more on screen, comfortable gives more room."},
		{Name: "theme", Type: schema.Enum("light", "dark", "system"), Default: "system", Impact: live, Group: "Web UI", Help: "The web UI's colour scheme: light, dark, or system to follow the browser's."},
		{Name: "default-view", Type: schema.String(64), Default: "last", Impact: live, Group: "Web UI", Help: "The saved view the web UI opens with: a name from views, or last for the one you left open."},
		{Name: "language", Type: schema.Enum("en"), Default: "en", Impact: live, Group: "Web UI", Help: "The language of the web UI's own text. Only English is installed: the setting is where a translation is chosen."},
		{Name: "views", Type: schema.List(schema.String(65536), 64), Impact: live, Group: "Web UI", Help: "Named layouts of windows, saved by the web UI."},
		{Name: "saved-searches", Type: schema.List(schema.String(4096), 256), Impact: live, Group: "Web UI", Help: "Named log and connection searches."},
		{Name: "history-size", Type: schema.Int(0, 100000).In("count"), Default: 1000, Impact: live, Group: "CLI", Help: "CLI history lines kept, 0 to 100000. Secrets are replaced by (secret) before a line is saved."},
		{Name: "width", Type: schema.Or(schema.Int(20, 1000), "auto"), Default: "auto", Impact: live, Group: "CLI", Help: "The CLI's width in columns, 20 to 1000, used in place of what the terminal reports. auto asks the terminal. Set it for a serial line that reports nothing."},
		{Name: "height", Type: schema.Or(schema.Int(5, 1000), "auto"), Default: "auto", Impact: live, Group: "CLI", Help: "The CLI's height in rows, 5 to 1000, which the pager breaks pages at. auto asks the terminal."},
		{Name: "color", Type: schema.EnumType{Values: []string{"auto", "yes", "no"}, Aliases: map[string]string{"on": "yes", "off": "no"}}, Default: "auto", Impact: live, Group: "CLI", Help: "Colour in the CLI: yes, no, or auto, which is colour when the terminal supports it and NO_COLOR is unset."},
		{Name: "unicode", Type: schema.EnumType{Values: []string{"auto", "yes", "no"}, Aliases: map[string]string{"on": "yes", "off": "no"}}, Default: "auto", Impact: live, Group: "CLI", Help: "Use Unicode characters, such as block graphs, in the CLI: yes, no, or auto, which is yes for a UTF-8 terminal and ASCII otherwise."},
		{Name: "commit-mode", Type: schema.Enum("staged", "auto"), Default: "staged", Impact: live, Group: "Commit", Help: "How your interactive sessions start: staged until /commit, or auto, which commits each change that validates at once. /commit auto=on or auto=off changes one session. Scripts always start staged."},
	},
	Actions: []schema.Action{
		{Name: "clear-history", Needs: "read", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Clears your CLI history."},
	},
}

// UIState is /system/user/ui-state: what the web UI remembers for one user, saved as it changes. It is
// the UI's own bookkeeping, not a setting the user chose, so a write is not an audit entry (preferences,
// which a user sets on purpose, are). Opaque to the core: it keeps what it is given, up to a size.
var UIState = schema.Object{
	Path: UIStatePath, Title: "Remembered settings", Kind: schema.Singleton, Personal: true, Unaudited: true,
	Help: "What the web UI remembers for you: the layout you left open, expanded menus, pinned and recent windows, chosen columns, window sizes, choices such as showing implicit rows, and the dashboard. The UI saves it as you work, it takes effect at once, and it is in no backup, candidate or audit entry.",
	Fields: []schema.Field{
		{Name: "layout", Type: schema.String(262144), Impact: live, Group: "Web UI", Help: "The layout the web UI last had open, in its own format."},
		{Name: "menu-state", Type: schema.List(schema.String(256), 256), Impact: live, Group: "Web UI", Help: "Expanded menu paths, and the menu's own groups that are closed (each as ~closed: and the group). Empty is the top level."},
		{Name: "favourites", Type: schema.List(schema.String(256), 64), Impact: live, Group: "Web UI", Help: "Windows you pinned."},
		{Name: "recent", Type: schema.List(schema.String(256), 32), Impact: live, Group: "Web UI", Help: "Windows you opened lately, newest first."},
		{Name: "columns", Type: schema.List(schema.String(4096), 256), Impact: live, Group: "Web UI", Help: "The columns shown in each kind of window, one entry per kind: the window, an equals sign, then its columns separated by commas."},
		{Name: "dashboard", Type: schema.String(65536), Impact: live, Group: "Web UI", Help: "The dashboard's widgets and their places, in the web UI's own format."},
		// A-4283: the Firewall and Log windows' named searches, per user.
		{Name: "searches", Type: schema.List(schema.String(4096), 128), Impact: live, Group: "Web UI", Help: "Your named searches of the Firewall and Log windows, one entry each: the window, a colon, the name, an equals sign, then the search in the web UI's own format."},
		// A-4540: each kind of window opens at the size it last had.
		{Name: "window-sizes", Type: schema.List(schema.String(512), 512), Impact: live, Group: "Web UI", Help: "The size each kind of window last had, so a new one opens at it: the kind, an equals sign, then the width and height in pixels."},
		// A-4541: choices a window remembers for you, such as showing the implicit rows.
		{Name: "options", Type: schema.List(schema.String(256), 128), Impact: live, Group: "Web UI", Help: "Choices the windows remember for you, one entry each: the choice, an equals sign, then its value."},
	},
}

// The ranges of the duration settings (E-SETTINGS-2) and history-retention's two forms (E-SETTINGS-3).
const (
	SafeModeGraceMin, SafeModeGraceMax           = 10 * time.Second, 10 * time.Minute
	CandidateRetentionMin, CandidateRetentionMax = time.Hour, 365 * 24 * time.Hour
	HistoryCountMin, HistoryCountMax             = 100, 1_000_000
	HistoryAgeMin, HistoryAgeMax                 = 24 * time.Hour, 3650 * 24 * time.Hour
)

// HistoryRetention reads history-retention: a number of commits, or a duration. Exactly one is
// non-zero; an unreadable or out-of-range value returns an error naming the range.
func HistoryRetention(s string) (commits int, age time.Duration, err error) {
	var n int
	if _, e := fmt.Sscanf(s, "%d", &n); e == nil && fmt.Sprint(n) == s {
		if n < HistoryCountMin || n > HistoryCountMax {
			return 0, 0, fmt.Errorf("%d commits is outside %d to %d", n, HistoryCountMin, HistoryCountMax)
		}
		return n, 0, nil
	}
	d, e := schema.ParseDuration(s)
	if e != nil {
		return 0, 0, fmt.Errorf("%q is neither a number of commits nor a duration", s)
	}
	if d < HistoryAgeMin || d > HistoryAgeMax {
		return 0, 0, fmt.Errorf("%s is outside %s to %s", s, schema.FormatDuration(HistoryAgeMin), schema.FormatDuration(HistoryAgeMax))
	}
	return 0, d, nil
}

func init() {
	// The checks the settings' own Validate makes are added to the object below, so they sit beside
	// the fields they check.
	Settings.Validate = func(c *schema.RowCheck) {
		dur := func(field string, lo, hi time.Duration) {
			if c.Row.Get(field).IsZero() {
				return
			}
			d, err := schema.ParseDuration(c.Row.Get(field).Str())
			if err != nil || d < lo || d > hi {
				c.Error("E-SETTINGS-2", field, "range", fmt.Sprintf("%s must be between %s and %s", field, schema.FormatDuration(lo), schema.FormatDuration(hi)))
			}
		}
		dur("safe-mode-grace", SafeModeGraceMin, SafeModeGraceMax)
		dur("candidate-retention", CandidateRetentionMin, CandidateRetentionMax)
		if v := c.Row.Get("history-retention"); !v.IsZero() {
			if _, _, err := HistoryRetention(v.Str()); err != nil {
				c.Error("E-SETTINGS-3", "history-retention", "form", "history-retention: "+err.Error())
			}
		}
	}
}
