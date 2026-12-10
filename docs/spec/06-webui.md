# Web UI

A web desktop, or webtop: settings on the left open as windows you can arrange. The point is debugging. You can see Interfaces, Routes and the firewall log at the same time, in one browser tab, rather than juggling tabs.

## Layout

```text
+----------------------------------------------------------------------------+
| fw1   CPU 12%  MEM 41%  Up 4d   [!2]    [Safe mode: off]  [Compact|Comfy] [◐]|
+-----------------+----------------------------------------------------------+
| Interface     ▾ | +-- /interface -------------- _ □ x +                    |
|   All           | | [+][-][✓][✕] Filter...              |                    |
|   Ethernet      | | Name    Type  MTU  Rx     Tx   ... | +-- /ip/route ---|
|   VLAN          | | R ether1 eth  1508 912M   88M     | | Dst  Gateway  D |
|   Bridge        | | R wan0  pppoe 1500 912M   88M     | | 0/0  wan0     20|
|   WireGuard     | | R vpn0  wg    1380 12M    3M    M | | ...             |
|   PPPoE client  | +----------------------------------+ +-----------------+
|   L2TP client   | +-- /log ---------------------------------- _ □ x +        |
| IP            ▸ | | 12:01:03 fw:IOT>INTERNET:default-drop src=...  |        |
| Routing       ▸ | | 12:01:04 fw:INTERNET>self:default-drop ...     |        |
| Firewall      ▾ | +-----------------------------------------------+        |
|   Zones         |                                                          |
|   Policy        |                                                          |
|   Rules         |                                                          |
|   NAT           |                                                          |
+-----------------+----------------------------------------------------------+
| 3 pending  [Diff] [Commit] [Discard]  |  Windows: Interfaces, Routes, Log  |
+----------------------------------------------------------------------------+
```

| Area | Contents |
|---|---|
| **Left menu** | A search box at the top, then headed groups, each saying what it holds and closable: **Pinned** windows, **Recent** windows, **Tools** (the windows that are not one setting: Log first, then the Firewall, dashboard and network map; the firewall's rules, zone matrix, simulator and alias lookup; the terminal, tcpdump and History) and **Settings**, the path tree with the CLI's own names and paths, grouped for people (A-4485, A-4960 to A-4965): the /tool objects, the System log and the remembered settings are not in it (Tools opens the first two, Preferences the third, and the search still finds all three); every interface is one **Interfaces** entry that opens one window (a type filter, a New menu of the types that can be created, and the tables under `/interface` as scopes: A-5230, A-5231), a WireGuard tunnel's peers are a tab of its window, and the services (DHCP, DNS, mDNS relay, DHCPv6, router advertisements, NTP, SNMP, LLDP, API, SSH, Web) a **Services** group; the Firewall is cut into Live views, Rule tables, Objects and Engine settings; a branch that is also an object opens from its first entry, named for what it lists, never All; every top-level entry has an icon (A-5232); a child does not repeat its parent's name (BGP peers is Peers under BGP). Fuzzy search finds any setting, not only menu entries: "mtu" lists every object with an MTU field. |
| **Workspace** | Floating, resizable windows |
| **Top bar** | Always visible, whatever's open: box name, version and uptime, each WAN's status and live rate, CPU usage, memory and temperature, alarm count, safe mode, views, the density toggle and the user's menu (Change my password, Preferences, Log out; the theme is in Preferences, A-4942 to A-4945). The readings are buttons that open Resources or the interface, with exact numbers in the tooltip laid out as a heading, one reading a line and the hint last (A-4941), a high or critical level said in words, and nothing drawn for a reading the box did not give. They fill the bar's free room in order of importance and the rest go to a Box status popover, which on a phone is all there is (A-4570 to A-4579) |
| **Bottom bar** | Pending changes and commit actions, always visible, and the taskbar of open windows |

## Windows

- Any number of windows, including several of the same type: two Interfaces windows with different filters, for example.
- Move, resize, minimise, maximise, close, and snap to edges and halves.
- The title shows the path, so it teaches the CLI.
- Double-clicking a row opens that object's window. Windows open from windows, in the way a network engineer expects.
- A window opens as big as its content asks, up to the screen (A-5001): a list wide enough for its default columns (the user's own columns and widths when they chose some), a form tall enough for its common fields, the zone matrix and the network map whole; never past 92 % of the desk, and never when the user has dragged that kind of window to a size of their own, which wins until they forget it. A list's default columns are the schema's `list-columns` (A-5000), widths come from what a column holds and are never narrower than its header (A-5002). Under 900 px the left menu is behind the top bar's menu button (A-5008).
- Keyboard: Ctrl-K for search, Ctrl-X for safe mode. Esc closes the window that has focus, after whatever else wants it: an open dropdown, menu, popover or dialog closes first, a list's selected row is cleared first, a terminal keeps Esc for the shell, and a window with changes not saved asks before it closes (A-4481). Focus follows the window in front: a window opened from another, from a menu, Ctrl+K, a link, a context menu or a pop-out's return takes focus (its title bar, a form's first field for one just opened) once whatever opened it has closed, so Esc closes it and not the window behind; when it closes, the window that opened it has focus (A-4681).

### How it behaves

| Interaction | What happens |
|---|---|
| **Double-click a row** | Opens it in a form window with all its fields, or event details for a log or connection row. You can open several, side by side. Editing is always in a window, so there's one pattern everywhere |
| **Right-click anything** | A context menu of what makes sense for that thing. On an address: filter by it, exclude it, which aliases, add to alias, ping, traceroute, capture. On a rule: edit, enable or disable, show hits, move. On an interface: traffic, capture, log. It's how you go from a log line to the fix |
| **Ctrl+K** | Global search for a setting, rule, interface, address, alias or zone, jumping straight to it |
| **Favourites and recent** | Pin windows above the tree. Recent windows are listed below them. Both stay with your account |
| **Live tables** | Numbers keep updating, but rows don't re-sort or jump while the pointer is over the table or a row is selected, so a row never moves as you go to click it. Scrolling back in a log pauses it, with a count of what's arrived since |
| **Pop out** | A button on each window moves it to its own browser window, live and in the same session, for a second monitor. Saved views remember it. The browser may ask to allow pop-ups once |
| **Alerts** | The top bar's count updates quietly. Serious events, like a WAN going down or a safe mode revert, also show a brief toast that opens the cause when clicked, and which never covers controls for long |

**After login:** your last layout comes back, unless you've set a default view.

### View options a window remembers

**How a window is shown is remembered for its user** (A-4890 to A-4893). The choices that change how a window looks, not what it is asked, are kept per user in ui-state's `options`, as `view.<kind>.<choice>=<value>`, and the next window of that kind opens with them. A choice put back to its default is forgotten, so a choice never changed opens at the default. A saved layout or view still wins, as the windows it puts back carry their own state, and so does a window opened with a state of its own (a link that names a tab or a range): the keys the opener left out are the remembered ones. Two users keep their own. Remembered settings lists each remembered choice by what it does, with Forget for one, and **Forget how windows are shown** for all of them (the older Show implicit rows choice with them).

**Columns can be dragged in every table** (A-5080). Each header has a grip on its right edge: drag it, press the left or right arrow on it (Shift for a larger step), or double-click it for the automatic width again. The generated lists keep widths with their columns; the other tables (commit history, answers, sessions, traffic, firewall events, log) keep them as `view.widths.<table>=<json>`. The commit history never breaks a word in its author, source and status (A-5081), and a field's label is level with its box whether or not it has a (?) beside it (A-5082).

| Window | Remembered | Not remembered, and why |
|---|---|---|
| Firewall rules | By zone or Global order, Include pairs with no rules, Group by from zone, the Hit filter, Show implicit rows | the search, the from-zone and pair filters: they come from where the window was opened, and a kept one would hide rules |
| Firewall (History, Connections) | the tab, the range, the grouping, repeats folded, the NAT address shown | the search and its chips: they are what is asked; Live and Pause: a moment's state |
| System log | the range | the topic, severity, object and text filters |
| Traffic window | the range | |
| Traffic graph in a window or the dashboard | the range | |
| Capture | colour | the interface, the filter and the tcpdump options: what the capture does |
| Alias lookup | running or candidate | the address |
| A table the browser pages | the page size | a table the box pages: its first page is asked for before the table is drawn |
| Lists | columns, widths, sort, the Flags column, per path (A-4543) | the filter text |
| Dashboard | its widgets | |
| Network map | | it has no options: the layout is drawn from the zones |
| Top bar | density, as before; the theme is in Preferences | |
| Preferences | the default window size and the row height in lists (ui-state options, Medium and Normal being no entry) | the theme is the user's preference as before; the display time zone (A-5300 to A-5302): the box's zone (default), this browser's zone or any IANA zone, kept in ui-state's options, applied to every time the UI shows, with a chip in the top bar where it is not the box's zone. The box's own zone stays a setting of the clock, one click away |
| Object windows | the advanced and collapsed sections, as before | |

### Views

**A view is a saved set of open windows and how they're arranged,** with each window's filters and sort. Save one under a name, such as "WireGuard" or "WAN debug", and open it again from the top bar. Views are kept on the box against your user account, so they follow you between browsers and machines.

| Action | What it does |
|---|---|
| Save view | Saves the open windows under a name, or updates the current one |
| Open view | Opens its windows, replacing the current layout or added to it |
| Default view | A view of your choice opens at login. Without one, your last layout comes back |
| Rename, delete | From the view list |

**The left menu** remembers what you've expanded and collapsed, also against your account, between sessions.

### Windows are never off screen

A view saved on a 1440p screen may be opened on 1080p, on a laptop, or in a browser window made smaller. So a window must never end up somewhere you can't reach it.

| Situation | What happens |
|---|---|
| Opening a view on a smaller screen, or making the browser smaller | Windows move, and shrink if needed, so that each title bar stays fully inside the workspace |
| Going back to a bigger screen | The original layout returns. Fitting a view to a small screen doesn't change what's saved |
| Moving a window by hand while it's been fitted | Your move applies to this layout, and saving the view stores it |
| Dragging a window | It can't be dragged so far that its title bar is lost |
| **Reset window positions** | One click, in the top bar, tiles all open windows neatly to fit the current workspace, and forgets the size each kind of window last had |
| Opening a window of a kind you resized before | It opens at the size that kind last had, fitted to the workspace, kept for your account. A special window's kind is its own (the log, the rules window); a list or object window's is its object, so a rule list and a zone list each keep theirs. A saved layout, a view or a pop-out keeps its own sizes, which win. A kind never resized opens at its default (A-4540) |
| Lost a window anyway | Its taskbar entry has **Bring into view** |

Below the phone width, windows go full screen instead (see below), so none of this applies.

**Icons:** each window has an icon at the top left of its title bar, and the same icon on its taskbar entry, in the menu, in pinned and recent windows, in the window list and in the search's results. A special window has its own; a list or object window has its object's, so a rule list, a NAT list and a zone list look different, tinted by menu area (A-4550). The icons come from one consistent set, bundled with the UI, each imported by name. The mapping is `ui/src/shell/pathicons.json`, a schema path or the start of one to an icon, the longest match winning; a repo test generated from the schema holds every object to an icon that is not the generic list or form one.

**The design is Flintwall's own** (A-1368). The idea is a sidebar and windows, and nothing more is taken from anywhere. Icons and artwork are drawn for Flintwall or come from an open source set whose licence allows bundling, with the licence recorded beside them. No icon, image, colour scheme or screen layout is copied or traced from another product, and nobody builds a window from another product's screenshots.

**Taskbar:** the bar at the bottom lists every open window, with its icon and title, in a stable order. Click to bring a window forward, or to minimise it if it's already at the front.

### Zone colours

Each zone can have a colour, chosen when it's set up: say red for INTERNET, green for LAN. Zones then show as coloured chips wherever they appear: the rule list, the zone matrix, firewall logs, tracked connections, event details and interface windows. A pair shows both, so `TRUST > INTERNET` reads as green then red, and you can scan a log for what crosses from where.

```text
  TIME      ACT   ZONES                  INTERFACES    RULE      SRC           DST
  12:01:03  drop  [TRUST] > [INTERNET]   vlan10>wan0   default   192.0.2.10    198.51.100.20
  12:01:02  acc   [DMZ] > [INTERNET]     vlan20>wan0   web-out   192.0.2.80    203.0.113.9
```

| Rule | Why |
|---|---|
| The name is always shown | Colour adds speed, and never replaces the text. So it works for colour-blind users, on a greyscale screenshot and in a pasted log |
| A fixed palette of 8 to 10 colours, tuned for both themes | Free colour choice can't guarantee a readable chip in light and dark |
| No colour means a neutral chip | It's optional |
| The installer and templates suggest colours for common names | So a new box looks right from the start, and you can change them |
| It's display only | A colour has no effect on the firewall, so changing one is `live` and can't disturb anything |

The CLI shows the colours too on a colour terminal, and plain names otherwise.

### The two window types

**List window**, for a collection:

- Toolbar: add, remove, enable, disable, comment, move, filter.
- Virtualised table, with live-updating status columns. A full BGP table needs server-side paging.
- Column chooser, sort, filter and saved views, per user. Every list kind keeps its chosen columns, their widths and its sort, by path, for the user (ui-state's `columns`, A-4543).
- Merged columns: a list can show several fields in one cell, declared in the schema (`merged`): a rule's **source** (addresses, aliases, address type, ports, interface, MAC), **destination** (addresses, aliases, address type, original destination, interface), **service** (protocol, destination ports, services, ICMP types) and **match** (connection state, marks, flags, sizes, time, limits); NAT's and mangle's the same with their zones, NAT's **translation** (addresses and ports, or NPTv6 prefixes), mangle's **change** (what it sets), a routing rule's **match**. A cell shows each part, labelled where it could be read as another (`port 443`, `in e-wan`), an alias or a service as a name chip, `!` kept; it sorts and filters by that text and is blank where the row matches anything. Each field stays a column of its own in the chooser (A-4542).
- A field that does nothing on a row is blank there, never its default: a field whose condition (`when`) fails, and a field with a condition for showing only (`show-when`), such as `reject-with` on a rule that does not reject. A form hides such a field unless the row has a value (A-4544).
- Default columns: the schema can say them (`list-columns`, A-4545); otherwise the key, the short fields, a few status fields (A-4503). Declared:

| List | Default columns |
|---|---|
| `/firewall/rule` | name, from, to, action, service, source, destination, family (effective), packets, comment |
| `/firewall/nat` | name, action, source, destination, service, translation, family, packets, comment |
| `/firewall/mangle` | name, chain, action, change, source, destination, service, packets, comment |
| `/firewall/policy` | from, to, default-action, tracking, rule count, packets, default hits, comment |
| `/ip/route` or `/ipv6/route` | dst-address, gateway, type, distance, routing-table, active, interface, comment |
| `/routing/rule` | action, table, match, family, installed, comment |

| `/interface` | name, default-name, type, mtu, mac-address, rx-rate, tx-rate, rate-history, and the Flags column (A-4881) |
| `/interface/wireguard/peer` | public-key, name, interface, endpoint-address, allowed-address, last handshake age, rates, comment |
| `/ip/dhcp-server/lease` and `/ipv6/dhcp-server/lease` | mac-address (duid), address, server, host-name, then what else the lease holds |
| the child lists (`/container/env`, `/container/mount`, `/firewall/alias-list/entry`, `/firewall/port-map/entry`, `/interface/bridge/vlan`, `/ip/dns/view-server`, `/queue/shaper`, `/routing/bgp/ao-key`, `/routing/ospf/auth-key`, `/routing/ospf/interface`, `/routing/rpki/roa`, `/system/logging/rule`, `/system/snmp/trap-target`, `/system/trigger/action`, `/system/trigger/condition`) | the row's own name or address first, ahead of the parent it hangs on |

  **The first column of every list names its row** (A-4881): the key, the key of a view, or what the list's declared columns put first (a keyless list is told apart by its address, its name or its first match). A view of events, a log or a session history is told apart by when it happened, and a connection by its ends, so those open with that. A test over the whole schema holds every list to it (`TestEveryListLeadsWithWhatNamesTheRow`), and an interface list that opened with the rates alone, 27 rows with no name, is the control.
  Every other list keeps the generated choice, reviewed in this round: the key and the first short fields, then up to three status fields, `effective-<field>` in a field's place, and a column no row fills left out until chosen. `reject-with` and `implicit` are no longer default columns of the rule list; both are in the chooser. A column of a field that applies only to some rows (reject-with, a NAT row's to-ports) is blank on the others.
- Row flags: disabled, running, dynamic, managed, pending. They are small marks in a **Flags** column, each a letter in the colour of its meaning (`D` disabled, `R` running, `S` slave of a bond or a bridge, `Y` dynamic, `M` managed, `P` pending, `G` gone from the table while it was held still, `C` a route's check passing, `F` its check failing and holding the route out; a route with no check, or one that has not answered, has neither), the word for it on hover; the header says "Row flags: hover a mark for its meaning". Running is the row's own status where its object has one (a port or a link up with a carrier; an interface view's rows carry it), polled even when no status column is shown. Like any column that is empty on every row, the Flags column is left out until some row has a flag, and the column chooser lists it first, so the user can show or hide it; that choice is kept with the list's columns (`+flags` or `-flags` in ui-state's `columns`). Every list kind draws it the same way (A-4756, A-4757).
- **One Flags column** (A-4885). What an object reports as its own `flags` (a route's kernel words: onlink, offload) is not a column of its own beside the marks: the one Flags column draws the row's marks and, after them, those words, and the chooser lists it once. A list's headers are never two alike: where a field and its live status share a name the status says "(status)", and a merged column that shares one says "(merged)". The interface list's own `flags` text is the marks' letters, so it adds nothing. A test holds the chooser to it (`headersOf`).
- **A size of a packet is a whole number** (A-4880): an MTU, an MSS, an MRU, a frame or a packet size reads 1500, 9000 or 1024, never 1.46 KiB, in every list, status and the CLI. The schema's unit for these is `bytes-whole`; a counter or a memory of bytes still scales. A test over the whole schema holds every status field named for an MTU or an MSS, or whose help says it is one, to that unit (`TestPacketSizesAreNeverScaled`), and a form takes a number in bytes as typed.
- Rows with pending changes are highlighted, with the old value on hover.

**Object window**, for one object:

- Its content is laid out as every window's is (see [Content layout](#content-layout)): the schema's groups are cards, a label beside its control in a capped column, two columns of fields when the window is wide.
- A list's control is chips, one a value, with a box for the next; a paste of many values adds them all. A text area is only for a value that is itself many lines (A-4486).

- The window's title is the menu's name for its object with the CLI path as a small subtitle beside it ("Zone matrix", `/firewall/policy matrix`); a row with a name is "Zones: lan", and a row with none is its key fields in words ("Zone policy: MGMT > SERVERS", a route's destination and gateway, an address and its interface), never its row id. The taskbar and the recent windows read the same (A-4981). The `disabled` field is the **Enabled** switch in the title bar beside the title, on every object that has it, so a form starts with the name and the real settings; it is the same field, with the same pending change and the same CLI, and it waits (with the reason in its title) on a tab that has no Save (A-4980).
- The tabs are General, then Status, Traffic, Log (and Sessions where there are some), in that order wherever they appear, and a tab that has nothing to show is not there: Status when the object has no status, Traffic only for what has receive and send counters but no rate of its own (a thing with rates, an interface, a tunnel or a peer, has its graph in Status, A-5050; a rule's or a zone's totals are in Status too), Log only when the log has a line about the row, and neither of the last two on a tool. A window of one tab has no tab bar, and a form of one section no section header (A-4982, A-4988). Tabs are General, Status, Traffic and Log. The schema's groups are sections of General, in the object's group order (A-3496, A-3480). A form opens with its common fields only; one **Show advanced** switch for the whole form, at its top right in a bar that stays at the top while the form scrolls, shows the advanced fields of every section at once and says how many there are. There is no switch a section and no section of leftovers: every field is in a named section ([Common and advanced fields](#common-and-advanced-fields), A-4850 to A-4853).
- Every section's head has the same chevron left of its name, which folds the section; a folded section shows a one-line summary of what it holds. A group the schema marks collapsed starts folded, and opens when a field in it holds a value, when its open condition holds (on a field or a status field of the row), or when the user opens it. A rule's Logging is folded on a stateful pair and open on a stateless one, and a NAT row's Logging is folded (A-4768). The Show advanced switch never moves, whatever is folded or shown.
- A field or a value that can never be true where the row compiles is not offered there, with why, from the schema's conditions ([Where a match can be true](settings/firewall.md#where-a-match-can-be-true), A-4760).
- Every field shows help and its default on hover, and the impact if it's not `live`.
- A field left at its default stays visibly unset. The form sends only what changed (R-04).
- Managed fields are read-only with a `managed by <owner>` badge.
- Status shows live values from the kernel. A difference from config is flagged. A value with a unit is written in it (a size in binary units, a clock in MHz or GHz, never kHz, a ratio with an x), and structured data is cards, tables and chips, never JSON text (A-4663, A-4665).
- The disk window's and the processor window's Status tabs are drawn as cards: the pool's health with its capacity as a bar, its tree of disks with their errors, its scrub and trim, its datasets indented and sortable, its read cache and boot partitions; the processor's speed policy and a table of cores, each clock as a bar against its top. A row the box gave no value for is left out, a time is relative with the exact time on hover, and every status field stays one click away under the cards (A-4667, A-4668).
- An action runs in a panel inside its window, never a dialog (A-4854): see [Actions and tools](#actions-and-tools). A long answer is a paged table: a filter, a page size, Previous and Next, and where the page is ("1-100 of 2,500"). The paging arguments an action declares (offset, limit, a cursor, a filter) are the table's, never form fields, and a list of words is one named column (A-4661). An answer's parts are written by the types the action declares (A-4662): the alias lookup's aliases as chips (name, type, why) and its rules as rows (the rule, its action, its zone pairs in their colours).
- **Copy as CLI** gives the equivalent command, for any form or change. This is how UI skills become CLI skills.
- The bottom bar has two groups: the form's own Revert, Save (Add on a new row) and Copy as CLI, on the General tab only, and, apart, the links to other windows (Capture, Traffic graph, Firewall log, a zone's rules), drawn as links. A tab that has no Save has no Revert, Save or Copy as CLI; a change not yet saved is said there as a link back to General (A-4983). The interface's `monitor` action, which only returns its status, is not a button: the Status tab is that (A-4982).
- A placeholder is a hint, never a value: a box with a default shows it under the field (`default: x`), not in the box, and a box says nothing but what a list takes ("Type a value, then press Enter"), so nothing grey can be taken for a stored value or a rule's own words. A new interface's name is a plain text box, not a list of the interfaces there are. A guarded field's badge says what it asks of you ("asks for your password") (A-4984, A-4989).

### Live throughput

Every interface, of any type, shows what it's doing now.

**In the list:** rate columns, plus a small graph per row, so you can spot the busy or idle one at a glance.

```text
  NAME    TYPE   MTU   RX          TX                      LINK
R ether1  eth    1508  912 Mb/s    88 Mb/s    ▂▃▅▇▆▅▃▂▃▅  1G full
R wan0    pppoe  1500  908 Mb/s    86 Mb/s    ▂▃▅▇▆▅▃▂▃▅  up 4d2h
R vlan10  vlan   1500  84 Mb/s     902 Mb/s   ▁▂▂▃▆▇▆▃▂▂
R vpn0    wg     1380  12 Mb/s     3 Mb/s     ▁▁▁▂▁▁▁▂▁▁  M
```

**In the object window,** the Status tab opens with the live view, above the rest of its status:

```text
+-- /interface/ethernet: ether1 --------------------- _ □ x +
| General | Status | Log |                                   |
|                                                           |
|  RX  912 Mb/s  91%   81.2 kpps    peak 948 Mb/s           |
|  TX   88 Mb/s   9%   62.4 kpps    peak 121 Mb/s           |
|  ▂▃▄▅▆▇▇█▇▆▅▄▃▂▂▃▄▅▆▇▆▅▄▃▂▂▃▄▅▆▇█▇▆▅▄▃▂▂▃▄▅▆▇▇▆▅▄▃▂  5 min |
|                                                           |
|  No errors or drops                                       |
|  State: running, ...  Addressing and limits: mtu, ...     |
|  Counters: rx-byte, ...                                   |
+-----------------------------------------------------------+
```

The graph has RX and TX as two lines, and already holds the last 5 minutes when opened. Errors and drops are one line, "No errors or drops", that turns into a warning with the numbers when their rate rises, not when an old total is above zero. The fields under it are in groups with the CLI's names (State, Addressing and limits, Counters); the rate history is only the graph, a zero mark reads Off and an empty value Not set (A-5050 to A-5053). A row of the all-interfaces list opens where its settings are (A-5053): its type's own window; for a port no settings row names yet (`eth0` on a fresh box), its type's add form filled in; for a PPP link, its client's window. Only an interface with nothing to edit (the kernel's loopback, a container's host end, another owner's link) opens its status window, which says why. That window says whether a settings row exists and has an Edit or Create settings button, and a row's right-click menu has Edit or Create settings, Status, Enable or Disable, Copy name and the interface's own items.

**The ranged graph** (the Traffic graph window, opened from an interface window's links, A-5050) is the full graph: rate over 5 minutes, 1 hour, 24 hours, 7 days or 30 days, with hover for exact values.

Small graphs draw to a canvas, updating at most once a second, and only while visible. Other objects use the same component where it means something, such as WireGuard peers, zone pairs and shapers.

### IP addresses

Wherever a public address appears, in rules, the firewall log, tracked connections, connection history or routes, it shows a small country flag beside it. So a list shows at a glance where traffic is going.

**Double-click an address** to open its details. Double-clicking anywhere else on a row opens [event details](#event-details) for the whole event.

```text
+-- 2001:db8:1234:5678::20 ---------------------- _ □ x +
|  [flag] 2001:db8:1234:5678::20  [IPv6] [copy]          |
|  United Kingdom                                        |
|  [Add to alias] [Ping] [Traceroute] [Capture] [Log]    |
|  +- Location ---------------+ +- Names -------------+  |
|  | Country  United Kingdom  | | Reverse  host.exam  |  |
|  | Network  AS64500 Exampl  | +---------------------+  |
|  | Prefix   2001:db8::/32   | +- Firewall ----------+  |
|  +--------------------------+ | ALIASES geo-uk ...  |  |
|  +- Activity ---------------+ | RULES  accept web.. |  |
|  | Now      3 conns, 12 Mb  | +---------------------+  |
|  | History  41 in 7 days    |                          |
|  +--------------------------+                          |
+--------------------------------------------------------+
```

The window is an identity header and cards (A-4752, A-4753): the address large and wrapping rather than clipped, its family as a chip, a copy button, and the flag and country; a toolbar of the actions (add to alias, ping, traceroute, capture, the firewall log) above the cards; then **Location** (country, network, AS number, organisation, prefix, and for a private address the interface, zone and lease it is on), **Names** (reverse DNS, asked once as the window opens), **Firewall** (the aliases it is in as chips with their type and why, and the rules that use them as rows with the action, the rule's name as a link and its pairs as chips) and **Activity** (connections now and their rate, and the last 7 days' connections from the history, each with a link that opens the Firewall window on that address). The cards sit in two columns when the window is wide and one when it is narrow, and the rows of a card are close together. A notice that there is no database is a small closable banner at the top of Location, and the database's attribution is under its facts, as the licence asks. A rule's name shows the rule in the rules window ([Show a rule](#show-a-rule)). The lookup has no region or city: the box's database is a country and a network one, so there is no row for either.

| Case | What it shows |
|---|---|
| Private or local address | No flag. Its zone, interface, DHCP hostname and lease, if known |
| An address on this box | Marked as the router's, with its interface |
| No database configured | No flag, and the rest of the window still works. The window says where to set up the database |
| Country or network unknown | Says so, and offers no guess |

**Everything comes from this box.** Country and network come from the local databases, and aliases and connections from the box's own state. Opening the window sends nothing to any outside service, so looking at an address doesn't reveal your interest in it. The one exception is reverse DNS, which is a normal query through the box's resolver, and is only sent when this window opens, never for a whole list.

**Flags are images shipped with the UI,** as Windows doesn't draw flag emoji, and the security policy allows no outside resources. Flags appear for lists through a lookup in the control plane, in batches, and only for rows on screen, so a long table stays fast.

The same details are available in the CLI: `/firewall/alias-list lookup address=198.51.100.20`.

### Firewall window: History

A window built for answering "why did that happen?" quickly. It has two tabs (A-4721): **History**, what the firewall allowed and denied over time, and **Connections**, what it is tracking right now. Each says so in one line under the tabs.

```text
+-- Firewall ---------------------------------------------------------------- _ □ x +
| History | Connections |                                           [Live ●] [Pause] |
| What was allowed or denied: each new connection and each blocked attempt             |
| src:192.0.2.10 zone:TRUST>*                                  [Last 1h ▾] [Save view] |
| Show only [Allowed] [Denied] [Open] [Packet only]                                     |
| ▁▂▁▁▃▁▁▂█▂▁▁▁▂▁▁▁▃▁▁▁▂▁▁▂▁▁▁  412 events, 38 suppressed    Group by [none ▾]           |
|  TIME      DECISION  RULE       ZONES           SRC               DST              NAT |
|  12:01:03  denied    default    TRUST>INTERNET  192.0.2.10:51515  [GB] 198.51.100.20   |
|  12:01:02  allowed   web-out    TRUST>INTERNET  192.0.2.11:40022  [FR] 203.0.113.9  src |
|  09:14:40  open 3d   vpn-in     INTERNET>self   [GB] 198.51.100.7 203.0.113.1:51820    |
+--------------------------------------------------------------------------------------+
```

**One row a decision on new traffic**, merged in the core from two sources (the view [`/firewall/history`](settings/firewall.md#firewallhistory), A-4800 to A-4806):

- **Allowed:** each new connection, from its connection log record, naming the rule that allowed it (a link that shows it in the rules window), its zones, NAT and both addresses. A connection still tracked is marked **open** with its age: a VPN tunnel that started days ago is in the History when the range covers its start, and in Connections. With `connection-log-send=both`, an ended one shows how long it lasted and its bytes. These need no logging switched on: connection records are on by default (`record-connections` on each rule, `connection-log` in the settings), and where they are off the empty History says so, with the way to turn them on.
- **Denied:** each blocked attempt, from the connection log's denied record or, with none, the packet log's line of the pair's `log-default` or a rule's `log=yes`. Retransmits of one attempt are one row with a count, and identical attempts collapse into one row with ×N.
- **Packet:** a logged packet with no connection: an invalid packet, an untracked one, a stateless pair's miss, a flood a source limit refused, or an allowed packet with no record (a stateless pair's `log=yes` accept, a rule with Record connections off).

A rule's `log=yes` line of a connection the record already is never a row of its own: the row's details say the rule logged it. The log prefix and the kernel's line are in the details only, under **Kernel log**.

| Feature | What it does |
|---|---|
| Search | `src:`, `dst:`, `port:`, `service:`, `zone:`, `rule:`, `action:`, `kind:`, `interface:`, `country:`, `as:`, `nat:` and `alias:`, with completion, wildcards, negation, CIDRs and a time range. The same syntax on both tabs |
| Kinds | Allowed, Denied, Open and Packet only as chips: each sets one `kind:` term of the search, and the core filters by it |
| Time range | Presets from 5 minutes to 30 days, everything kept, a range of one's own (from and to), and a drag across the timeline. The history goes back as far as the connection log keeps records (`connection-log-retention`, 7 days unless set) and the log actions keep lines |
| Click to filter | Right-click any value: include it, exclude it, or open it. The usual way of narrowing down |
| Live and paused | Live tail, pushed by the core over the event socket as it merges each new row; never read again on a timer. Scrolling back pauses it, and a counter shows what's arrived since. With no socket the window says it is not live and offers Refresh |
| Timeline | A small chart of events over the range. Drag across a spike to zoom in |
| Group by | Any field, showing counts and bytes: top sources, most-hit rules, most-blocked ports or countries. Click a row to filter by it |
| Repeats | Identical events can collapse into one row with a count |
| Suppressed count | Rate-limiting never hides silently: the count of packet log lines the rate limits kept out is on screen |
| Saved views | Named searches per user, like "Blocked from IoT", also saved as part of a view |
| Colour and icons | By decision, always with text too, in light and dark |
| From anywhere | A rule's "Show hits", a zone pair in the matrix, an interface or an address each open this window, filtered |
| Rule changed since | An event made by an older version of a rule is marked, so you aren't misled by the rule as it is now |
| Export | The current filter, as CSV or JSON |

How the search reads, what the core is handed, kill's limits, live tails, flags, zone chips and event details' actions are A-4281 to A-4294; logd gives the disk search's turn by asker, so two windows of one user don't starve another's (A-4280).

### Event details

**Double-click any row of the History or the Connections**, or a firewall line in the System log, to see everything about that event in one window. It's the same window for each, opposite ends of one connection's life.

```text
+-- Event details ---------------------------------------------- [▲] [▼] [⧉] _ □ x +
| ⛔ DROP   https from 192.0.2.10 to 198.51.100.20                                  |
|          TRUST > INTERNET, by default action, today 12:01:03                      |
|                                                                                    |
| Details | Why | Connection | Related |                                             |
|                                                                                    |
| SOURCE                                 DESTINATION                                 |
|  Address    192.0.2.10                  Address    [GB] 198.51.100.20              |
|  Port       51515                       Port       443 (https, TCP)                |
|  Host       laptop.lan.example.org      Host       host.example.org                |
|  Zone       TRUST                       Zone       INTERNET                        |
|  Interface  vlan10                      Interface  wan0                            |
|  MAC        02:00:5e:00:53:11           Network    AS64500 Example Networks Ltd    |
|  Aliases    office, trusted             Aliases    geo-uk                          |
|                                                                                    |
| DECISION                               NAT                                         |
|  Action     Drop                        Source NAT       none                      |
|  Rule       default action (link)       Destination NAT  none                      |
|  Pair       TRUST > INTERNET (link)     Translated src   -                         |
|  Tracking   stateful                    Translated dst   -                         |
|  Commit     #124, today 11:40           (rule and NAT names link to their windows) |
|                                                                                    |
| PACKET                                 ROUTE                                       |
|  Protocol   TCP, SYN                    Table      main                            |
|  Length     60, TTL 63                  Gateway    198.51.100.1 via wan0           |
|  DSCP       0, mark none                Distance   20, from BGP                    |
|                                                                                    |
| [Show rule] [Allow this...] [Block source...] [Add to alias...] [Capture] [Copy]   |
+------------------------------------------------------------------------------------+
```

#### Show a rule

Wherever an event, a connection or an address names the rule that decided it, the rule is one click away (A-4750, A-4751). **Show rule** opens the Firewall rules window by zone with the rule's pair open, the rule scrolled into view and marked for a few seconds (a band that fades, and a marker for a screen reader); **Edit rule** opens the rule's own window. They are in event details (the Rule row and the footer; the Why tab's **Decided by** is itself a link, with both buttons), in the right-click menu of a row in the Firewall window (History and Connections), as the History's rule column, which is a link, and in the System log window for a firewall line, on each row of Related, in the simulator's result and in the address window's rules. The record keeps only a rule's name, so each click looks it up in the rules as they are now: a rule renamed or deleted since is said to be gone ("No rule named ... exists now") and nothing is opened, and the Why tab says so beside the name. A pair's default action (`default-drop`) shows the pair with its default row marked, and a built-in row (established, invalid...) shows the pair and says what it is. The pair opened is the rule's own, from its status, when it is not the event's (a rule for any source zone, say).

**The header** says in one line what happened, so you often need nothing else. The action is said once, as a badge in its colour (A-4482). `▲` and `▼` step through neighbouring events without closing the window, and `⧉` copies the whole event as text, for a ticket or chat.

| Tab | What it shows |
|---|---|
| **Details** | As above. Sections that don't apply collapse, and every rule, zone, alias and interface links to its window. Double-clicking an address opens [its details](#ip-addresses). **Kernel log** has what the packet log wrote: the log prefix, the kernel's line, and for a connection or attempt its rule or pair also logged, that it did (A-4721) |
| **Why** | The rules this event was checked against, in order, and why each did or didn't match, ending at the one that decided it. It runs the [simulator](04-firewall.md#debug-tools) against the commit in force at the time. If that commit is gone, it says so |
| **Connection** | For tracked connections: state and flags, TCP state, age, timeout, bytes and packets each way, live rate with a small graph, mark, offload, connection id. For one that's finished, what the history has: when it started, and with `connection-log-send=both`, its duration, totals and how it ended |
| **Related** | Other events from the same connection or the same source around that time, and the connection's start and end. Each row is a button that opens that event in its own window, by click or the keyboard (A-4484) |

**Actions never change anything by themselves.** "Allow this" and "Block source" fill in a rule from the event's zones, addresses and service, and open it for review in your candidate, like any other change. You still commit it.

**Connection details** adds one action: Kill connection.

### Tracked connections

The Connections tab is laid out like the log, with the same search, grouping, click-to-filter and double-click for details. Only the columns differ.

```text
  FLAGS  ZONES           RULE         SRC                DST                  SVC    STATE   AGE  TIMEOUT  RX     TX      TOTAL
  ARs    TRUST>INTERNET  web-out      192.0.2.10:51515   [GB] 198.51.100.20   https  estab   14s  3d       8 Mb/s 1 Mb/s  12M
  ARO s  TRUST>INTERNET  web-out      192.0.2.11:40022   [US] 203.0.113.9     https  estab   2m   3d       -      -       880M
  ARd    INTERNET>DMZ    web-from-uk  [GB] 198.51.100.7  203.0.113.1→192.0.2.80 https estab  9m   3d       2 Mb/s 40 Mb/s 1.2G
```

| Feature | What it does |
|---|---|
| Flags | `A` assured, `R` seen reply, `E` expected, `D` dying, `O` offloaded, `H` hardware offloaded, `s` source NAT, `d` destination NAT, `T` helper. Hover explains them |
| Rates | Live, each way, for rows on screen. Sort by rate to find what's using the line right now |
| NAT at a glance | A translated address shows beside the original, with a toggle to see the original, translated or both |
| Group by | Top talkers by source, destination, service, zone pair, rule, country or AS number |
| Table health | Used and maximum at the top, with counts by protocol and state. A warning as it nears full |
| Kill | One connection, a selection, or everything matching the current search, with a count to confirm first |
| Refresh | Live while visible, at most once a second, and paused when not visible. A large table is paged in the control plane |

The same table in the CLI is `/firewall/connection print`, with the same flags.

### Special windows

These don't fit the two types, and are built by hand.

| Window | Purpose |
|---|---|
| Zone matrix | A from-and-to grid in zone colours: verdict, tracking, rule count, drops. Click a cell to see that pair's rules, or a zone's row header to see its pairs. |
| Firewall rules | What the menu's Firewall rules opens. Each zone pair is a row of its own (`TRUST > INTERNET`): its zones' chips, default action, tracking, rule count, implicit-row count, packets and drops, opening onto its ordered rules, the default action last, with live counters, each with its last hit (about: when its counter was last seen to move, or never since when; a Hit filter keeps rules hit or never hit, A-4722), and drag to reorder within the one global order. The from zone only groups the pairs, under a header with no destination zones, open until closed; Group by from zone turns the grouping off (A-4551). The implicit rows (the box's own established, invalid and ICMP lines that every pair runs first) are hidden until **Show implicit rows** is on, a choice kept for the user, and a pair says how many it hides (A-4541). **Include pairs with no rules** lists every pair, those with no rule and no policy row too. A second view, **Global order (processing order)**, is every rule in the one order the box checks them in: for each pair, the first rule in that order that matches decides. A search narrows both, and you can filter to one zone or one pair, or open one pair in its own window from the matrix. Table opens the plain list with its columns and list actions. Add rule is filled in from where you press it: a pair gives from and to, a zone gives from, and the unfiltered window nothing (A-4504, A-4505). |
| Network map | A live diagram of zones, interfaces, tunnels and WANs, with status and traffic. Click anything to open it. Built after the other special windows (A-4332). |
| Simulator | Fill in a packet, see the route, zones, pair, rule and NAT |
| Diff and commit | Pending changes by object, impact summary, lint with acknowledgements, compiled preview per subsystem |
| Commit history | Commit list, diff between any two, roll back. The menu calls it Commit history, and says on a hover that it is the configuration's commits, so it is not read as the firewall's past connections (A-4669) |
| Terminal | The real CLI, using xterm.js over WebSocket: run by the core as the user's own account under a child of the web session, with the window's candidate. A root shell inside it only with `web-shell` (A-3489, A-3470). Drawn under the strict policy as A-4323 says; keys and paste as A-4324 |
| Alias lookup | Enter an address to see every alias it's in, and why. Any IP address in a table or log has a "Which aliases?" menu item that opens this |
| Firewall | One window with two tabs (A-4721): [History](#firewall-window-history) (what the firewall allowed and denied: each new connection and each blocked attempt, merged in the core from the connection log and the packet log) and Connections (the [connections the kernel tracks now](#tracked-connections)). Each tab says so in one line under the tab bar. Double-clicking any row opens [event details](#event-details) |
| Remembered settings | What `/system/user/ui-state` keeps, by name: the open windows with their size and place, the menu's expanded branches, pinned and recent windows, each list's columns, each kind's remembered size, options, the dashboard's widgets and saved searches, each with the change it allows, and Reset everything after a confirmation. Its menu entry and search hit open it in place of the generated form; no key or encoding is shown (A-4670) |
| System log | Everything the box logs, every topic (the menu called it Log before A-4721). Live tail with pause, and a search by time, topic, severity, object and event. One click narrows to connection events, such as PPPoE and L2TP drops and reconnects. It's the first menu item. A double-click opens a line in a window of its own, as event details is for a firewall line: a firewall line opens event details, any other a log line's window, never a dialog over the log (A-4487) |
| Session history | One row per PPPoE or L2TP session: when it started and ended, why, and how long it was down. A tab in the client's own window |
| tcpdump | Real `tcpdump` in a window. See [below](#tcpdump) |
| Traffic graph | Interface and zone pair graphs, using on-box history (interfaces: A-4320, A-4330; zone pairs: M8-4B-METRICS) |
| Dashboard | A customisable start window (A-4331) |

### tcpdump

Debugging traffic on the wire needs real `tcpdump`, because its output makes things like SYNs, resets and retransmits plain to see. So this window runs actual `tcpdump` and shows its output as it is. It isn't a decode of it, or a graphical packet list.

```text
+-- tcpdump: wan0 ---------------------------------------------- _ □ x +
| Interface [wan0 ▾]  Filter [host 198.51.100.20 and port 443    ]     |
| [x] -nn  [ ] -e  [ ] -v  [ ] -X  Size [full ▾]    [Start] [Stop] [pcap]|
|                                                                       |
| 12:01:03.114 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [S], seq..|
| 12:01:03.126 IP 198.51.100.20.443 > 192.0.2.10.51515: Flags [S.], seq.|
| 12:01:03.126 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [.], ack 1|
| 12:01:04.402 IP 198.51.100.20.443 > 192.0.2.10.51515: Flags [R.], seq.|
+-----------------------------------------------------------------------+
```

| Rule | Detail |
|---|---|
| **The text is exact** | It's tcpdump's own output, unchanged and copyable, in a monospace font. Nothing is reformatted or hidden |
| **Colour only** | Light colouring picks out `[S]`, `[S.]`, `[R]`, `[F]`, ICMP errors and retransmits. It can be turned off, and doesn't change the text |
| **The usual options** | `-nn`, `-e`, `-v`, `-vv`, `-X`, snap length, any interface including PPP, tunnels and `any`, and a normal BPF filter, checked first with `tcpdump -d` |
| **On the wire** | It sees packets whether or not the firewall drops them, since a capture sits in front of the firewall on the way in. A window on each side of the box shows what NAT did |
| **Also a pcap** | It writes a pcap alongside, for download, up to a size limit |
| **Scrolling** | Live, and scrolling back pauses it without stopping the capture |
| **Limits** | A capture stops at a packet, size or time limit. A busy interface can outrun the browser, so the window says when lines are skipped on screen, and the pcap still has them |
| **Who can use it** | The `capture` permission, and each capture is in the audit log, with its filter |
| **From anywhere** | Right-click an interface, address or connection to start a capture with the filter filled in |

Details are in `/tool/capture` in [settings/system.md](settings/system.md); the window's own rules are A-4326, A-4328 and A-4329. The same capture in the CLI is `/tool/capture`, and `tcpdump` itself is available in `/system/shell`.

## Generated from the schema

Windows are not hand-built per feature. The UI gets the schema from `/rest/schema` and renders it. A new field added to the schema appears in the form with no UI work, and an addon's windows work the same way (R-41). Custom components are for the special windows above, and for field types needing more than a text box, such as zone pickers.

The generated test T-UI-REACH holds this to every object of the product's schema: each field is drawn with the control its type needs and a value of it goes through the form and the real API and back, IPv4 and IPv6; each status field is drawn by its type, and each action is offered where its scope says (A-4260). No status value and no action's answer is drawn as JSON text, and no word of a table answer one character a column, each with a planted control (A-4665). How a list window keeps columns, how values, actions, references and Copy as CLI are shown, and how live data is asked for are A-4261 to A-4279.

What the schema says beyond a field's type is used too:

- **Names are picked, not typed.** A field that names something else (an interface, a zone, an alias, a service, a user, a pool) or takes offered words (protocols, ICMP types, TCP flags) is a picker of one or many: the live names with search, a zone as its chip, and what else the type takes typed in, such as a protocol number, an interface that does not exist yet, or `!name` to negate (A-4501).
- **A time zone is searched for, not remembered.** A text field with the format `timezone` (the clock's zone) is a picker: a debounced search over the zones by city, country, region, abbreviation (BST, CET, EST, in either season) or the zone's name, each choice written as `London, United Kingdom (GMT+1 BST, Europe/London)` with the clock in it now, and the zone's name stored; a name typed in full is kept. The zone list is generated from the image's tzdata and loads as a chunk of its own (A-4680).
- **A sensor can be ignored.** A sensor's row in `/system/health/sensor-reading` and an alarm about a sensor offer Ignore this sensor, which asks for a reason, stages an ignore row in `/system/health/sensor` for review and commit, and after the commit the alarms it had are gone, the sensor is listed as ignored with its reason, and an input with nothing wired to it shows no value (A-4682).
- **Alarms are acknowledged from their list (A-5460).** The health list's toolbar and a row's right-click menu offer Acknowledge for a live alarm and Unacknowledge for an acknowledged one, on every selected alarm (Ctrl or Command click adds a row, Shift click a range), with the alarm's id taken from the row and no confirmation, as it is undone by the other. Neither is offered to a user who may only read.
- **What a row rules out is not offered.** A field whose conditions fail is out of sight, and a value of a choice whose condition fails, such as `nptv6` on an IPv4 NAT row, is offered disabled with what it needs. The core refuses both anyway (A-4500).
- **References are shown by name.** A list's column of references shows the targets' names, a zone as its chip in its colour, and the stored id only in the hover (A-4502).
- **No empty columns by default.** A field the box reports a live value of (`effective-<field>`) shows that value in its place, a field column no row has a value in is left out until chosen, and a value the row makes plain, such as an address's network, is worked out in the page and marked so until the box says it (A-4503).

### Common and advanced fields

A window should not open as a mile of settings and their descriptions. Every form, an object's and an action's
arguments, opens with its common fields, and the rest wait behind the form's one Show advanced switch (A-4850). One
rule decides which is which, for every object and every action:

- **Common:** the required fields, `disabled` and `comment`, and at most **8** others that most users set the first
  time they make one: the address and the peer, the link, the on/off of a feature, the one filter.
- **Advanced:** everything else: protocol timers and retries, buffer and queue sizes, kernel and driver tuning,
  compatibility and interoperability switches, and options a box keeps at their defaults.

A form with 8 optional fields or fewer shows them all. A form with more names its common fields in one table
(`internal/schema/all/common.go`), and every other optional field is advanced; the older advanced table
(`sections.go`) still marks single fields of the forms the common table does not list. A field that holds a value is
shown whatever the switch says, so nothing stored is out of sight, and a section with nothing to show is not drawn.
`TestNoFormOpensFlooded` counts every form at its defaults and for each value of each field another field's
condition names (a NAT row's action, a backup target's type), and the tour counts the 20 busiest forms in the page.

| Kind of form | Common (beyond required, disabled, comment) | Advanced |
|---|---|---|
| Interfaces (ethernet, bridge, bond, VLAN, tunnels, VXLAN, veth, USB) | name, MAC, MTU, the link's speed and duplex, the tunnel's ends and underlay, the bridge's VLAN filtering and STP mode | offloads, queues, coalescing, timers, multicast tuning, outer header bits, driver flags |
| PPPoE and L2TP clients | user, password, IPv6, default routes, peer DNS, MTU, MSS clamping | LCP, IPCP and IPv6CP counters, keepalive, reconnect, multilink, compression, discovery |
| Addresses, DHCP and router advertisements | the address or pool, the gateway and DNS given, lease time, the RA's flags and DNS | lifetimes, renew and rebind, client identity, options rarely sent, statistics, compatibility |
| Firewall rule, NAT, mangle (cap 12) | name, action, addresses, aliases, protocol, port or service, logging; NAT's translation; mangle's one value set | ports and services of the source, marks, sizes, limits, time, TCP flags, connection state, hashing |
| Firewall settings, conntrack, policies | the default action, tracking, logging, offload, the table's size, the main timeouts | helpers, fragment and per-protocol timeouts, implicit rows, per-source limit tuning |
| Routing (routes, rules, BGP, OSPF, BFD, RPKI, filters) | the destination and gateway, table, VRF; a peer's AS, address, password, families, filters, hold time | capabilities, graceful restart, timers, next-hop handling, guards, kernel route metrics |
| Services (SSH, web, API, DNS, NTP, SNMP, HA) | port, listen address, who may connect, the certificate, the main mode and servers | algorithms, penalties, rate and connection limits, caches, hardening, conntrackd tuning |
| System (updates, backups, logging, notifications, certificates) | the channel, the target and its credentials, the log's destination, the certificate's names and source | retries, timeouts, queues, rate limits, ACME tuning |
| Containers and addons | image, command, network and addresses, start on boot, restart, memory | isolation, limits beyond memory, health probes, logging, updates |
| Tools' runs | ping: address, count, src-address, interface, use-dns, do-not-fragment; traceroute: address, protocol, src-address, interface, use-dns; bandwidth test: address, port, protocol, direction, duration, connections; DNS lookup: name, type, server, protocol, dnssec; capture: interface, filter, direction, save, count, duration, address, port, use-dns | everything else: interval, size, TTL, table, DSCP, timeouts, patterns, MTU discovery |

The exceptions to the cap of 8 are kept in the table beside it:

| Form | Cap | Why |
|---|---|---|
| `/firewall/rule` | 12 | a rule is its match: addresses, aliases, protocol and port are what nearly every rule sets |
| `/firewall/nat` | 12 | a NAT row is its match and its translation, both set on nearly every row |
| `/firewall/mangle` | 12 | a mangle row is its match and the one value it sets |
| `/system/user/ui-state` | none | the Remembered settings window replaces the generated form |

No section is named Advanced (A-4852). A section whose fields are all advanced is a named one, such as Timers, LCP or
Offload, and is drawn when Show advanced is on; the test that checks it keeps the reason for each such name (tuning
a box keeps at its defaults: timers, kernel and driver tuning, queue parameters, limits, protocol options, client
identity, caches and statistics).

### Actions and tools

An action runs in a panel inside the window where it is pressed, never in a dialog over the desktop (A-4854): an
object's actions in its General tab under their buttons, a list's under its toolbar, killing a connection in the
event's window. The panel is the action's name, its one Show advanced switch, its arguments (label, control and the
first sentence of the help under each, the rest behind a (?) button beside the name), Run (Run again after a run),
Stop while it runs, Copy as CLI (a tool's run is written as the CLI takes it, `/tool/ping 2001:db8::1 count=3`, from the schema's `runs` and `positional`, A-5560), and its answer right below. An action that disrupts or destroys asks in a bar inside
the panel; one with no arguments and no impact runs as it is pressed. Pressing its button again closes the panel.

An object's actions are one button and a More menu (A-5250 to A-5256), not a row. The button is the object's primary
action (the schema's `primary` flag, else the first action that disrupts and destroys nothing; none when every action
does), the rest are in More by their plain names, and the ones that disrupt or destroy come last after a divider in the
danger colour. They still ask before they run. One action alone is just its button. More is a menu button: Enter,
Space or ArrowDown opens it, the arrows, Home, End and typing move, Escape closes it and returns to the button. An
item the account may not run stays, disabled, with the reason on hover. The list's Actions menu is the same menu.
The Firewall window's kill asks in a bar under its buttons, and the menus' Add to alias and Ignore this sensor are
small windows of their own.

A tool (an object that stores nothing and has a run: ping, traceroute, the bandwidth test, DNS lookup, Wake-on-LAN)
is its run: its General tab is the run's panel, always there, with no save bar. Its result is typed under the form
(A-4855): ping's totals as cards (sent, received, loss, min, avg, max) over a table of its replies, traceroute's hops
as a table (each hop's loss and latency with repeat), the bandwidth test's averages and a row a second; read live
from the lines the box streams and replaced by the rows the run returns when it ends. The lines as they came are one
click away under the table. The Status tab shows the last run's values, ping's totals as cards, and leaves out every
value the run did not give. Ping or traceroute from an address opens the tool's own window with the address in, a
new window a run, so runs sit side by side, pop out and keep their place in a view.

## Content layout

Every window lays out its content the same way, the generated ones and the hand-built ones (A-4480):

| Rule | Detail |
|---|---|
| One spacing scale | Five steps, 2 to 16 px compact and 3 to 20 px comfortable, for every gap and padding inside a window |
| Panes | A tab's content has the same padding everywhere; its parts are spaced by the scale, never flush to the tab bar or indented beyond their neighbours |
| Cards | Facts and fields are grouped in bordered cards with a heading bar: a form's groups, event details' sections, a log line's message and fields |
| Labels | A label column is as wide as its longest label up to 15em, and a control follows it up to 34em, so a maximised window keeps each label beside its control |
| Buttons, tabs and chips | As wide as their label: never a fixed width, never cut with an ellipsis, and never a label ending in dots, which reads as cut. A button that opens a change for review says so beside it (the event details' Allow this, Block source, Add to alias). T-UI-3 checks every window kind (A-4546, A-4547) |
| Columns by the window's width | A container query on the pane, never the browser's width: 70em or more flows a form's fields down two columns; 30em or less puts each label above its control; cards sit side by side when two fit |
| Nothing sideways | A pane never scrolls sideways; a table, a grid, the terminal or tcpdump's output scroll inside their own box. A long address in a card wraps inside it |
| Colour | Sparingly, for meaning and finding, the word always written: actions (accept green, drop red, reject orange), state words in their tone, card headings in the accent, window icons tinted by kind (A-4489) |

The browser tour checks every window kind for text drawn over other text and for a pane that scrolls sideways, at several sizes and in the four modes, with planted controls (A-4488).

## Density and theme

| Setting | Options | Stored |
|---|---|---|
| Density | **Compact** (default) and **Comfortable**, switched live, no reload | Per user |
| Theme | **Light**, **Dark**, **System**, chosen in Preferences (user menu) | Per user |
| Default window size | **Small**, **Medium** (default), **Large**: a window opens at its kind's share of the screen, never beyond it; a size dragged to wins until forgotten (A-4945) | Per user, in ui-state |
| Row height in lists | **Compact** (24 px), **Normal** (the density's own), **Roomy** (38 px) | Per user, in ui-state |

**Compact targets:** table rows of 24 px, 12 px body text, 2 px to 4 px cell padding. A 1080p screen should show about 35 table rows in a maximised window. Comfortable uses rows of about 32 px and 14 px text.

Colours stay meaningful in both themes and for colour-blind users: state is never shown by colour alone.

A switch keeps one size in every state (A-4882): the track and the handle are the same off, on, hovered, focused and pressed, in both sizes and in every window and form, and its target is 24 by 24 pixels at least, made of a clear border round the track that is never painted. The library's rule for a checked or hovered switch sets the whole background and so filled that border with the colour, which made a switch grow when on and hide the first letter of its label; the track is held to the padding box.

## Component framework

Recommendation: **Ant Design**, as it's the one mature option with a built-in compact algorithm and dark algorithm that can be switched at runtime through design tokens. This is exactly the compact and comfortable requirement. It also has a dense table, tree, form and tabs suited to admin UIs, and an MIT licence. See the research notes in [platform-facts.md](../design/platform-facts.md) for the comparison.

| Part | Choice |
|---|---|
| Language | TypeScript, React |
| Components | Ant Design 6 |
| Window manager | Thin in-house layer on `react-rnd`, since we need windows opened from windows, per-user views, pop-out and a mobile fallback |
| Large tables | TanStack Table with TanStack Virtual, styled with the same tokens. The spike showed Ant Design's virtual table at 12 fps under 4x CPU throttle, against 125 fps. Sorting, ARIA, keyboard use, column resizing and column choice are ours to build |
| Graphs | uPlot, because it handles dense time series well and it's small. Small graphs in table rows are software canvases (`willReadFrequently`), the largest single speedup in the spike |
| Terminal | xterm.js |
| Build | Vite, in `ui/`. The output is committed in `internal/web/ui` and embedded in the Go binary; a repo test checks it was built from the sources as they stand (A-4241). No Node on the box |

**The strict CSP is a build step, not a setting.** The [UI spike](../../test/spikes/ui/RESULTS.md) got 0 violations through a 27-step tour of the components, but Ant Design's `zeroRuntime` alone gives 162 and a broken UI. It takes all of these:

1. Generate the CSS at build time for all four modes, from Ant Design's own style generators.
2. `cssVar: { key: 'fw' }` and `hashed: false`, so that CSS can address the components.
3. `StyleProvider` with a container outside the document, so its token variables never reach the CSP check.
4. `getPopupContainer` pointing at an element other than `document.body`, or Modal and Drawer write a `<style>` to lock scrolling.
5. `TextArea autoSize` and Watermark are banned, as they set a `style` attribute with no way to opt out.

Steps 1 and 3 rely on internals, so a minor upgrade could break them. **CI runs a CSP test over every component in use, and a violation fails the build.** That test is the browser tour T-UI-TOUR (A-4242): headless Edge against the real web process and core, with the server's own policy, a planted violation as its control, and the list of components read from the sources, each of which it must open. Mantine stays as the known way out: the spike showed the same frame rates and half the bundle, with density written by hand. Virtual tables need numeric sizes, so each window feeds its size to the grid.

## Long addresses

A full IPv6 address with a port is 46 characters in `2001:db8::/32`, and up to 47 in general, so tables are sized for it.

| Rule | Why |
|---|---|
| Address columns default wide enough for a full `[addr]:port`, and can be resized | About 40% of a compact table, in exchange for nothing being cut off when maximised at 1920x1080. A view remembers the resize |
| In a narrow column the start gives way, not the end | The interface id and port are what differ between rows, and a prefix is mostly the same |
| Hover shows the whole address, and copying gives it unbroken | The spike's clipboard test found a newline in the middle of a copied address |
| On a phone the table scrolls sideways, and a tap opens the details | There's no hover on a phone. Long press isn't tested yet |

## Live data

- One WebSocket per session (`/rest/events`) carries events, alarms, notices, commit and candidate changes, job progress and the safe-mode heartbeat's ping (A-3487, A-3478), and the live reads the windows show (A-4720).
- **Live reads are pushed.** A window that shows a live read (a list's live columns, a row's Status and Traffic tabs, the rules' counters, the dashboard, the network map, the top bar, the traffic graph's live range, the Firewall window's counts) subscribes to it on the socket by its REST path and the fields it shows; the core computes each read once each interval for every page and user of one group that watches it, and sends only what changed (A-4730 to A-4735). What is pushed is the REST read itself, computed in the core with the subscriber's rights, so a window shows the same values, refusals and withheld rows either way; after a commit the rights are read again, and a subscription whose read is now refused ends with the refusal. One read shown by several windows of a page is one subscription. A window that is not seen (closed, minimised, wholly covered, the page hidden, live updates paused) holds no subscription, so the box does no work for it. The window in front asks for its reads every second, one behind it every five (A-4642); a read nobody watches is not computed at all.
- **The log's tail is followed.** A log tail subscribes to its filter; the core holds one follow of logd for every page with that filter and sends new lines as they are written, four times a second, the newest 500 of a burst with the count of those left out, which the window says as a gap; a container's lines are left out and counted for a user without backup-secrets, as the read does (A-4736). Nothing searches the log once a second.
- **Polling is the fallback, and it is said.** While the socket is down, for a core that does not offer the push (its hello lists none), for a read the core will not push (a cap, too large), and in a pop-out (which holds no socket), a window polls as before: `?view=status` with only the columns it shows (`fields=`, A-4261), at most once a second, marked background, at a fifth of the rate behind (A-4642), not at all when not seen (A-4268); a log tail asks for what came after its last line, at a third of the rate after three quiet reads (A-4643). When the socket is back every read is subscribed again, once. The bottom bar says when the socket is down, as before.
- Parts of one page that show the same polled read share it (A-4641), and a commit forgets every shared reading.
- The top bar's readings (version, uptime, load, memory, temperature and the WANs) are subscriptions of the bar's own at its own cadence (the interfaces every 10 s, the resources every 15 s, the sensors every 30 s), and while the socket is down one read every 5 seconds in turns, 12 a minute, background; never while the page is hidden, live updates are paused or nothing is on show; the zones only at the start and after a commit. The load is the 1 minute load average over the processors, because the box gives no CPU usage percentage yet (A-4570 to A-4575).
- One WebSocket per session (`/rest/events`) carries events, alarms, notices, commit and candidate changes, job progress and the safe-mode heartbeat's ping (A-3487, A-3478).
- Status is polled: a visible window asks `?view=status` with only the columns it shows (`fields=`, A-4261), at most once a second, marked as background; a closed, minimised or fully covered window (one window in front holds it all, or is maximised) doesn't ask, to keep the box's load low (A-4268). Twenty live tables cause a hitch once a second in the browser too. The cost is measured against the budget below, and status moves into the core only if the budget is missed.
- The top bar's readings (version, uptime, load, memory, temperature and the WANs) are read by the bar itself: one read every 5 seconds in turns, 12 a minute, background, never while the page is hidden, live updates are paused or nothing is on show; the zones only at the start and after a commit. The CPU meter is the share of time the processors were busy, from the core's `cpu-usage` (worked out on the box from the change in the kernel's CPU counters since the last read, at least a second apart, so it costs the box nothing extra); the tooltip lists each processor's own figure and the 1, 5 and 15 minute load averages, labelled as load. A box that does not send usage (an older one) shows the 1 minute load average over the processors, labelled as load (A-4570 to A-4575, A-4723, A-4790).
- A log tail asks `/log` for what came after the last line it has, in the same way.
- If the WebSocket drops, the UI shows it immediately and reconnects. If safe mode was on, the UI says whether it reverted.

## Safe mode in the UI

- The toggle is in the top bar, off by default, and never hidden by a window.
- When on, the top bar stays highlighted and shows commits made, plus the guard's state.
- Turning off gives two choices: keep the changes or revert them.
- A second tab in the same session shares the same state. Other users see that safe mode is held, and by whom.

## Commit flow

1. Edits stage in this session's candidate. The bottom bar counts them.
2. **Commit** applies straight away if nothing's disruptive and there are no warnings. Otherwise, it opens the review window first: changes, impact ("this will flap ether3"), lint results, and a preview of compiled output, with acknowledgements for any warnings.
3. **Diff** opens that same window whenever you want to look first, and it's where to add a commit message.
4. Progress and result show in the bar. Failure explains what happened and that it was reverted.
5. **Auto-commit** is a toggle in the bar, per session, starting from the `commit-mode` preference (D-05). On, each saved change that validates is committed at once through the same pipeline, through `PATCH /rest/session` and `POST /rest/commit` as the CLI does. One that doesn't validate yet stays counted in the bar with why, and a confirm or a warning still opens the review window. The bar shows auto mode for as long as it's on. See [03](03-config-and-commit.md#auto-commit).

Any window with a pending field shows it immediately, in every window, because they share one state store.

## Login

The login is the interface's own page, through the web process's `/login` with a JSON body, and the same checks as the page without script, which stays at `/login` (A-4243). Before anyone logs in, `/login-info` gives the box's name, the login banner, whether the core answers, and the box's clock. The steps after the password follow what the core says the session owes: the second factor's code, TOTP enrolment, or a new password (A-4244). Every refusal of a name, password, address or lockout reads the same. The clock check compares the box's clock with the browser's on every answer and the event socket's ping, and says so above 30 seconds (A-4245). A warning before the idle limit offers to stay logged in (A-4246).

When the core doesn't answer, the page says so, and that SSH and the console have the rescue commands, and tries again by itself.

The page is a centred card on the interface's background: the Flintwall mark, the box's name (the product's name until the box has one), the step's title, then the form (A-4560). The mark is drawn inline as SVG in the theme's own colour, light or dark, following the user's theme choice and, until there is one, the browser's, so the login needs no request beyond the bundle's first load and the strict policy has nothing new to allow. The fields have visible labels and the attributes a password manager reads (`username`, `current-password`, `one-time-code`), the first field has focus, Enter submits, the buttons span the card, and every target is at least 24 px (A-4561). A wrong name or password, a rate limit, a busy or full box and a core that does not answer each show their own message above the form, in a banner that announces itself to a screen reader, and the card's top stays where it is (A-4562). The page before the first answer holds the same card with the mark and a spinner, so what comes in after it does not move what is there (A-4563). The second factor, enrolment and the forced password change use the same card. The page without script is the same card, drawn from a stylesheet file, with the mark inline, and it follows the browser's colour scheme (A-4564). The tab's title is "Flintwall", or the box's name then " - Flintwall" once it is known (A-4565).

The site's icon is the mark (A-4566): `/favicon.svg` follows the browser's light or dark scheme, with a 32 px PNG, an `.ico` of it and a 180 px touch icon (the light mark on a dark tile, since a PNG cannot follow a scheme), and `theme-color`, linked from every page the web process serves: the login, the interface, a pop-out, the box's own reference pages, the pages without script and the error pages. The icons are made from the brand mark by the UI build (`ui/scripts/icons.mjs`, which the build checks), embedded in the web process and served whether or not the interface is built in, as same-origin images with a day's cache, so the policy is unchanged (A-4567).

## Phones and small screens

Below a set width, the UI drops windows (D-11):

- Each window opens full screen, with a menu and a window switcher.
- Same components and data, with comfortable density forced.
- Safe mode and commit stay available.

The aim is emergency use, not everyday configuration.

## Security

- No external resources. Fonts are bundled. CSP allows same-origin only.
- All data is rendered through React's escaping. No HTML from the box or from addons is ever rendered as HTML, since hostnames and comments can be attacker-controlled through DHCP.
- One component shows every text value. For a value the schema marks `untrusted` (from a neighbour, a DHCP client, a PPP server, a container, a feed) it also removes bidirectional controls and zero-width characters before showing it. No link is ever built from a value the box sends, except to a path of the UI itself. A CSV export starts any cell that begins with `=`, `+`, `-`, `@`, a tab or a carriage return with `'` (A-3464).
- Addons supply a schema, never code (see [07-addons.md](07-addons.md)).

## Accessibility and language

Keyboard navigable, with proper ARIA from Ant Design. English in v1, but strings go through a translation layer from the start, since open source projects get translation offers. Schema help text is included. Each window and field links to its page in the user docs, for the box's own version, opened in a new tab (A-1367). The link always stays on the address the page was loaded from, `/docs/<version>/reference/objects/<path>/#<field>` (an IP address or a name; the docs site's own base is a placeholder under `.invalid`, A-4373). The image carries the built docs site, which the web process serves at that address with no internet (A-4373, A-4590 to A-4596): behind a session, read-only, under the box's own policy (the search page alone adds `'wasm-unsafe-eval'`), with every object's page and an anchor on each field's name. Where an image has no docs, or the site has no page for an object (an addon's), the box answers with a reference page it draws from its own schema: the interface's own page, under the same policy, so the CSP is unchanged (A-4373).

## Performance budget

| Metric | Target |
|---|---|
| Compressed UI bundle | Under 1.5 MB, loaded in stages |
| First usable window, on LAN | Under 1 s |
| 20 open windows | Stays responsive |
| Load on the box for 5 open windows | Under 1% of a core on the reference hardware |
| The zone matrix's read | Well under 200 ms on the reference hardware |

**What a window reads first** (A-4548, A-4549): the Firewall rules window reads the matrix, the rule list and the rules' status at once, not one after another; the matrix window and the rules window share a matrix read under way or under a second old (by candidate), and a poll never starts while its last read is still running. The matrix itself reads the box's set names once (a terse listing, no elements), only the live sets a pair needs that the table has, four at a time, and each rule's pairs once: on the reference box it took 607 ms and takes about 120 ms (the same code timed with the real nft), its answer unchanged.

## MCP

The box can be driven by an AI assistant through the Model Context Protocol (D-81, A-5600 to A-5608). It is a second way into the same API, not a second API.

**What it is.** A stateless `POST /mcp` on the API listener, protocol version 2026-07-28 (no sessions, no handshake, no stream). The server is ours: a small protocol layer on `net/http` in `internal/mcp/proto`, with the tools, resources and prompts in `internal/mcp`. It is built into `flintwall-web` and the core; there is no MCP SDK in the image or the main module. It is off by default: `/system/service/api` has `mcp` (live), and turning it on while the API service is disabled is `E-WEB-12`, with nothing applied. With `mcp` off, with the API service off, or on the web service's own socket, `/mcp` is a plain 404 that does not say MCP could be there, and the answer comes before the Origin check (A-5601).

**What it does not do.** Tasks, sampling, roots, logging, subscriptions, progress, server-sent events, pagination and the `Mcp-Param-*` headers are left out. A GET is 405. Anything that would hold a connection open or need server state is a poll instead: `fw_status`, `fw_alarms`, `fw_job`. The REST routes that no tool serves are listed with a reason in `catalog.Excluded` (the event socket, the terminal and shell, sessions and second factors, the sealed export, the managed layer, downloads), and a test holds the list to the OpenAPI document (A-5604).

**Auth.** The caller sends an API token as `Authorization: Bearer`. `flintwall-web` moves it to the internal header, as for `/rest/`, and the core resolves it with the same function REST uses (`bearerActor`, A-5602). So lockout, `allowed-from`, scope, permissions and the audit's token name are the REST API's, and a token never exceeds the user it belongs to. There is no session: each request stands alone, a cookie alone is a 401, and a token with a cookie is a 400. Every write names its candidate by handle (`candidate`), because nothing remembers one between requests. Tools run the REST handlers in-process as the caller's own actor (A-5603), so a permission or scope refusal, an audit line and an error code are REST's.

**Deviations from the protocol's authorization section.** The tokens are static opaque bearer tokens made on the box. There is no OAuth server, no authorization-server discovery and no protected-resource metadata. A missing or bad token is a 401 with `WWW-Authenticate: Bearer`, the one thing the client needs to be told.

**The tools, resources and prompts.** 28 tools (`fw_*`) cover status, reading, candidates, staged edits, actions, jobs, validate, commit, rollback, safe mode, history, audit and traffic. The catalogue is derived from the live schema registry, so a new object or setting needs no MCP change, and `internal/docgen` writes the reference from it: see the [MCP reference](../../site/content/reference/mcp/_index.md). Resources are the schema (`flintwall://schema`, `flintwall://schema/{path}`), the readable configuration (`flintwall://config/{path}`, read through REST, so held to what the token may read) and the documentation (`flintwall://docs/{workflow,impact,codes,tools}`). Prompts are `review-pending-changes`, `diagnose-connectivity` and `add-firewall-rule` (A-5607). An action whose result is a file (a backup, a capture, a list of leases) cannot hand it over: MCP carries no downloads, so the answer says so in a `note`, with the file's name, size and hash and no ticket link, and the user fetches the file in the web UI or runs the same action in the CLI, which saves it (A-5718).

**The confirmation model (A-5605, A-5606).** An assistant may stage anything its token may. A step that reaches the box (`fw_commit` that is not a dry run, `fw_rollback`, `fw_safe_mode` other than a heartbeat, `fw_action` on actions that disrupt or destroy, `fw_delete`) answers `input_required` with a summary: the rows, the field changes, the highest impact and the warnings being accepted, from a dry run of the real pipeline. The client asks the user, and the retry acts only on accept with the confirm box ticked, and only if what was bound still matches (the candidate's digest and the running revision for a commit, the running revision for a rollback, who holds safe mode for safe mode). The commit and the rollback it then makes carry what was bound (`expect-digest` and `expect-revision`), and the engine compares them again inside the commit under its own locks, so a change landing between the retry's check and the apply is refused too, E-COMMIT-2 or E-COMMIT-3, with nothing applied (A-5720). Staging a removal (`fw_delete`) and safe mode have no such engine check: the first only stages, and what it stages is bound again at the commit; safe mode's holder is checked on the retry only. A confirmation of one diff cannot authorise another. A client that cannot ask gets an error naming the candidate and pointing to the web UI, and nothing is applied. The signing key is 32 random bytes made at start, held in memory only, and never logged or stored; a restart ends every confirmation in flight. Each is bound to the token, the tool and the arguments, expires after five minutes and is used once.

**Errors.** A REST problem comes back as a tool result with `isError`, a text summary and `structuredContent.problems` carrying the REST `code`, `path`, `field`, `severity` and `message`, so codes (`E-...`) are the ones in the settings catalogue. Protocol faults are JSON-RPC errors: `-32600` bad request, `-32601` unknown method, `-32602` bad parameters (an unknown tool, an unknown resource and a malformed call, with HTTP 200), `-32020` a header that disagrees with the body, `-32021` a missing capability, `-32022` an unsupported version. A wrong Content-Type is 415 and a wrong Accept is 406; a body over 1 MiB is refused; a tool reply over 4 MiB is refused with a pointer to the limit.

**Security.** The Host check, Origin check, rate limit, connection limits and TLS are the API service's own, on a port it shares with the web service too, where a request to `/mcp` is the API's (A-1565). The Origin must match the Host when one is sent. A valid token is held to the API's per-token request rate (`token-request-rate`, `token-request-burst`), REST and MCP counted together: over it, 429 with `Retry-After` (A-5711). Tool descriptions and annotations are advice to the client and are never relied on: the gate is the confirmation above and the token's own permissions.
