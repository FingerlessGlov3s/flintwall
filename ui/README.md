# The web interface

The browser side of Flintwall's web UI ([docs/spec/06-webui.md](../docs/spec/06-webui.md)). There is no Node on
the box: the built interface is committed in `internal/web/ui`, which the web process embeds and serves.

```sh
cd ui
npm ci                            # exact versions, from package-lock.json
npm run typecheck                 # types, of the app and of the tests
npx vitest run                    # unit tests: window geometry, the window manager, the text sanitiser, the form mapping
node scripts/build.mjs            # build into internal/web/ui; commit the result with the sources
node scripts/build.mjs --check    # build into a scratch directory and compare byte for byte
```

A change under `ui/` without a rebuild fails `go test ./test/repo` (A-4241), which needs no Node.

The browser tour, T-UI-TOUR, runs the built interface in headless Edge against the real web process and core, on
IPv4 and IPv6, and fails on any Content-Security-Policy violation (A-4242). It needs Node and Edge:

```sh
FLINTWALL_UI_TOUR=1 go test ./internal/web -run TestUITour -v
```

Screenshots go to a temporary directory, or to `FLINTWALL_UI_TOUR_OUT` if set (outside the repo).

The generated test that every field is reachable, T-UI-REACH (A-4260), renders the interface's own form for every
object and field of the whole product schema and sends a value of each through the real API on a test core, IPv4
and IPv6; every status field and action is checked too. Its offline checks (`src/reach/`) run with `npx vitest run`;
the live part needs the box the Go test starts (about two minutes):

```sh
FLINTWALL_UI_REACH=1 go test ./internal/web -run TestUIReach -v
```

The tour also drives the Firewall, Log, event details and address windows (M8 step 3) against a stand-in of the
firewall's and the log's views in the tour box (`internal/web/fwtour_test.go`); `go test ./internal/web -run
TestTourFirewallStandIn` checks that stand-in without Node.

It also drives the step 4b windows, the terminal, tcpdump, traffic graphs, the dashboard and the network map
(`e2e/special.mjs`), against a stand-in of the interfaces' view, `/tool/capture`, a seeded traffic history and a
CLI on the terminal socket (`internal/web/specialtour_b_test.go`); `go test ./internal/web -run
TestTourSpecialStandIn` checks that stand-in without Node.

The terminal is xterm.js, which writes style elements and style attributes the policy refuses; `src/special/term/
cspShim.ts` turns the ones its own chunk writes into CSSOM (A-4323), and the tour checks its colours under the
policy. Graphs are uPlot. These windows are registered by kind too (`src/special/register-b.ts`).

Step 4a's windows (Diff and commit, History, Firewall rules, the zone matrix, the simulator, the alias lookup) and safe
mode are in `src/special/`, registered by kind (`src/wm/kinds.ts`). The tour's part for them is `e2e/tour-special-a.mjs`:
the commit flow, auto-commit, History and safe mode (T-SAFE-2) against the real core, the firewall's matrix, chains and
simulator against the stand-in in `internal/web/specialtour_test.go`. `FLINTWALL_UI_TOUR_ONLY=special` runs only that
part, for working on it; it never prints TOUR PASSED.

Step 5's part (`e2e/views.mjs`) drives views, pop out, the context menus, Ctrl+K, pinned and recent windows, alerts
(against an alarm stand-in in `internal/web/viewstour_test.go`; `go test ./internal/web -run TestTourViewsStandIn`
checks it without Node), docs links, the live-update pause, density at 1080p and 24 px targets, then runs axe-core
over the shell in both themes and a keyboard-only pass. axe-core is a dev dependency only: the tour hands its source to
the page through the browser's debugging protocol, and the bundle never carries it. `FLINTWALL_UI_TOUR_ONLY=views`
runs only that part, for working on it; it never prints TOUR PASSED.

Right-click menus come from one registry (`src/ctx/`): a window names what was clicked, and each kind of thing's items
are registered once (`src/ctx/providers.ts`). Views are in `src/views/`, pop out in `src/pop/`, the search in
`src/search/`.

Country flags are the flag-icons package (MIT), one SVG file a country, built into `assets/` and loaded only when
shown; its licence is in `licences.txt` beside the page, as for every package the bundle carries.

Strings the interface writes go through `t()` in `src/i18n.ts`, from `src/strings/en.ts`. Every value from the box
is shown through `src/text/Text.tsx`. Invisible or direction-changing characters in the sources are written as
escapes, never as the characters (A-4252).

## M8's last step: the T-UI tests, the topology, scale, the budget and other engines

- `e2e/tui.mjs` is the tour's part for T-UI-2, 3, 6, 11 and 12 (drag, resize and stacking by the mouse, a view's
  geometry in a second browser, the menu across sessions, screen sizes, every window kind in the four modes, scripts
  refused by the policy, hostile host names, icons, zone colours). `FLINTWALL_UI_TOUR_ONLY=tui` runs only it.
- `e2e/history.mjs` is the tour's part for T-UI-20: the Firewall window's two tabs, History and Connections (A-4721).
  The History's rows come from one view, `/firewall/history`, which the core merges from the connection log and the
  packet log (`internal/fwhist`); the page does no merging, follows new rows on the event socket (kind `history`) and
  never reads the History on a timer. It checks one row a decision, the details' Kernel log, open and ended
  connections, the kind chips, a range of one's own, the empty state, the layout in both themes with axe, and the
  rules' last hit (A-4722) in the rules window and the list. `FLINTWALL_UI_TOUR_ONLY=history` runs only it. The
  left menu's Log is the System log.
- `e2e/uxe.mjs` is the tour's part for T-UI-17 (a rule shown or edited from an event, the Why tab, the simulator and the address window; the address window's cards at five sizes in both themes with axe; the list's flags column). `FLINTWALL_UI_TOUR_ONLY=uxe` runs only it.
- `e2e/topology.mjs` configures the reference topology (`internal/testbox/reftopo`, the CLI's own lines) through the
  interface's forms alone, then opens every object's window: `FLINTWALL_UI_TOPO=1 go test ./internal/web -run
  TestUITopology -timeout 40m` compares the export with the CLI's on IPv4 and IPv6. The script also takes a `proxy`
  and a URL, for a real box.
- `e2e/scale.mjs` is T-UI-5, 10,000 live rows: `FLINTWALL_UI_SCALE=1 go test ./internal/web -run TestUIScale -timeout
  90m`; `FLINTWALL_UI_SOAK=60m` makes the memory soak the full hour (10 minutes by default).
- `e2e/uxb.mjs` is T-UI-UXB, the checks on the reference topology (references by name, an address's
  network, values a row rules out, pickers, Add filled in), with screenshots of the firewall, NAT, routes and address
  windows in both themes at 1366x768 and 1920x1080: `FLINTWALL_UI_UXB=1 go test ./internal/web -run TestUIUXReview
  -timeout 25m`.
- `e2e/budget.mjs` measures the performance budget against a box (bundle, first window, 20 windows, the box's load).
- The tour runs in Playwright's Firefox and WebKit too: install them outside the repo
  (`PLAYWRIGHT_BROWSERS_PATH=<scratch> node node_modules/playwright-core/cli.js install firefox webkit`) and run the
  tour with `FLINTWALL_UI_BROWSER=firefox` (or `webkit`) and the same `PLAYWRIGHT_BROWSERS_PATH`.

## Content layout (A-4480 to A-4489)

- `src/styles/layout.css`, loaded last, is how every window lays out its content: the spacing scale (`--fw-sp-1` to
  `--fw-sp-5`), tab panes (`.fw-pane`), cards (`.fw-card`, `.fw-card-head`, `.fw-card-body`, `.fw-cards`), label and
  value lists with a capped label column (`.fw-dl`), and the generated form's columns, which come from a container
  query on the pane, never the browser's width. A new window uses these classes rather than its own spacing.
- A list field is `src/windows/TagInput.tsx`, chips with a box for the next value; never a text area (A-4486).
- Esc is `src/shell/esc.tsx`: a window with changes not saved calls `setUnsaved`; a control that uses Esc itself
  calls `preventDefault` so the window stays (A-4481).
- A log line's window is `src/fw/LogLineWindow.tsx` (kind `logline`, A-4487).
- The reference page the box draws itself for help links, while the docs site is not published, is
  `src/docs/RefPage.tsx`, at `/docs/<version>/reference/objects/<path>/` (A-4373).
- `e2e/ux.mjs` is the tour's part for these: Esc, the event header, Related rows, the log line window, the menu's
  groups and the help links, on both families. `FLINTWALL_UI_TOUR_ONLY=ux` runs only it; it never prints TOUR PASSED.
  T-UI-3 in `e2e/tui.mjs` also looks for text over other text and for panes that scroll sideways (A-4488).

## The top bar's readings (A-4570 to A-4579)

- `src/topbar/` holds them. `model.ts` is the pure part (what each status field becomes, the temperature's level from
  the sensor view's limits, which interfaces are WANs, what fits the room); `feed.ts` is the one timer that reads (one
  read every 5 seconds in turns, 12 a minute, background, paused with the rest, stopped when the page is hidden or
  nothing is shown); `Status.tsx` draws them and the Box status popover. Strings are `src/strings/en-topbar.ts`, styles
  `src/styles/topbar.css`. The values come from `/system/resource` (version, uptime, cpu-load, cpu-count, memory-total,
  memory-free), `/system/health/sensor-reading` and `/interface` with the zones whose role is wan; the CPU meter is the
  load average over the processors, not a usage percentage (the box has no such field).
- `e2e/topbar.mjs` is the tour's part for them, with a stand-in for the four reads whose values the checks know:
  `FLINTWALL_UI_TOPBAR=1 go test ./internal/web -run TestUITopBar -timeout 20m`. It checks the values against the
  stand-in, a missing reading being left out (not zero), the levels, the collapse at seven widths, the popover, axe,
  24 px targets, pause-all, and the bar's cost (reads in a minute, page time with the bar reading and paused).
## Window sizes and list columns (A-4540 to A-4551)
- A window's size by hand is kept per kind (`wm.resized`, ui-state's `window-sizes`); Reset window positions forgets
  them. Choices a window keeps for the user, such as the rules window's Show implicit rows, are ui-state's `options`
  (`optionOf`, `setOption` in `src/api/stores.ts`).
- Merged list columns and a list's default columns come from the schema (`merged`, `list-columns`);
  `src/schema/merged.ts` draws a merged cell. A field with `show-when` (reject-with) is blank where it does nothing.
- A generated window's icon is by its path, from `src/shell/pathicons.json` (`go test ./test/repo -run
  TestEveryObjectHasAWindowIcon` holds every object of the schema to one).
- `e2e/uxc.mjs` is the tour's part for these (T-UI-16): `FLINTWALL_UI_TOUR_ONLY=uxc` runs only it; it never prints
  TOUR PASSED. T-UI-3 in `e2e/tui.mjs` also looks for a cut or dotted button, tab or chip label in every window kind.

## Live reads pushed over the event socket (A-4720, A-4730 to A-4738)

A window that shows a live read asks for it with `useLive(url, on, everyMs)` (`src/api/useLive.ts`). While the event
socket is open and its hello offers the push, `src/api/push.ts` holds one subscription a read for the whole page and
applies the core's patches; otherwise the hook polls the REST read as before (socket down, a pop-out, a core that
does not push, a read the core refused). A log tail uses `watchLog` (`src/fw/data.ts`). The protocol is in
`docs/design/m8-ready/events-ui-state.md`, the core's side in `internal/commit/pushhub.go`.

- vitest: `src/api/push.test.ts` (the manager), `src/fw/pushtail.test.ts` (a line pushed and read is one line).
- The tour's push step is `e2e/push.mjs` (`FLINTWALL_UI_TOUR_ONLY=push`). The tour's checks of the polling path
  switch the push off for the page with `window.__fw.push.off(true)` (kept for the tab in session storage);
  `e2e/topbar.mjs` and `e2e/scale.mjs` run on the polling path for the whole script.
- `e2e/loadprobe.mjs` counts the socket's frames by direction and type as well as the requests.

## Structured data and paged answers (A-4660 to A-4670)
- Structured data is drawn by `src/data/DataView.tsx` (records as named values, lists of records as tables, lists of
  words as chips, deeper data as a tree that opens) and written as words by `wordsOf` in `src/text/sanitize.ts`;
  nothing from the box is shown as JSON text. A table answer is `src/data/PagedTable.tsx`; an action's paging
  arguments (`paging` in the schema) are the table's, never form fields.
- Hand-drawn status tabs are registered by path in `src/statuspanels/panels.ts` (the disk and processor windows).
- The web UI settings window, which `/system/user/ui-state` opens, is `src/special/uistate/` (kind `uistate`,
  `src/special/register-d1.ts`).
- `e2e/uxd1.mjs` is the tour's part for these (T-UI-17), with the disk's status and a long alias from the tour box's
  stand-in (`internal/web/uxd1tour_test.go`): `FLINTWALL_UI_TOUR_ONLY=uxd1` runs only it; it never prints TOUR PASSED.

## Actions inside the window and Show advanced (A-4850 to A-4856)
- A form has one Show advanced switch (`AdvancedToggle` in `src/windows/Form.tsx`, its key `SHOW_ADVANCED` in the
  form's choices) and every section a chevron toggle in its head; there is no switch a section. Which fields are
  common is the schema's (`advanced`), from `internal/schema/all/common.go`.
- Every action runs in `ActionPanel` (`src/windows/Actions.tsx`) inside the window where it is pressed; there is no
  action dialog. A tool's run (an object with no fields and a `run` action) is its window's General tab.
  `ActionForm` draws the arguments, each with the first sentence of its help (`firstSentence` in
  `src/schema/form.ts`) and the rest behind a (?) button.
- A tool's result is `src/windows/ToolResult.tsx`, read from the streamed lines by `src/windows/toolparse.ts` with
  the core's own patterns.
- vitest: `src/uxf1.test.tsx`. The tour's part is `e2e/uxf1.mjs` (T-UI-22, `FLINTWALL_UI_TOUR_ONLY=uxf1`): ping run
  inline, a dialog watch over every action with arguments (with a planted dialog as its control), the 20 busiest
  forms counted against the cap, and the windows at 1366x768 and 1920x1080 in both themes with the layout checks and
  axe. The tour's core draws the product's own declarations as the product does (`all.Sectioned`).

## The rule form (A-4900 to A-4904)
- A rule's form has Source and Destination sections drawn side by side (`fw-section-pair` in `src/windows/Form.tsx`: a Source
  section followed by a Destination section; stacked in a narrow pane). Which fields are in them, and their order, is the
  schema's (`regroup` in `internal/schema/all/sections.go`), not the page's.
  The rule's General section holds the name, action, family and protocol (comment last), and its card of the rarely set
  matches is More matches, drawn only with Show advanced. An offered word that is easy to mistake for something else
  (the protocol `ipv6`) has a note in the type's `offer-help`, drawn beside the word by `src/windows/Pickers.tsx`. The tour's part
  is `e2e/uxr1.mjs` (T-UI-33, `FLINTWALL_UI_TOUR_ONLY=uxr1`); vitest `src/schema/uxr1.test.tsx`.
- The Firewall rules window has the action in its own column; a pair's table has fixed columns (`src/styles/special-a.css`). A
  from zone's or a pair's whole header row toggles it (`useRowToggle`, `rowClickToggles` in `src/special/rules/RulesWindow.tsx`).
- vitest: `src/uxg1.test.tsx`. The tour's part is `e2e/uxg1.mjs` (T-UI-24, `FLINTWALL_UI_TOUR_ONLY=uxg1`).

## The live traffic table (A-4930 to A-4934)
- /tool/traffic's window draws the stream's `table` values (`src/windows/TrafficResult.tsx`, rows and sorting in `trafficrows.ts`); the result is not a scroll area, the window's pane is. The tcpdump window keeps its text, with a line count and Clear. The Tools menu's Network tools group is made from the schema's /tool paths, the capture among them (`src/shell/LeftMenu.tsx`).
- vitest: `src/uxg2b.test.tsx` (its fixture `src/fixtures/traffic-table-lab.json` is the real helper's output, from `go test ./test/net -run TestToolTrafficTableForTheWindow` on a net VM). The tour's part is `e2e/uxg2b.mjs` (T-UI-26, `FLINTWALL_UI_TOUR_ONLY=uxg2b`) against the tour box's traffic stream (`internal/web/specialtour_b_test.go`); it never prints TOUR PASSED.

## Top bar and user menu (A-4940 to A-4947)
- The top bar's tooltips are `src/topbar/Tip.tsx` (a heading, aligned rows, the hint last). The bar's meter rules are repeated, keyed on the bar's containers, at the end of `src/styles/ux-g3.css`, because the data meter of `ux-d1.css` shares their class names.
- The user menu's Preferences and Change my password are the kinds `prefs` and `mypassword` (`src/special/register-g3.ts`, `src/special/prefs/`). The theme control is in Preferences only; a tour part that needs a theme uses `e2e/theme.mjs`.
- A window's default size is `defaultSize` in `src/wm/geometry.ts`: the kind's base, scaled by the desk and by the size preference (`pref.window-size` in ui-state's options, as `pref.list-rows` is the row height).
- `e2e/uxg3.mjs` is the tour's part for these (T-UI-27): `FLINTWALL_UI_TOUR_ONLY=uxg3` runs only it; it never prints TOUR PASSED. The tour box has a `viewer` group and the user `gina` for the password window.

## The left menu's Settings tree (A-4960 to A-4965)
- The Settings tree is `composeMenu` in `src/schema/menu.ts` over `buildTree` (`src/schema/tree.ts`): what leaves it (`leftOut`), the VPN and tunnels and Services groups, the Firewall's headed parts and the short child names are all there, as data. `src/fixtures/menu-paths.json` is the product's paths and titles, kept true by `go test ./internal/web -run TestMenuPathsFixtureIsTrue` (`FLINTWALL_UPDATE_MENU_PATHS=1` rewrites it); `src/uxh1.test.ts` proves every path is still reachable.
- `e2e/uxh1.mjs` is the tour's part (T-UI-28): `FLINTWALL_UI_TOUR_ONLY=uxh1` runs only it; it never prints TOUR PASSED.

- A window's content-sized default (A-5001): `src/wm/sizehint.ts` is the hook, `src/windows/sizewant.ts` answers for lists and forms, `WindowManager.fitContent` is what the matrix and the map call once their data is in. `e2e/uxh3.mjs` is the tour's part for lists, the special windows and the narrow and wide screens (T-UI-30): `FLINTWALL_UI_TOUR_ONLY=uxh3` runs only it; it never prints TOUR PASSED.

## Window titles and chrome (A-4980 to A-4989)
- A generated window's title is `titleOf` in `src/wm/store.ts`: the menu's name (`wm/titles.ts`, set as the schema loads), then the row, its name or a summary of its key fields (`src/windows/rowsummary.ts`), never its id; `subtitleOf` is the CLI path beside it. A special kind gives `subtitle` in its registration. The title bar draws a slot (`#fw-slot-<id>`) that the object window fills with the Enabled switch (`HeaderEnabled` in `src/windows/ObjectWindow.tsx`), the object's `disabled` field; the form leaves it out (`headerFields` of `FormView`).
- Which tabs a window has, and the bottom bar's two groups (`foot-form`, `foot-links`), are in `ObjectWindow.tsx`. How sections are ordered, folded and named is the schema's: `groupOrder`, `fold`, `toEnd`, `groupTitles` and `regroup` in `internal/schema/all/sections.go`, and the tour core draws them as the product does (`all.Sectioned`).
- vitest: `src/uxh2.test.tsx`. The tour's part is `e2e/uxh2.mjs` (T-UI-29, `FLINTWALL_UI_TOUR_ONLY=uxh2`); it never prints TOUR PASSED. The tour box declares the tunnels, the VLAN, the notification, Wake-on-LAN and the addon settings for it (`internal/web/uxh2tour_test.go`).

## The dashboard's cards (A-5060 to A-5063)
- The dashboard's cards are compact tables and gauges (`src/special/dash/Dashboard.tsx`, styles at the end of `src/styles/ux-h3.css`); a gauge is `Gauge`, a `role="meter"` with a name, range, value and text. Brand and protocol casing for any label built from a name is `src/schema/words.ts` (`labelOfSegment`, `lowerFirst`, `upperFirst`, `canonical`); add a new brand there. `src/casing.test.ts` scans the catalogue, the schema titles and the composed menu for wrong forms (`wrongCase`).
- `e2e/uxdash.mjs` is the tour's part for them (T-UI-32): `FLINTWALL_UI_TOUR_ONLY=uxdash` runs only it; it never prints TOUR PASSED.
