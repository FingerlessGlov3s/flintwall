# M0 UI spike: results

## Recommendation

**Keep D-24 with two changes: use TanStack Table and TanStack Virtual for large tables instead of Ant Design's virtual table, and treat strict CSP as a build step rather than a setting.**

| Part | Verdict |
|---|---|
| Window manager on `react-rnd` | **Holds.** Drag, resize, z-order, views and off-screen protection all pass. It needs `enableUserSelectHack={false}`, or react-draggable writes a `<style>` element |
| Ant Design, for everything except big tables | **Holds, with hardening.** Clean under the strict CSP, but only with the five steps below. The `zeroRuntime` setting alone doesn't work |
| Ant Design's virtual table | **Replace.** It holds 60 fps on this workstation, but it is limited by script, and falls to 12 fps at 4x CPU throttle. The TanStack grid holds 125 fps there |
| Mantine fallback | **Viable, and not needed now.** Same frame rates (it uses the same grid), half the bundle, also clean under the CSP once its `<style>` paths are avoided. Density would be hand-written for every component. Keep it as the known way out if the Ant Design hardening breaks in an upgrade |
| uPlot, canvas sparklines | **Hold.** Sparklines must use `willReadFrequently: true`, which was the largest single performance fix in this spike |

The spec already names this grid as the alternative ("TanStack Table with TanStack Virtual if that proves too slow"), so this is the spec's own branch being taken. The cost is that the grid becomes ours: only sort and virtual scrolling are built here. Column resize, the column chooser, keyboard navigation and ARIA are still to do, and the spec's "proper ARIA from Ant Design" won't cover it.

I didn't change the spec. Suggested changes are at the end.

## The test machine flatters everything

Ryzen 9 7950X3D, RTX 5080, 64 GB, a 2560x1440 143 Hz display, Windows 10, Edge 156, headless unless stated. It is much faster than a typical admin's laptop, so **the throttled rows matter more than the 1x rows.**

`requestAnimationFrame` tops out at about 125 fps here (see the control). Read 125 as "at the ceiling". The timer quantises to 8 ms steps, so p5 values land on 125, 62, 42 and 31 rather than in between. "% over 17 ms" is the fairer test of a 60 fps target.

## Frame rate

**How:** rAF timestamps inside the page for 10 s, during a programmatic scroll at a fixed 2,880 px/s (120 compact rows a second), with the 1 s timer changing 500 rows, 60 of them on screen. Three runs per case, two for the window cases. Median of the medians, lowest p5, highest worst frame. Each run also confirms that the updates ran (10 ticks) and that the rows changed. All runs had 0 CSP violations and 0 errors.

**Controls:** an empty page reads 125 fps, worst 8.5 ms. The same page with 25 ms of busy work per frame reads 41.7 fps, with 100% of frames over 17 ms. So the measure can fail.

### One maximised window, 10,000 rows

| Variant | Mode | Median fps | p5 fps | Worst ms | % over 17 ms |
|---|---|---|---|---|---|
| Ant Design table | light compact | 125 | 62.1 | 32.4 | 1.72 |
| | light comfortable | 125 | 123.5 | 31.4 | 0.08 |
| | dark compact | 125 | 62.1 | 32.1 | 1.62 |
| | dark comfortable | 125 | 62.9 | 24.0 | 0.08 |
| **Ant Design + TanStack grid** | light compact | 125 | 123.5 | 8.5 | 0 |
| | light comfortable | 126.6 | 123.5 | 8.4 | 0 |
| | dark compact | 125 | 123.5 | 15.9 | 0 |
| | dark comfortable | 125 | 123.5 | 16.0 | 0 |
| Mantine + TanStack grid | light compact | 125 | 123.5 | 8.5 | 0 |
| | light comfortable | 125 | 123.5 | 16.0 | 0 |
| | dark compact | 125 | 123.5 | 8.4 | 0 |
| | dark comfortable | 125 | 123.5 | 16.1 | 0 |

Headed runs, a real window on the real display, agree. Ant Design compact was the least steady: dark compact had a median of 69, p5 46.1, and 4.97% of frames over 17 ms. The TanStack grid stayed at 125 with a worst frame of 9 ms or less.

### CPU throttled, compact, one window

CDP throttling slows the main thread only, not the compositor or raster. How it maps to a real laptop is inferred, not measured.

| Variant | 4x median / p5 / worst | 6x median / p5 / worst |
|---|---|---|
| Ant Design table | **11.8 / 6.3 / 207 ms** | 5.5 / 3.4 / 382 ms |
| Ant Design + TanStack grid | **125 / 62.1 / 63 ms** | 62.1 / 20.8 / 120 ms |
| Mantine + TanStack grid | 125 / 62.1 / 64 ms | 41.7 / 15.7 / 120 ms |

### 20 windows open

All 20 are mounted and live, each showing the same 10,000 rows, and the top one scrolls. That's harsher than real use, since the spec pages large tables in the control plane.

| Variant | 20 live tables, across the 4 modes: median / lowest p5 / worst | 10 tables + 10 uPlot graphs: same |
|---|---|---|
| Ant Design table | 125 / 62.1 / **167 ms** | 125-135 / 62.5 / 133 ms |
| Ant Design + TanStack grid | 125-135 / 67.1 / **96 ms** | 125-127 / 123.5 / 32 ms |
| Mantine + TanStack grid | 125 / 123.5 / **80 ms** | 125-133 / 62.5 / 44 ms |

None of them is strictly 60 fps with 20 live tables: every variant has a hitch once a second, when each table reprocesses 10,000 rows. It stays responsive, which is what the spec's budget asks for. Throttled, the hitch would be 4 to 6 times longer (inferred, not measured). Pausing windows that are hidden, or sending only changed rows, would be the fix, and neither is tried here.

### Other cases, compact unless stated

| Case | Ant Design table | Ant Design + TanStack | Mantine + TanStack |
|---|---|---|---|
| Sorted by RX, re-sorting on each update: median / p5 / worst | 68.5 / 45 / 51 ms | 125 / 123.5 / 16 ms | 125 / 123.5 / 16 ms |
| 1,200 px per frame: median / p5 / worst | 64.5 / 41.7 / 55 ms | 62.5 / 41.5 / 64 ms | 62.9 / 42.4 / 56 ms |
| Same, dark comfortable | 125 / 41.7 / 44 ms | 125 / 62.1 / 80 ms | 125 / 62.1 / 56 ms |
| Real mouse wheel, 120 px notches: median / p5 / worst | 125 / 62.5 / 24 ms | 125 / 123.5 / 16 ms | 137 / 123.5 / 16 ms |
| Real mouse wheel, 600 px notches | 125 / 62.5 / 40 ms | 137 / 123.5 / 22 ms | 125 / 123.5 / 24 ms |
| Frames where rows didn't cover the viewport, wheel | 0 | 0 | 0 |

At the extreme fling rate all three fall below 60 fps by about the same amount, so the TanStack advantage is in steady scrolling and updates. The wheel coverage check sees what the main thread has rendered. It can't see a compositor that has scrolled further than that, so brief blanks from a native scroller aren't ruled out.

### Why: what each change did

Two runs of 6 s each, light compact, from `test/experiments.sh`. Script is main-thread script per frame, from CDP. Measured with overscan 6 unless stated.

| Variant, change | One window: median / p5, script | 4x throttle: median / p5, script | 20 tables: median / p5 / worst |
|---|---|---|---|
| Ant Design, GPU canvas | 67.6 / 45.2, 7.75 ms | 12.5 / 6.3, 58 ms | 125 / 62.1 / 156 ms |
| Ant Design, software canvas | 125 / 62.1, 8.07 ms | 14 / 7.9, 52 ms | 125 / 62.5 / 128 ms |
| Ant Design, no sparklines at all | 125 / 62.1, 7.61 ms | 15.6 / 7.8, 48 ms | 125 / 62.5 / 127 ms |
| TanStack, GPU canvas | 125 / 123.5, 0.43 ms | **25.1 / 17.9**, 4.9 ms | **41.7 / 31.2** / 72 ms |
| TanStack, software canvas | 125 / 123.5, 0.45 ms | **125 / 62.1**, 2.0 ms | **125 / 62.9** / 64 ms |
| TanStack, no sparklines | 125 / 123.5, 0.33 ms | 125 / 62.5, 1.5 ms | 125 / 123.5 / 48 ms |
| TanStack, software canvas, overscan 2 (final) | 137 / 125, 0.56 ms | 128 / 65.8, 1.9 ms | 137 / 125 / 45 ms |

Ant Design spends about 8 ms of script per frame even without sparklines, against about 0.5 ms for the TanStack grid. That's why it can't be rescued by the canvas fix. Why its script costs that is inferred: its virtual list appears to re-render every visible row on each scroll step, and this wasn't profiled further.

GPU canvas figures for the whole matrix are in `test/results/fps-gpu-canvas.jsonl`, for comparison.

## Strict CSP

**Result:** the exact header in the brief works, with no `'unsafe-inline'`, and with 0 violations through the whole app and a 27-step tour of its components: Modal, Drawer, Message, Notification, Popconfirm, Tooltip, Dropdown, Select, DatePicker, Tabs, Collapse and others, plus density and theme switches. It doesn't work by turning on `zeroRuntime`.

| Build | Violations, full tour | What happens |
|---|---|---|
| Ant Design default runtime (control) | 231 | Unstyled. Shows the counter can fail |
| Ant Design, as documented: `zeroRuntime` + `antd/dist/antd.css` | 162 | Broken: menu items missing, toggles collapsed, rows of 20 px, no borders, no theme. 31 violations on every density or theme switch |
| **Hardened Ant Design** | **0**, or 1 with the isolated `TextArea autoSize` | Works, in all modes |
| Mantine, avoiding the paths below | 0 | Works |

### What had to be done for Ant Design

1. **Generate the CSS at build time.** `antd.css` scopes every token to `.css-var-_R_0_`, a class named after a React `useId` from Ant Design's own build, so no app's tokens match it. It also holds one theme only. `scripts/gen-antd-theme.cjs` renders the real style generators once per theme and density, and splits the output into shared rules and per-theme variables under `html[data-fw="dark-compact"]`. The script checks that nothing but custom properties differs between themes. That held for all 6,068 rules.
2. **Set `cssVar: { key: 'fw' }` and `hashed: false`,** so that CSS can address the components.
3. **`<StyleProvider container={detachedDiv}>`.** `zeroRuntime` doesn't stop token variables going to a `<style>` element. It only stops the component styles. An element outside the document never reaches the CSP check, so this silences it, with no patching.
4. **`ConfigProvider getPopupContainer`, pointing at a div that isn't `document.body`.** Modal and Drawer otherwise write a `<style>` to lock page scroll. The webtop's body doesn't scroll, so nothing is lost.
5. **Don't use `TextArea autoSize`.** See below.

The theme switch still has to reach `ConfigProvider`, because the JavaScript side reads tokens too.

### What still breaks

- **`TextArea autoSize`:** it calls `setAttribute('style', ...)` on a measuring element. The policy refuses that, so the helper is left unhidden in `<body>` (off-screen only because the body clips) and the height comes out wrong: 51 px for content needing 60. There's no opt-out. Use fixed rows.
- **Watermark:** the same call in its source. Inferred from reading the code, not run.
- **Fragility:** steps 1 and 3 rely on internals, and the table's `listItemHeight` isn't in the public types. A minor upgrade could break any of them, so a CSP test like `test/probe.mjs` needs to be in CI. Algorithm order also matters: `defaultAlgorithm` after `compactAlgorithm` silently gave 14 px text.

### Mantine's equivalents

It also needs work: `withCssVariables={false}`, `withGlobalClasses={false}`, `forceColorScheme` (its color scheme setter briefly writes a `<style>`) and `lockScroll={false}`. `Grid`, `SimpleGrid` and responsive `Flex` write `<style>` elements even with fixed spans (4 and 5 violations), so they can't be used. Ant Design's icons need `zeroRuntime` set through their context as well.

React's `style` prop is fine in all of this: it goes through CSSOM, which the policy doesn't restrict. Server-side rendering would change that, and it isn't planned.

## Memory

**Time was sped up.** 3,600 ticks (the same count as an hour of updates, 1.8 million row changes) ran one per animation frame, scrolling as they went, in 34 to 57 s for 2 windows. Every tick still rendered. Forced GC before each reading. What that misses is anything that depends on real elapsed time, so two variants also ran for 10 real minutes.

| Variant | Windows | JS heap: start > after 600 ticks > after 3,600 | DOM nodes after 600 > 3,600 | Listeners | Process private bytes, MB: after 600 > 3,600 |
|---|---|---|---|---|---|
| Ant Design table | 2 | 14.1 > 19.4 > 20.1 MB | 1,338 > 1,298 | 266 flat | 123 > 134 |
| Ant Design + TanStack | 2 | 12.8 > 17.2 > 17.2 MB | 1,383 > 1,381 | 230 flat | 115 > 130 |
| Mantine + TanStack | 2 | 14.4 > 18.7 > 18.7 MB | 1,411 > 1,409 | 241 flat | 111 > 132 |
| Ant Design table | 20 tables | 83 > 122 > 122 MB | 18,191 > 18,153 | about 1,208 flat | 268 > 300 |
| Ant Design + TanStack | 20 tables | 71 > 175 > 175 MB | 18,369 > 18,367 | 470 flat | 382 > 387 |

Real time, 10 minutes, 2 windows: Ant Design heap 18.5 > 20.1 MB, private 76 > 84 MB with noise. TanStack heap 17.0 > 17.4 MB, private 69 > 71 MB.

- **Measured:** the JS heap, DOM nodes and listeners are flat after warm-up. There's no leak in any of those.
- **Not settled:** private bytes rise 11 to 21 MB over the sped-up 2-window runs while the heap doesn't. The real-time runs don't show the same rise, but 10 minutes is short. It may be allocator behaviour under this rate of canvas churn. Inferred, and a longer soak should settle it.
- **A real difference:** each extra table window holds about 8 MB of heap with TanStack, against about 5 MB with Ant Design (the 20-window heap minus the 2-window heap, over 19 windows). It only matters with many large live tables.

## Bundle size

Budget: under 1.5 MB compressed, loaded in stages. All variants pass by a wide margin. "Other components" is the lazily loaded chunk holding the probe's Tree, DatePicker, Form and so on.

| Variant | Total gzip | Total brotli | Stage 1 gzip | Grid | Graph | Other components |
|---|---|---|---|---|---|---|
| Hardened Ant Design table | 587 KB | 450 KB | 364 KB | 41 KB | 22 KB | 106 + 51 KB |
| **Ant Design + TanStack** | **564 KB** | **425 KB** | **362 KB** | 21 KB | 22 KB | 156 KB |
| Mantine + TanStack | 266 KB | 229 KB | 154 KB | 21 KB | 22 KB | 67 KB |

The generated CSS, covering all four modes and every Ant Design component, is 1,405 KB raw, 162 KB gzip and 84 KB brotli. It could be cut down to the components used. Not counted, because none of it exists yet: bundled fonts, flag images, xterm.js and the rest of the UI.

## Compact mode, from the DOM

Maximised window, 75 checks in `test/dom.mjs`, all passing.

| Measure | Target | Ant Design table | TanStack grid |
|---|---|---|---|
| Row height and row pitch | 24 px | 24, 24 | 24, 24 |
| Text | 12 px | 12 px | 12 px |
| Cell padding | 2 to 4 px | 2 px 4 px | 2 px 4 px |
| Header | | 24 px | 24 px |
| Rows fully visible, 1920x1080 viewport | about 35 | 40 | 39 |
| Rows fully visible, 1920x953 (a maximised browser under its chrome, inferred size) | about 35 | 35 | 34 |
| Scroll height for 10,000 rows | 240,000 px | 240,000 | 240,024 |
| Header offset from body columns | 0 | 0 | 0 |

Comfortable: rows of 32 px, 14 px text, and 28 to 29 rows. From click to second frame, with no reload and including Playwright's overhead, a density switch took 59 to 85 ms. A theme switch took about 240 ms with Ant Design and 51 ms with Mantine, so a theme change is visibly the costlier one on Ant Design. Ant Design's row-height cache is about 160 px short straight after a density switch, because rows measured at the old height stay cached until re-rendered.

Without help, Ant Design's rows were 25 px: a mono span on a sans baseline grows the line box. That needed fixed row and cell heights in CSS, plus the undocumented `listItemHeight`, or the scroll height drifts.

## Windows, views and off-screen protection

`test/views.mjs`: 76 checks, by bounding box, on Ant Design and Mantine.

- **Drag, resize, z-order:** drag moves by exactly the distance dragged, resize likewise, and the table follows through its `ResizeObserver` (holder 388 > 508 px for a 120 px resize). Clicking raises a window, confirmed with `elementFromPoint`. Dragging the body doesn't move a window (control).
- **The design:** a window keeps the geometry the user gave it. What's drawn is that geometry fitted to the workspace, computed fresh each time, so a clamp can't reach a saved layout.
- **The test:** save a view at 2560x1440, resize live to 1920x1080 and 1024x700, and step down to 800x560 in stages. Every title bar and close button stays inside the workspace at each step. Clicking on clamped windows changes nothing. Back at 2560x1440 the layout is exact, and the saved view is byte for byte unchanged. Same when opened on a fresh load at each size, and for a session reload.
- **Controls:** with protection off, title bars do leave the workspace. Really dragging a clamped window does move it for good, and only that one.
- **Also tested:** Reset window positions (tiles, or cascades when windows would be too small), including 20 windows at 1024x700. Taskbar click raises, minimises and restores, and "Bring back to centre" is on its right-click menu. The menu tree survives a reload and a new tab, and a new user sees the defaults (control).
- **Storage:** `src/storage.ts` is a small synchronous interface over localStorage. A real one would read a cache filled at login, and write through to the server.

This test found a real bug: windows clamped into the far corner stacked exactly, because the separation only stepped forward. It now searches outward.

## Zone colours and icons

`test/zones.mjs`: 98 checks across three variants, both themes and both densities.

- **Palette:** 10 colours, each tuned per theme. Text contrast is at least 6.64:1 in light and 8.46:1 in dark. The colour bar against the window is at least 3.42:1 and 6.29:1.
- **Chips:** the name is always there, and a from > to pair shows both colours, in the connection table, firewall log, interfaces, routes and zones windows. An assigned colour updates every chip at once, and survives a reload.
- **Colour blindness, by eye, simulated:** under deuteranopia red, orange and green collapse into similar olive tones, so INTERNET and LAN differ only by name. Under achromatopsia all chips are grey. The names keep it usable, but the colour gives little help there, and the swatch picker relies on its tooltip. A fix might be a second cue such as a border style.
- **Icons:** Ant Design's, bundled as inline SVG. Each window type has its own, the same on its title bar and taskbar entry, all one size (checked).

## IPv6

`test/ipv6.mjs`: 69 checks. 40.4% of addresses are IPv6, all in `2001:db8::/32`, most at full length.

- **Length:** `2001:db8::/32` addresses top out at 38 characters written canonically, so 46 with `[addr]:port`. The SRC column allows 47.
- **Nothing clipped:** no address is cut off in a maximised window at 1920x1080 in either density, and all columns fit with no sideways scrolling. That needed wider columns: SRC 318 px and DST 288 px in compact.
- **Narrow columns:** forced to 220 px, the prefix gives way and the interface ID and port stay, such as `d9af:e6ad:7c05:332e]:43746`. Control: the clip check fires there. Below about 180 px the end starts to go too (calculated).
- **Hover and copy:** the hover title is always the whole address. A real clipboard test found that flex children put a newline in the middle of a copied address, so it's now built with inline-block.
- **Phone:** the table scrolls sideways, and the longest address fits on one screen once scrolled to. There's no hover on a phone, and long-press wasn't tested.
- **The cost:** two address columns now take about 40% of a compact table, even when most rows are IPv4. Column resizing would help.

## What looked wrong in the screenshots

Before and after are under `screenshots/before/antd/` and `screenshots/<variant>/`.

**Found and fixed:** 25 px rows. Text chevrons in zone pairs that read as commas. Chips and state text 1 to 2 px off the row's baseline. Near-invisible selected state on the toggles. Clipped `close-wait`, `web-from-...` and `TIMEO...` in comfortable. A clipped `TOT..` header. Heavy scrollbars. Windows colliding in comfortable. Playwright's default hidden scrollbars had been flattering the layout, so they're on for all measurements.

**Still imperfect:**

- Taskbar labels shrink to `conne...` at 20 windows. The icons still help.
- Small windows need sideways scrolling for long addresses, such as a route's gateway in comfortable.
- A phone table needs sideways scrolling to reach addresses. Acceptable for the spec's emergency use.
- The menu's font rendering and the system font stack are this machine's. The spec wants fonts bundled, and that isn't done here.
- Ant Design's scrollbar in its virtual table auto-hides, unlike the native ones beside it.

## Measured versus not

**Measured, on this machine:** everything in the tables above.

**Inferred:**

- That 4x throttling resembles a real laptop.
- The 1920x953 viewport as a real maximised browser.
- Why Ant Design's script is slow.
- That private-byte growth is allocator behaviour.
- That Watermark breaks under the CSP.

**Not measured:**

- A real WebSocket. A timer stands in for it.
- Other browsers. Edge only, and Chromium's handling of CSP and canvases may not carry over.
- Machines without a GPU, or virtual machines, where software canvases may behave differently.
- First usable window under 1 s, and load on the box.
- Screen readers, and keyboard use of the grid, which isn't built.
- An actual hour in real time.
- Windows in a throttled state with 20 tables.

Frame rates and memory were measured just before the last change to window separation in `src/fit.ts`. That code only runs when a window is clamped, which doesn't happen in those runs.

## The spike against the spec as it now stands

The web UI spec gained views, off-screen protection, icons, the taskbar and zone colours during this spike. The spike matches them, and these are the differences:

| Spec says | Spike does |
|---|---|
| Reset window positions is one click in the top bar | Two clicks, inside the Views menu |
| The taskbar entry has **Bring into view** | The same action, labelled "Bring back to centre" |
| Open a view replacing the layout, or added to it. Rename, default view, and filters and sort kept in a view | Replaces only. No rename or default view. Windows have no filters to keep |
| No colour means a neutral chip | An unknown zone gets slate, which is in the palette. No "no colour" choice |

**Not exercised, and worth a look before relying on this design:**

- **Pop out to a browser window.** This one affects the window manager and the CSP work: a new window needs the static stylesheets too, and React portals into it have to carry Ant Design's popups and the `ResizeObserver`. The strict CSP should make it easier rather than harder, since all the styles are plain files, but that's inferred.
- **Rows that don't re-sort or jump while the pointer is over a live table.** The sort test here re-sorts freely. It would also reduce work during a hover.
- Right-click menus, Ctrl+K, favourites, and double-click to open.

## Suggested changes to the spec

For whoever owns it. None are made here.

1. **D-24 and Component framework:** Ant Design for everything except large tables, TanStack Table and Virtual for those. Record that the grid's ARIA, keyboard use and column features are ours to build.
2. **Component framework:** replace "`zeroRuntime` mode must be proven" with the five hardening steps, and require a CSP test in CI across every component used. Ban `TextArea autoSize`.
3. **Live throughput:** small graphs use software canvases.
4. **IPv6, which the spec doesn't size for yet:** address columns wide enough for `[addr]:port` at full length, the end of the address kept in a narrow column, and the whole address on hover and copy.
5. **Zone colours:** the spec's own example of red and green is the pair that deuteranopia merges. The name carries it, as the spec requires, but a second cue would help more people scan.
6. **Live data:** consider pausing windows that are fully hidden, as the once-a-second hitch with many live tables comes from updating them.

## Running it

```sh
cd test/spikes/ui
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install
npm run build     # generates the theme CSS, builds every variant to dist/
npm test          # DOM, views, zones, IPv6, CSP probe
npm run fps       # the frame-rate matrix: about 30 minutes, keep the machine idle
npm run memory
npm run size
npm run shots     # saved to screenshots/, which git ignores
```

Raw results are in `test/results/`. `node test/summarise.mjs test/results/fps.jsonl` prints them as a table.
