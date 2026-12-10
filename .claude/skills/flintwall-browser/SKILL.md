---
name: flintwall-browser
description: Use when you need to look at or operate a web page in a real browser - the Flintwall docs site (site/), the web UI (ui/), a layout, a colour scheme, a narrow width, a search, a menu, a form or a click. Drives headless Edge or Chrome over the DevTools protocol with a small Node script and a JSON steps file; no install needed.
---

# Looking at and driving a page in a headless browser

`cdp.mjs` in this folder starts its own headless Edge or Chrome, drives it over the DevTools protocol, and stops it. It needs only Node 22 or later (the repo's UI needs Node 26, so you have it if you build the UI) and an installed Edge or Chrome.

The browser is found from `FLINTWALL_BROWSER` (the path to the executable), otherwise from the usual install locations on Windows, macOS and Linux, then `PATH`. If none is found it says so and exits 2.

```sh
S=<a scratch directory outside the repo>
python3 -I -m http.server 8941 --bind 127.0.0.1 --directory <built site folder> >/dev/null 2>&1 & SRV=$!
CDP_PROFILE="$S/cdp-profile" node .claude/skills/flintwall-browser/cdp.mjs "$S/steps.json"
kill $SRV        # the pid you recorded, nothing else
```

`steps.json` is a JSON array of steps (use forward slashes in paths: a backslash is not valid JSON):

```json
[["goto","http://127.0.0.1:8941/reference/"],
 ["scheme","dark"],
 ["screenshot","/tmp/scratch/ref-dark.png", true],
 ["type","form.hsearch input[name=q]","nat"], ["key","Enter"], ["sleep",2500],
 ["eval","location.pathname + location.search"],
 ["size",420,900], ["goto","http://127.0.0.1:8941/"], ["click","button.navbtn"],
 ["screenshot","/tmp/scratch/phone-menu.png"]]
```

Steps: `goto`, `size` (default 1500 x 1000; 420 x 900 for a phone), `scheme` (`dark` or `light`), `wait` (selector), `click`, `type`, `key`, `sleep`, `eval` (prints the JSON value of a page expression), `text` (prints an element's text), `screenshot` (path, and `true` for the whole page rather than the window). The header of `cdp.mjs` is the reference.

Then open each PNG (with your image-reading tool) and look at it. A screenshot nobody looked at proves nothing.

## Rules

- Look at every page you changed, in dark and light, at 1500 wide and at 420 wide, before saying visual work is done. Say in the PR which pages you looked at.
- Use `eval` to read facts rather than judging by eye: `document.documentElement.scrollWidth > innerWidth` (the page scrolls sideways), an element's `scrollWidth > clientWidth`, `getComputedStyle(e).color`, counts of results, the current URL.
- Serve over http on 127.0.0.1: `file://` breaks root-absolute links and the search. Pick a port that is free. Two runs at once need different `CDP_PORT` values (default 9333) and different `CDP_PROFILE` directories.
- Stop the web server by the pid you recorded. Never `pkill` or `killall`. The script stops its own browser.
- Screenshots and profiles go in a scratch directory (the default profile is under `os.tmpdir()`), never the repo.
- The web UI is a login-protected app served by the Flintwall web process, so for it use the tour in `ui/e2e` (see `flintwall-contributor-setup`), which starts a test box, rather than this script.
- A plain screenshot without driving: `<browser> --headless=new --window-size=1500,1000 --user-data-dir=<dir> --screenshot=<png> <url>`.
