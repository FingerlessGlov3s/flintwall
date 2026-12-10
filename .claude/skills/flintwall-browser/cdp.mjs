#!/usr/bin/env node
// Drives a headless Edge or Chrome through its remote debugging port (the DevTools protocol), with nothing
// but Node (22 or later: fetch and WebSocket are built in). It starts its own browser with its own
// profile directory, runs the steps, and stops that browser again.
//
//   node cdp.mjs steps.json            steps from a file
//   node cdp.mjs '[["goto","http://127.0.0.1:8941/"],["screenshot","C:/tmp/a.png"]]'
//
// Steps, in order (each is a JSON array):
//   ["goto", url]                    load a page and wait for it
//   ["size", width, height]          the window (default 1500 x 1000); 420 x 900 for a phone
//   ["scheme", "dark" | "light"]     what prefers-color-scheme reports
//   ["wait", selector, ms?]          until the element exists (default 10000 ms), else the run fails
//   ["click", selector]              a real mouse click on the element's centre
//   ["type", selector, text]         click it, then type the text
//   ["key", "Enter"]                 press a key (Enter, Tab, Escape, ArrowDown, ...)
//   ["sleep", ms]
//   ["eval", js]                     run JavaScript in the page and print its JSON value
//   ["text", selector]               print the element's visible text
//   ["screenshot", path, full?]      a PNG; full = true for the whole page, not only the window
//
// Environment: FLINTWALL_BROWSER (path to an Edge or Chrome executable; otherwise the common install
// locations on Windows, macOS and Linux are tried, then PATH),
// CDP_PORT (default 9333), CDP_PROFILE (profile directory; default a fresh one under os.tmpdir()).
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, delimiter } from 'node:path';

function findBrowser() {
  const fromEnv = process.env.FLINTWALL_BROWSER;
  if (fromEnv) return existsSync(fromEnv) ? fromEnv : null;
  const pf = process.env.ProgramFiles || 'C:/Program Files';
  const pf86 = process.env['ProgramFiles(x86)'] || 'C:/Program Files (x86)';
  const local = process.env.LOCALAPPDATA || '';
  const fixed = [
    `${pf}/Microsoft/Edge/Application/msedge.exe`, `${pf86}/Microsoft/Edge/Application/msedge.exe`,
    `${pf}/Google/Chrome/Application/chrome.exe`, `${pf86}/Google/Chrome/Application/chrome.exe`,
    local && `${local}/Google/Chrome/Application/chrome.exe`,
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/usr/bin/microsoft-edge', '/usr/bin/microsoft-edge-stable', '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/snap/bin/chromium',
  ].filter(Boolean).find(existsSync);
  if (fixed) return fixed;
  const names = process.platform === 'win32' ? ['msedge.exe', 'chrome.exe'] : ['microsoft-edge', 'google-chrome', 'chromium', 'chromium-browser'];
  for (const dir of (process.env.PATH || '').split(delimiter))
    for (const n of names) if (dir && existsSync(join(dir, n))) return join(dir, n);
  return null;
}
const edge = findBrowser();
if (!edge) { console.error('cdp: no Edge or Chrome found; set FLINTWALL_BROWSER to its executable'); process.exit(2); }
const port = Number(process.env.CDP_PORT || 9333);
const profile = process.env.CDP_PROFILE || mkdtempSync(join(tmpdir(), 'cdp-edge-'));
const arg = process.argv[2];
if (!arg) { console.error('cdp: give a steps file or a JSON array of steps'); process.exit(2); }
const steps = JSON.parse(arg.trim().startsWith('[') ? arg : readFileSync(arg, 'utf8'));

const child = spawn(edge, ['--headless=new', '--disable-gpu', `--remote-debugging-port=${port}`,
  `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', '--window-size=1500,1000', 'about:blank'], { stdio: 'ignore' });
const stop = () => { try { child.kill(); } catch {} };
process.on('exit', stop);

const sleep = ms => new Promise(r => setTimeout(r, ms));
async function pageTarget() {
  for (let i = 0; i < 100; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
      const page = list.find(t => t.type === 'page');
      if (page) return page.webSocketDebuggerUrl;
    } catch {}
    await sleep(100);
  }
  throw new Error(`the browser did not open its debugging port ${port}`);
}

let ws, nextId = 0;
const pending = new Map(), waiters = [];
function send(method, params = {}) {
  const id = ++nextId;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject, method }));
}
function event(name, ms = 15000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`no ${name} within ${ms} ms`)), ms);
    waiters.push({ name, resolve: v => { clearTimeout(t); resolve(v); } });
  });
}
async function evaluate(expression) {
  const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error('page script failed: ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
  return r.result.value;
}
async function waitFor(sel, ms = 10000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await evaluate(`document.querySelector(${JSON.stringify(sel)}) !== null`)) return;
    await sleep(100);
  }
  throw new Error(`no element matches ${sel} after ${ms} ms`);
}
async function centre(sel) {
  await waitFor(sel);
  return evaluate(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); e.scrollIntoView({block:'center'}); const r = e.getBoundingClientRect(); return {x: r.left + r.width / 2, y: r.top + r.height / 2}; })()`);
}
async function click(sel) {
  const { x, y } = await centre(sel);
  for (const type of ['mousePressed', 'mouseReleased'])
    await send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 });
}

const run = {
  async goto(url) { const loaded = event('Page.loadEventFired'); await send('Page.navigate', { url }); await loaded; await sleep(200); },
  async size(width, height) { await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false }); },
  async scheme(value) { await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value }] }); },
  wait: waitFor,
  click,
  async type(sel, text) { await click(sel); await send('Input.insertText', { text }); },
  async key(key) {
    const codes = { Enter: 13, Tab: 9, Escape: 27, ArrowDown: 40, ArrowUp: 38, Backspace: 8 };
    const p = { key, code: key, windowsVirtualKeyCode: codes[key] || 0, text: key === 'Enter' ? '\r' : undefined };
    await send('Input.dispatchKeyEvent', { type: 'keyDown', ...p });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', ...p });
  },
  sleep,
  async eval(js) { console.log(JSON.stringify(await evaluate(js))); },
  async text(sel) { await waitFor(sel); console.log(await evaluate(`document.querySelector(${JSON.stringify(sel)}).innerText`)); },
  async screenshot(path, full = false) {
    const params = { format: 'png' };
    if (full) {
      const { cssContentSize: s } = await send('Page.getLayoutMetrics');
      params.captureBeyondViewport = true;
      params.clip = { x: 0, y: 0, width: s.width, height: Math.min(s.height, 12000), scale: 1 };
    }
    const { data } = await send('Page.captureScreenshot', params);
    writeFileSync(path, Buffer.from(data, 'base64'));
    console.log(`screenshot: ${path}`);
  },
};

try {
  ws = new WebSocket(await pageTarget());
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(new Error('cannot connect to the page')); });
  ws.onmessage = m => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id); pending.delete(msg.id);
      msg.error ? p.reject(new Error(`${p.method}: ${msg.error.message}`)) : p.resolve(msg.result);
    } else if (msg.method) {
      for (let i = waiters.length - 1; i >= 0; i--) if (waiters[i].name === msg.method) waiters.splice(i, 1)[0].resolve(msg.params);
    }
  };
  await send('Page.enable');
  await send('Runtime.enable');
  for (const [name, ...args] of steps) {
    if (!run[name]) throw new Error(`unknown step ${name}`);
    await run[name](...args);
  }
  ws.close();
  stop();
  process.exit(0);
} catch (e) {
  console.error('cdp: ' + e.message);
  stop();
  process.exit(1);
}
