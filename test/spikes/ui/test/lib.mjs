// Shared Playwright helpers. Edge from this machine, the real CSP header, no bypass.
import { chromium } from 'playwright-core';
import { serve } from '../serve.mjs';

export async function start({ headless = true, args = [] } = {}) {
  const server = await serve(0);
  const port = server.address().port;
  // Playwright hides scrollbars by default, which would flatter layout and screenshots.
  const browser = await chromium.launch({ channel: 'msedge', headless, ignoreDefaultArgs: ['--hide-scrollbars'], args: ['--enable-precise-memory-info', ...args] });
  return { server, port, browser, async stop() { await browser.close(); server.close(); } };
}

export async function open(env, variant, { width = 1920, height = 1080, query = '', dsf = 1, wait = true } = {}) {
  const ctx = await env.browser.newContext({ viewport: { width, height }, deviceScaleFactor: dsf, bypassCSP: false });
  const page = await ctx.newPage();
  const log = { csp: [], console: [], pageErrors: [], failed: [] };
  await page.exposeBinding('__cspReport', (_s, v) => log.csp.push(v));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__cspReport({ directive: e.effectiveDirective, blocked: e.blockedURI, sample: (e.sample || '').slice(0, 80), source: e.sourceFile ? e.sourceFile.split('/').pop() : '' });
    });
  });
  page.on('console', (m) => {
    if (m.type() === 'error' || m.type() === 'warning') log.console.push(`${m.type()}: ${m.text().slice(0, 240)}`);
  });
  page.on('pageerror', (e) => log.pageErrors.push(String(e).slice(0, 300)));
  page.on('requestfailed', (r) => log.failed.push(r.url()));
  const url = `http://127.0.0.1:${env.port}/${variant}${query ? `?${query}` : ''}`;
  await page.goto(url, { waitUntil: 'load' });
  if (wait) await page.waitForSelector('[data-testid="shell"]', { timeout: 15000 });
  return { page, ctx, log, close: () => ctx.close() };
}

export async function setMode(page, theme, density) {
  await page.evaluate(([t, d]) => {
    window.__spike.prefs.setTheme(t);
    window.__spike.prefs.setDensity(d);
  }, [theme, density]);
  await settle(page);
}

export async function settle(page, frames = 3) {
  await page.evaluate((n) => new Promise((ok) => {
    const f = () => (n-- > 0 ? requestAnimationFrame(f) : ok());
    f();
  }), frames);
}

export const COMBOS = [['light', 'compact'], ['light', 'comfortable'], ['dark', 'compact'], ['dark', 'comfortable']];

export function pct(sorted, p) {
  if (!sorted.length) return NaN;
  return sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))];
}
export const median = (a) => pct([...a].sort((x, y) => x - y), 50);
