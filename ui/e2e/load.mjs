// The box's load for 5 open windows (06-webui.md, Performance budget: under 1 % of a core), measured the same way each
// time, for before-and-after numbers (A-4376): the tour box's process (the core and the web process, which the Go test
// runs) is the tour's parent, and its CPU time is read from the system over 30 s with only the shell open, then over
// 30 s with the five windows the load check uses (two lists, the dashboard, a traffic graph, the Firewall window's
// events), the last one opened in front. Requests the page makes are counted by path. This PC is not the reference
// hardware: the numbers compare one build with another, they are not the budget's.
//
//   FLINTWALL_UI_TOUR=1 FLINTWALL_UI_TOUR_ONLY=load go test ./internal/web -run TestUITour -v
import { execFileSync } from 'node:child_process';

const cpuMs = () => Number(execFileSync('powershell', ['-NoProfile', '-Command', `(Get-Process -Id ${process.ppid}).TotalProcessorTime.TotalMilliseconds`]).toString().trim());

async function sample(page, seconds) {
  const reqs = new Map();
  const on = (r) => {
    const u = new URL(r.url());
    if (!u.pathname.startsWith('/rest/')) return;
    const k = `${r.method()} ${u.pathname}`;
    reqs.set(k, (reqs.get(k) ?? 0) + 1);
  };
  page.on('request', on);
  const c0 = cpuMs();
  const t0 = Date.now();
  await page.waitForTimeout(seconds * 1000);
  const c1 = cpuMs();
  const wall = Date.now() - t0;
  page.off('request', on);
  const total = [...reqs.values()].reduce((a, b) => a + b, 0);
  return { pct: (100 * (c1 - c0)) / wall, rps: total / (wall / 1000), reqs: [...reqs.entries()].sort((a, b) => b[1] - a[1]) };
}

export async function loadStep(t) {
  const { fam, page } = t;
  await page.evaluate(() => window.__fw.wm.closeAll());
  await page.waitForTimeout(3000);
  const idle = await sample(page, 30);
  await page.evaluate(() => {
    const wm = window.__fw.wm;
    wm.open({ kind: 'list', path: '/interface' });
    wm.open({ kind: 'list', path: '/test/link' });
    wm.open({ kind: 'dashboard', path: '/dashboard' });
    wm.open({ kind: 'traffic', path: '/interface', arg: JSON.stringify({ path: '/interface/ethernet', name: 'ether3', sel: 'ether3' }) });
    wm.open({ kind: 'firewall', path: '/firewall', arg: '{}' });
    wm.resetPositions();
  });
  await page.waitForTimeout(5000);
  const five = await sample(page, 30);
  console.log(`LOAD ${fam}: idle ${idle.pct.toFixed(2)} % of a core, ${idle.rps.toFixed(2)} requests/s; 5 windows ${five.pct.toFixed(2)} %, ${five.rps.toFixed(2)} requests/s; over idle ${(five.pct - idle.pct).toFixed(2)} %`);
  console.log(`LOAD ${fam} requests in 30 s: ${five.reqs.map(([k, n]) => `${k} ${n}`).join(' | ')}`);
  await page.evaluate(() => window.__fw.wm.closeAll());
}
