// The special windows of M8 step 4b (06-webui.md, Special windows): the terminal, tcpdump, the traffic graph, the
// dashboard and the network map. Kept apart from the window manager's own list so that another branch's kinds
// merge beside these (A-4322). Pure data: no component is imported here, so the window manager can read it.

export type SpecialKind = 'terminal' | 'capture' | 'traffic' | 'dashboard' | 'netmap';
export const SPECIAL_KINDS: SpecialKind[] = ['terminal', 'capture', 'traffic', 'dashboard', 'netmap'];

export const SPECIAL_SIZE: Record<SpecialKind, [number, number]> = {
  terminal: [820, 480],
  capture: [1000, 560],
  traffic: [860, 460],
  dashboard: [1100, 620],
  netmap: [1000, 620],
};

/** The path each special window is filed under: it is also what its title teaches. */
export const SPECIAL_PATH: Record<SpecialKind, string> = {
  terminal: '/terminal',
  capture: '/tool/capture',
  traffic: '/interface',
  dashboard: '/dashboard',
  netmap: '/interface',
};

export function isSpecialKind(k: string): k is SpecialKind {
  return (SPECIAL_KINDS as string[]).includes(k);
}

function argOf(arg?: string): Record<string, unknown> {
  try {
    const v = arg ? JSON.parse(arg) : {};
    return v && typeof v === 'object' ? v : {};
  } catch {
    return {};
  }
}

/** A special window's title, or undefined for a kind that is not one of these. */
export function specialTitle(w: { kind: string; arg?: string }): string | undefined {
  if (!isSpecialKind(w.kind)) return undefined;
  const a = argOf(w.arg);
  switch (w.kind) {
    case 'terminal':
      return 'Terminal';
    case 'capture':
      return typeof a.interface === 'string' && a.interface ? `tcpdump: ${a.interface}` : 'tcpdump';
    case 'traffic':
      return typeof a.name === 'string' && a.name ? `Traffic: ${a.name}` : 'Traffic';
    case 'dashboard':
      return 'Dashboard';
    case 'netmap':
      return 'Network map';
  }
}
