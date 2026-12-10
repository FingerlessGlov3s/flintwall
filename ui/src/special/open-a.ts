import { wm } from '../wm/store';

// Opening M8 step 4a's special windows from anywhere: a menu entry, a row's menu, the matrix's cell, the bar.

export const openHistory = () => wm.open({ kind: 'history', path: '/history', arg: '{}' });

/** The Firewall rules window, all pairs, or one pair alone ("TRUST>INTERNET"). */
export const openRules = (pair?: string) => wm.open({ kind: 'rules', path: '/firewall/rule', arg: JSON.stringify(pair ? { pair, only: true } : {}) });

export const openMatrix = () => wm.open({ kind: 'matrix', path: '/firewall/policy', arg: '{}' });

/** The simulator, with a packet filled in if one is given. */
export const openSimulator = (packet: Record<string, string> = {}) => wm.open({ kind: 'simulator', path: '/firewall/simulate', arg: JSON.stringify({ packet }) });

/** "Which aliases?": the alias lookup for an address. */
export const openAliasLookup = (address = '') => wm.open({ kind: 'aliases', path: '/firewall/alias-list', arg: JSON.stringify({ address }) });
