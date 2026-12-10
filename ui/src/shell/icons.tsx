import { AimOutlined, FileSearchOutlined, FormOutlined, ProfileOutlined, SafetyOutlined, TableOutlined } from '@ant-design/icons';
import type { WinKind } from '../wm/store';
import { kindSpec } from '../wm/kinds';
import { GROUP_ICONS, pathIcon } from './pathicons';

// One icon a window type, the same on its title bar and its taskbar entry, from Ant Design's icon set (MIT,
// bundled as inline SVG; its licence is in node_modules/@ant-design/icons/LICENSE and in the bundle's notices).
// A registered special kind brings its own (wm/kinds.ts).
const ICONS: Record<string, typeof TableOutlined> = {
  list: TableOutlined,
  object: FormOutlined,
  firewall: SafetyOutlined,
  log: ProfileOutlined,
  event: FileSearchOutlined,
  address: AimOutlined,
};

// A tint by what kind of window it is (A-4489): colour adds speed, the icon's shape and the title say it anyway.
const TINT: Record<string, string> = {
  list: 'list',
  object: 'object',
  firewall: 'firewall',
  event: 'firewall',
  address: 'firewall',
  rules: 'firewall',
  matrix: 'firewall',
  simulator: 'firewall',
  aliases: 'firewall',
  log: 'log',
  logline: 'log',
  dashboard: 'tool',
  netmap: 'tool',
  traffic: 'tool',
  capture: 'tool',
  terminal: 'tool',
  commit: 'config',
  history: 'config',
};

/** The menu area a path is in, for its tint: firewall, the log, tools, and the rest as the system's (A-4489). */
function areaTint(path: string): string | undefined {
  if (path.startsWith('/firewall')) return 'firewall';
  if (path.startsWith('/log')) return 'log';
  if (path.startsWith('/tool')) return 'tool';
  if (path.startsWith('/interface') || path.startsWith('/ip') || path.startsWith('/routing') || path.startsWith('/queue')) return 'list';
  return undefined;
}

/**
 * A window's icon: a special window's own, and a generated list or object window's by the object it shows, so a rule
 * list and a zone list look different (A-4550). The same on the title bar, the taskbar, the menu, the search, the
 * pinned and the recent windows. A generated window whose path has none (never, by the repo test) keeps the
 * list's or the form's.
 */
export function WinIcon({ kind, path }: { kind: WinKind; path?: string }) {
  const generated = kind === 'list' || kind === 'object';
  const I = (generated && path ? pathIcon(path) : undefined) ?? ICONS[kind] ?? kindSpec(kind)?.icon ?? FormOutlined;
  const tint = (generated && path ? areaTint(path) : undefined) ?? TINT[kind] ?? 'system';
  return (
    <span className={`fw-ico fw-tint-${tint}`} aria-hidden="true" data-icon={generated && path ? (pathIcon(path) ? 'path' : 'generic') : 'kind'}>
      <I />
    </span>
  );
}

/** The icon of a group the menu makes for itself, in the tint of the area it holds. */
export function GroupIcon({ id }: { id: string }) {
  const I = GROUP_ICONS[id] ?? FormOutlined;
  return (
    <span className="fw-ico fw-tint-list" aria-hidden="true" data-icon="group">
      <I />
    </span>
  );
}
