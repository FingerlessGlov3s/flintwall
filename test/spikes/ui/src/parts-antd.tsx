import { useMemo, type ReactNode } from 'react';
import { ConfigProvider, Input, Menu, Segmented, theme as antdTheme, type ThemeConfig } from 'antd';
import tokens from './antd-tokens.json';
import { KIND_ICONS, Icons } from './icons';
import { useMenuOpen } from './menu-state';
import { usePrefs } from './prefs';
import type { SegProps } from './app';
import type { WinKind } from './wm';

export type Mode = 'hardened' | 'documented' | 'runtime';

/** The theme for the current prefs. `mode` picks how its styles reach the page. */
export function useAntdTheme(mode: Mode): ThemeConfig {
  const { theme, density } = usePrefs();
  return useMemo(() => {
    // Order matters: defaultAlgorithm ignores what came before it, so it can
    // never follow compactAlgorithm, and compact takes 4 px off controlHeight.
    const algorithm = [
      ...(theme === 'dark' ? [antdTheme.darkAlgorithm] : density === 'compact' ? [] : [antdTheme.defaultAlgorithm]),
      ...(density === 'compact' ? [antdTheme.compactAlgorithm] : []),
    ];
    const t = tokens[density];
    const token = { ...t.token, ...tokens[theme].token, fontFamily: tokens.font };
    const base: ThemeConfig = { algorithm, token, components: t.components };
    if (mode === 'documented') return { ...base, zeroRuntime: true };
    if (mode === 'runtime') return base;
    // Hardened: a fixed cssVar key, so the generated CSS can address it.
    return { ...base, zeroRuntime: true, hashed: false, cssVar: { key: 'fw' } };
  }, [theme, density, mode]);
}

// Modal and Drawer lock page scroll by writing a <style> element, but only when
// they portal into document.body. The webtop's body never scrolls, so give them
// another home and the lock never runs. Public API, and no patching.
let overlays: HTMLElement | undefined;
function overlayRoot() {
  if (!overlays) {
    overlays = document.createElement('div');
    overlays.id = 'fw-overlays';
    document.body.append(overlays);
  }
  return overlays;
}

export function AntdWrap({ mode, children }: { mode: Mode; children: ReactNode }) {
  const theme = useAntdTheme(mode);
  return (
    <ConfigProvider theme={theme} getPopupContainer={mode === 'hardened' ? overlayRoot : undefined}>
      {children}
    </ConfigProvider>
  );
}

const icon = (k: WinKind) => {
  const I = KIND_ICONS[k];
  return <I />;
};
const ITEMS = [
  { key: 'log', label: 'Log', icon: icon('log') },
  { key: 'interface', label: 'Interface', icon: icon('interfaces'), children: [{ key: 'interfaces', label: 'All' }, { key: 'graph', label: 'Traffic graph' }, { key: 'if-vlan', label: 'VLAN' }, { key: 'if-wg', label: 'WireGuard' }] },
  { key: 'ip', label: 'IP', icon: <Icons.GlobalOutlined />, children: [{ key: 'ip-addr', label: 'Addresses' }, { key: 'ip-dhcp', label: 'DHCP' }] },
  { key: 'routing', label: 'Routing', icon: icon('routes'), children: [{ key: 'routes', label: 'Route' }, { key: 'rt-bgp', label: 'BGP' }] },
  { key: 'firewall', label: 'Firewall', icon: icon('conn'), children: [{ key: 'zones', label: 'Zones' }, { key: 'fw-policy', label: 'Policy' }, { key: 'fw-rules', label: 'Rules' }, { key: 'fw-nat', label: 'NAT' }, { key: 'conn', label: 'Connections' }, { key: 'fw-log', label: 'Firewall log' }] },
  { key: 'probe', label: 'Components', icon: icon('probe') },
];
const OPENS: Record<string, WinKind> = { log: 'log', 'fw-log': 'log', interfaces: 'interfaces', graph: 'graph', routes: 'routes', zones: 'zones', conn: 'conn', probe: 'probe' };

export function AntdMenu({ onOpen }: { onOpen: (k: WinKind) => void }) {
  const { open, setOpen } = useMenuOpen();
  return (
    <>
      <div className="fw-menu-search">
        <Input placeholder="Search settings" allowClear aria-label="Search settings" />
      </div>
      <Menu
        mode="inline"
        inlineIndent={10}
        items={ITEMS}
        openKeys={open}
        onOpenChange={setOpen}
        selectable={false}
        onClick={({ key }) => {
          if (OPENS[key]) onOpen(OPENS[key]);
        }}
      />
    </>
  );
}

export function AntdSeg({ testId, label, value, options, onChange }: SegProps) {
  return <Segmented size="small" aria-label={label} data-testid={testId} value={value} options={options} onChange={(v) => onChange(String(v))} />;
}
