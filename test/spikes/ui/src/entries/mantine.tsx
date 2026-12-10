// The fallback: Mantine for the chrome, TanStack for the grid (Mantine has no virtual table).
import { lazy, type ReactNode } from 'react';
import { Input, MantineProvider, NavLink, SegmentedControl, createTheme } from '@mantine/core';
import IconContext from '@ant-design/icons/es/components/Context';
import '@mantine/core/styles.css';
import { mount, type SegProps } from '../app';
import { Ico, Icons, KindIcon } from '../icons';
import { useMenuOpen } from '../menu-state';
import { usePrefs } from '../prefs';
import type { WinKind } from '../wm';
import '../mantine.css';

const theme = createTheme({ fontFamily: 'var(--fw-font)', fontFamilyMonospace: 'var(--fw-mono)' });

function Wrap({ children }: { children: ReactNode }) {
  const { theme: scheme } = usePrefs();
  return (
    // Both false: the provider would otherwise write two <style> elements.
    // forceColorScheme: setColorScheme writes a third, briefly, to stop transitions.
    <MantineProvider theme={theme} withCssVariables={false} withGlobalClasses={false} forceColorScheme={scheme}>
      {/* Ant Design's icons write a <style> element too, unless told not to. */}
      <IconContext.Provider value={{ zeroRuntime: true }}>{children}</IconContext.Provider>
    </MantineProvider>
  );
}

function Menu({ onOpen }: { onOpen: (k: WinKind) => void }) {
  const { open, toggle } = useMenuOpen();
  const group = (key: string) => ({ opened: open.includes(key), onChange: (on: boolean) => toggle(key, on) });
  return (
    <>
      <div className="fw-menu-search"><Input size="xs" placeholder="Search settings" aria-label="Search settings" /></div>
      <NavLink label="Log" leftSection={<KindIcon kind="log" />} onClick={() => onOpen('log')} />
      <NavLink label="Interface" leftSection={<KindIcon kind="interfaces" />} {...group('interface')}>
        <NavLink label="All" onClick={() => onOpen('interfaces')} />
        <NavLink label="Traffic graph" onClick={() => onOpen('graph')} />
        <NavLink label="VLAN" />
        <NavLink label="WireGuard" />
      </NavLink>
      <NavLink label="IP" leftSection={<Ico of={Icons.GlobalOutlined} />} {...group('ip')}>
        <NavLink label="Addresses" />
        <NavLink label="DHCP" />
      </NavLink>
      <NavLink label="Routing" leftSection={<KindIcon kind="routes" />} {...group('routing')}>
        <NavLink label="Route" onClick={() => onOpen('routes')} />
        <NavLink label="BGP" />
      </NavLink>
      <NavLink label="Firewall" leftSection={<KindIcon kind="conn" />} {...group('firewall')}>
        <NavLink label="Zones" onClick={() => onOpen('zones')} />
        <NavLink label="Policy" />
        <NavLink label="Rules" />
        <NavLink label="NAT" />
        <NavLink label="Connections" onClick={() => onOpen('conn')} />
        <NavLink label="Firewall log" onClick={() => onOpen('log')} />
      </NavLink>
      <NavLink label="Components" leftSection={<KindIcon kind="probe" />} onClick={() => onOpen('probe')} />
    </>
  );
}

function Seg({ testId, label, value, options, onChange }: SegProps) {
  return <SegmentedControl size="xs" aria-label={label} data-testid={testId} value={value} data={options} onChange={onChange} />;
}

mount({
  Wrap,
  Menu,
  Seg,
  Grid: lazy(() => import('../grid-tanstack')),
  Probe: lazy(() => import('../probe-mantine')),
});
