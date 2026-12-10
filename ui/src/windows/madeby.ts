import { t, type Key } from '../i18n';

// Who made a row that is not in the configuration, in plain words (A-5160, A-5260): the owner a subsystem or addon is
// known by as a phrase, and an owner nobody has a phrase for as it is. The owners the core writes are of four shapes:
//   kind:name              addon:vpn-manager, ipv6-pool:isp, pppoe-client:ppp0, l2tp-client:wan1
//   /path name             /ip/dhcp-client eth1, /ipv6/dhcp-client eth1
//   /path name <what>      /ip/settings/interface eth1 router advertisements
//   a bare word            certificate, kernel, slaac, external, boot
// The older kind:name forms of the DHCP clients (dhcp-client:wan0) stay understood.
const NAMED = new Set(['addon', 'dhcp-client', 'dhcpv6-client', 'ipv6-pool', 'pppoe-client', 'l2tp-client']);
const BARE = new Set(['certificate', 'kernel', 'slaac', 'external', 'boot']);
const PATHS: [string, string][] = [
  ['/ip/dhcp-client', 'dhcp-client'],
  ['/ipv6/dhcp-client', 'dhcpv6-client'],
];

export function madeBy(owner: string): string {
  for (const [path, kind] of PATHS) {
    if (owner.startsWith(path + ' ')) {
      const name = owner.slice(path.length + 1).trim();
      if (name) return t(`form.made-by.${kind}` as Key, { name });
    }
  }
  const ra = /^\/ip\/settings\/interface (\S+) router advertisements$/.exec(owner);
  if (ra) return t('form.made-by.ra', { name: ra[1] });
  const i = owner.indexOf(':');
  const kind = i < 0 ? owner : owner.slice(0, i);
  const name = i < 0 ? '' : owner.slice(i + 1);
  if (name && NAMED.has(kind)) return t(`form.made-by.${kind}` as Key, { name });
  if (!name && BARE.has(kind)) return t(`form.made-by.${kind}` as Key);
  return owner;
}
