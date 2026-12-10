// How the words we write are cased when a label is built from a name (a path segment, a type's title): one table of
// brand and protocol spellings, used by the menu's label builder and checked by a test over every string the page
// writes. CLI field names and paths stay lowercase; only the human words come through here.

/** Acronyms drawn in capitals. */
const UPPER = ['ip', 'ha', 'bgp', 'ospf', 'nat', 'ntp', 'snmp', 'vrrp', 'lldp', 'qos', 'api', 'ui', 'ppp', 'l2tp', 'vlan', 'vxlan', 'gre', 'ra', 'nd', 'ndp', 'dns', 'dhcp', 'tls', 'acme', 'ssh', 'tcp', 'udp', 'icmp', 'bfd', 'rpki', 'ct', 'lacp', 'mtu', 'id', 'arp', 'mac', 'vpn', 'ipip', 'sit'];

/** Spellings that are not plain capitals. */
export const BRAND: Record<string, string> = {
  wireguard: 'WireGuard',
  ipsec: 'IPsec',
  openvpn: 'OpenVPN',
  pppoe: 'PPPoE',
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  mdns: 'mDNS',
};

/** The spelling of a word whose lowercase form is known to us, else undefined. 'sit' and 'ipip' are only words in a path, so they are not in the checked table. */
export function canonical(lower: string): string | undefined {
  return BRAND[lower] ?? (UPPER.includes(lower) ? lower.toUpperCase() : undefined);
}

/** The words a test holds every written string to: the ones that cannot be an ordinary word of a sentence. */
export const CHECKED = [...Object.keys(BRAND), ...UPPER.filter((w) => !['sit', 'ipip', 'ra', 'nd', 'ct', 'id', 'ha', 'ui', 'api', 'mac', 'gre', 'ppp'].includes(w))];

/** A path segment's words as a label: "alias-list" is "Alias list", "ip" is "IP", "wireguard" is "WireGuard". */
export function labelOfSegment(seg: string): string {
  const words = seg.split('-').map((w) => canonical(w.toLowerCase()) ?? w);
  const first = words[0];
  if (canonical(first.toLowerCase())) return words.join(' ');
  words[0] = first.charAt(0).toUpperCase() + first.slice(1);
  return words.join(' ');
}

/** A phrase with its first letter in capitals, unless its first word is already a brand or acronym spelling ("WireGuard peers" stays). */
export function upperFirst(s: string): string {
  const w = s.split(' ')[0];
  return canonical(w.toLowerCase()) ? canonical(w.toLowerCase())! + s.slice(w.length) : s.charAt(0).toUpperCase() + s.slice(1);
}

/** A title as the second word of "All <title>": its first letter goes lower only when the word is an ordinary one ("Interfaces", not "WireGuard" or "DHCP"). */
export function lowerFirst(title: string): string {
  const w = title.split(' ')[0];
  if (/^[A-Z][a-z0-9]*$/.test(w) && !canonical(w.toLowerCase())) return title.charAt(0).toLowerCase() + title.slice(1);
  return title;
}

/** Words of a text that are one of the checked words in a wrong case: any mixed or title-case form, and a bare lowercase word that opens a sentence. A token joined to others by - / _ . : is a CLI name and is left alone. */
export function wrongCase(text: string): string[] {
  const bad: string[] = [];
  const re = /(^|[^A-Za-z0-9_\-/.:{])([A-Za-z][A-Za-z0-9]*)(?![A-Za-z0-9_\-/{}]|\.[A-Za-z0-9]|:[A-Za-z0-9])/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    const word = m[2];
    const lower = word.toLowerCase();
    if (!CHECKED.includes(lower)) continue;
    const want = canonical(lower)!;
    if (word === want) continue;
    const start = m.index + m[1].length;
    const opens = start === 0 || /[.!?:]\s$/.test(text.slice(Math.max(0, start - 2), start));
    if (word === lower && !opens) continue;
    bad.push(`${word} (want ${want})`);
  }
  return bad;
}
