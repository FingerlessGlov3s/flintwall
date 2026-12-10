import type { CSSProperties } from 'react';

// An address that stays readable, copyable, and shows in full on hover.
//
// If its column is too narrow, the prefix gives way and the end stays. The end is what
// tells two addresses apart in the same network: the interface ID, and the port.
// That's CSS alone, with no measuring, so it costs nothing per row.
const SPLIT_ABOVE = 22;

function split(value: string): [string, string] {
  if (value.length <= SPLIT_ABOVE || value[0] !== '[' && !value.includes(':')) return ['', value];
  // After the fourth colon: the /64 prefix goes in front, the interface ID stays.
  let at = -1;
  for (let i = 0; i < 4; i++) {
    at = value.indexOf(':', at + 1);
    if (at < 0) return ['', value];
  }
  return [value.slice(0, at + 1), value.slice(at + 1)];
}

export function Addr({ value }: { value: string }) {
  const [head, tail] = split(value);
  return (
    <span className="fw-addr" title={value} data-addr={value}>
      {head && <span className="fw-addr-head" style={{ '--tail': tail.length } as CSSProperties}>{head}</span>}
      <span className="fw-addr-tail">{tail}</span>
    </span>
  );
}
