import { WinIcon } from '../shell/icons';
import { decodeSpec } from '../shell/favs';
import { wm } from '../wm/store';
import type { Hit } from './find';

/**
 * A search result's window icon, the one its window shows (A-4550), for every kind of result: an object's or a field's
 * by its path, a row's (a rule, an interface, an alias, a zone) by the object it is a row of, an open window's own, a
 * window the search can open (the special windows, and the pinned and recent ones, which carry their spec), and an
 * address (its details window's). Always an icon: a result with none is a fault (INT-SEARCH-ICON).
 */
export function hitIcon(h: Hit) {
  const a = h.act;
  switch (a.t) {
    case 'object':
      return <WinIcon kind="list" path={a.path} />;
    case 'row':
      return <WinIcon kind="object" path={a.path} />;
    case 'win': {
      const w = wm.spec(a.id);
      return w ? <WinIcon kind={w.kind} path={w.path} /> : <WinIcon kind="object" />;
    }
    case 'special': {
      if (a.id.startsWith('spec:')) {
        const s = decodeSpec(a.id.slice(5));
        if (s) return <WinIcon kind={s.kind} path={s.path} />;
        return <WinIcon kind="object" />;
      }
      return <WinIcon kind={a.id} />;
    }
    case 'address':
      return <WinIcon kind="address" />;
  }
}
