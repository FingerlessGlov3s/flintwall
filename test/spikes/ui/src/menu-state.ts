import { useCallback, useState } from 'react';
import { readJson, writeJson } from './storage';

// The menu tree remembers what's expanded and collapsed, between sessions.
const KEY = 'menu.open';
const DEFAULT_OPEN = ['firewall', 'interface'];

export function useMenuOpen() {
  const [open, setOpenState] = useState<string[]>(() => readJson<string[]>(KEY) ?? DEFAULT_OPEN);
  const setOpen = useCallback((keys: string[]) => {
    setOpenState(keys);
    writeJson(KEY, keys);
  }, []);
  const toggle = useCallback(
    (key: string, on: boolean) => {
      setOpenState((cur) => {
        const next = on ? [...new Set([...cur, key])] : cur.filter((k) => k !== key);
        writeJson(KEY, next);
        return next;
      });
    },
    [],
  );
  return { open, setOpen, toggle };
}
