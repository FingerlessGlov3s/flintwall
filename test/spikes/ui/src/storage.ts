// Per-user storage. The spec keeps this on the box, so it follows the user between
// browsers. localStorage stands in for it here, behind an interface small enough to
// swap: a real one reads a cache filled at login, and writes through to the server.
export interface UserStore {
  get(key: string): string | null;
  set(key: string, value: string): void;
  remove(key: string): void;
  keys(prefix: string): string[];
}

const PREFIX = 'flintwall.spike.';

function localStore(): UserStore {
  const memory = new Map<string, string>();
  // Storage can throw in a private window, so nothing here may depend on it working.
  const safe = <T,>(fn: () => T, fallback: T): T => {
    try {
      return fn();
    } catch {
      return fallback;
    }
  };
  return {
    get: (key) => safe(() => localStorage.getItem(PREFIX + key), memory.get(key) ?? null),
    set: (key, value) => {
      memory.set(key, value);
      safe(() => localStorage.setItem(PREFIX + key, value), undefined);
    },
    remove: (key) => {
      memory.delete(key);
      safe(() => localStorage.removeItem(PREFIX + key), undefined);
    },
    keys: (prefix) =>
      safe(
        () => Object.keys(localStorage).filter((k) => k.startsWith(PREFIX + prefix)).map((k) => k.slice(PREFIX.length)),
        [...memory.keys()].filter((k) => k.startsWith(prefix)),
      ),
  };
}

export const userStore: UserStore = localStore();

export function readJson<T>(key: string): T | null {
  const raw = userStore.get(key);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}
export const writeJson = (key: string, value: unknown) => userStore.set(key, JSON.stringify(value));
