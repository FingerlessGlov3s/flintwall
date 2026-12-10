// A save in one window tells the others that show the same path, so a list shows a change made in a form at once.
const ls = new Set<(path: string) => void>();
export const dataChanged = (path: string) => ls.forEach((l) => l(path));
export function onDataChanged(l: (path: string) => void) {
  ls.add(l);
  return () => void ls.delete(l);
}
