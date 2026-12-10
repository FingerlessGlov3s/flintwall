// The webtop's own keys (06-webui.md, Windows: Keyboard): Ctrl+K opens the search, and the menu key or Shift+F10
// opens the context menu of whatever has focus, as a right-click does (A-4363). A terminal keeps its keys: Ctrl+K
// is the CLI's there.

/** Whether a key event is the context-menu key or Shift+F10. */
export const isMenuKey = (e: { key: string; shiftKey: boolean }) => e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10');

/** Whether a key event is Ctrl+K (or Cmd+K), not inside a terminal. */
export function isSearchKey(e: { key: string; ctrlKey: boolean; metaKey: boolean; altKey: boolean; shiftKey: boolean }, inTerminal: boolean): boolean {
  return !inTerminal && (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k';
}

/** Installs the keys on the document; returns the way to take them off. */
export function installKeys(openSearch: () => void): () => void {
  const onKey = (e: KeyboardEvent) => {
    const el = document.activeElement as HTMLElement | null;
    const inTerminal = !!el?.closest('.xterm');
    if (isSearchKey(e, inTerminal)) {
      e.preventDefault();
      openSearch();
      return;
    }
    if (isMenuKey(e) && el && el !== document.body && !inTerminal) {
      e.preventDefault();
      const r = el.getBoundingClientRect();
      const ev = new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: r.left + 8, clientY: r.top + Math.min(r.height, 24), button: 2 });
      (ev as MouseEvent & { fwKeyboard?: boolean }).fwKeyboard = true;
      el.dispatchEvent(ev);
    }
  };
  document.addEventListener('keydown', onKey, true);
  return () => document.removeEventListener('keydown', onKey, true);
}
