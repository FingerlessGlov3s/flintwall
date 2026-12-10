import type { ComponentType, LazyExoticComponent } from 'react';

// Special windows registered by kind, so a group of them can be added in a file of its own: the window manager
// takes a registered kind as one of its own (size, title, a saved layout that names it), the desktop draws it, and
// the taskbar shows its icon (06-webui.md, Special windows). The kinds built before this registry stay where they
// were.

/** What a special window's body is given: its window, its own state, and its size for virtual tables. */
export interface KindProps {
  winId: number;
  arg?: string;
  row?: string;
  path: string;
  width: number;
  height: number;
}

export interface KindSpec {
  kind: string;
  /** The default size, width and height. */
  size: [number, number];
  title: (w: { path: string; row?: string; arg?: string }) => string;
  /** A small line beside the title, such as the CLI path of what the window shows (A-4981). */
  subtitle?: (w: { path: string; row?: string; arg?: string }) => string;
  icon: ComponentType;
  body: LazyExoticComponent<ComponentType<KindProps>> | ComponentType<KindProps>;
  /** Drawn only once the window has a height (virtual tables need one). */
  needsSize?: boolean;
  /** One window of the kind for one row: opening it again brings the open one forward. */
  single?: boolean;
}

const kinds = new Map<string, KindSpec>();

export function registerKind(k: KindSpec) {
  kinds.set(k.kind, k);
}

export const kindSpec = (kind: string): KindSpec | undefined => kinds.get(kind);
