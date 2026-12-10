// xterm.js writes its renderer's and scrollbar's rules into <style> elements and some colours into style
// attributes. The policy refuses both (style-src 'self', no 'unsafe-inline'), so unpatched the terminal draws with
// no theme, no cell sizes and no truecolour (A-4323). This shim turns exactly those writes into CSSOM, which the
// policy allows: a style element xterm makes becomes an inert element whose text goes to a constructed stylesheet,
// and a style attribute it sets becomes the element's style declaration. Only calls from the terminal's own chunk
// (the code of this module and of xterm.js, bundled together) are changed, found by the call's stack: a style
// element anything else makes is left alone, so the browser tour still sees any other violation.

let installed = false;
let chunkURL = '';

/** True when the current call comes from the terminal's chunk. */
function fromTerminalChunk(): boolean {
  if (!chunkURL) return false;
  const stack = new Error().stack ?? '';
  // The first line is the message, then this function, then the patched method: the caller after them must be in the
  // chunk itself, so a call that only passes through it (React's, say) is not taken.
  return (stack.split('\n')[3] ?? '').includes(chunkURL);
}

function shimStyle(doc: Document): HTMLElement {
  const el = doc.createElement('fw-xterm-css') as HTMLElement;
  el.hidden = true;
  const sheet = new CSSStyleSheet();
  let text = '';
  let adopted = false;
  const adopt = () => {
    if (!adopted && el.isConnected) {
      doc.adoptedStyleSheets = [...doc.adoptedStyleSheets, sheet];
      adopted = true;
    }
  };
  Object.defineProperty(el, 'textContent', {
    get: () => text,
    set: (v: string | null) => {
      text = v ?? '';
      sheet.replaceSync(text);
      adopt();
    },
  });
  // xterm appends the element and then writes it, or the other way round: either way the sheet goes in once
  // the element is in the document, and comes out with it.
  const origRemove = el.remove.bind(el);
  el.remove = () => {
    origRemove();
    doc.adoptedStyleSheets = doc.adoptedStyleSheets.filter((s) => s !== sheet);
    adopted = false;
  };
  queueMicrotask(adopt);
  return el;
}

/** Installs the shim once. url is the terminal chunk's own (import.meta.url). */
export function installStyleShim(url: string) {
  if (installed) return;
  installed = true;
  chunkURL = url.split('?')[0];
  const origCreate = Document.prototype.createElement;
  Document.prototype.createElement = function (this: Document, tag: string, opts?: ElementCreationOptions) {
    if (typeof tag === 'string' && tag.toLowerCase() === 'style' && fromTerminalChunk()) return shimStyle(this);
    return origCreate.call(this, tag, opts);
  } as typeof Document.prototype.createElement;
  const origSet = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (this: Element, name: string, value: string) {
    if (name.toLowerCase() === 'style' && this instanceof HTMLElement && fromTerminalChunk()) {
      this.style.cssText = value;
      return;
    }
    return origSet.call(this, name, value);
  };
}

/** For the tests: whether a call from here counts as the terminal's. */
export const _test = { fromTerminalChunk, setChunk: (u: string) => (chunkURL = u) };
