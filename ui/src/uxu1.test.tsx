// T-UI-34's offline part: the widths a person dragged are kept per table in the view options and read back whole,
// only as positive numbers, forgotten when emptied; a table with widths is laid out at them, a header has a grip a
// keyboard can reach, and the history's long columns cut with an ellipsis, never break a word. Each check has its control.
import { beforeEach, describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { bindViewOptions, columnWidths, rememberColumnWidths, widthsName } from './wm/viewopts';
import { RecordTable } from './data/DataView';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

let entries: string[] = [];
beforeEach(() => {
  entries = [];
  bindViewOptions({
    entries: () => entries,
    set: (name, value) => {
      entries = entries.filter((e) => !e.startsWith(`${name}=`));
      if (value !== undefined) entries.push(`${name}=${value}`);
    },
  });
});

describe('remembered column widths', () => {
  it('are kept as view options named for the table, and read back', () => {
    rememberColumnWidths('history', { source: 240, author: 120 });
    expect(entries).toEqual([`${widthsName('history')}={"source":240,"author":120}`]);
    expect(columnWidths('history')).toEqual({ source: 240, author: 120 });
    // Control: another table has none.
    expect(columnWidths('sessions')).toEqual({});
  });
  it('are forgotten when none is left, and a damaged entry reads as none', () => {
    rememberColumnWidths('history', { source: 240 });
    rememberColumnWidths('history', {});
    expect(entries).toEqual([]);
    entries = [`${widthsName('history')}=[1,2]`];
    expect(columnWidths('history')).toEqual({});
    entries = [`${widthsName('history')}={"a":-5,"b":"x","c":99.6}`];
    expect(columnWidths('history')).toEqual({ c: 100 });
    entries = [`${widthsName('history')}=not json`];
    expect(columnWidths('history')).toEqual({});
  });
  it('are not kept when the entry would be longer than the box takes (256 characters)', () => {
    const many = Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`column-${i}`, 100]));
    rememberColumnWidths('answers', many);
    expect(entries).toEqual([]);
  });
});

describe('a table of answers', () => {
  const rows = [{ name: 'a', detail: 'long text' }];
  it('has a grip on each header, reachable by keyboard, and is laid out by the browser until a width is set', () => {
    const html = renderToStaticMarkup(<RecordTable rows={rows} />);
    expect(html.split('data-testid="col-resize"').length - 1).toBe(2);
    expect(html).toContain('tabindex="0"');
    expect(html).toContain('role="separator"');
    expect(html).not.toContain('table-layout');
  });
  it('is laid out at its remembered widths, fixed (control: with none, it is not)', () => {
    rememberColumnWidths('answers', { name: 100, detail: 300 });
    const html = renderToStaticMarkup(<RecordTable rows={rows} />);
    expect(html).toContain('table-layout:fixed');
    expect(html).toContain('width:400px');
    expect(html).toContain('width:100px');
    expect(html).toContain('fw-resized');
  });
  it('shows a cell cut short with its whole text on hover', () => {
    expect(renderToStaticMarkup(<RecordTable rows={rows} />)).toContain('title="long text"');
  });
});

describe('the styles', () => {
  const css = (f: string) => readFileSync(join(import.meta.dirname, 'styles', f), 'utf8');
  it('keep the history from breaking a word in the author, source and status, and cut them with an ellipsis', () => {
    const h3 = css('ux-h3.css');
    expect(h3).toMatch(/fw-hist-status[^{]*\{[^}]*white-space: nowrap[^}]*text-overflow: ellipsis/);
    expect(h3).not.toMatch(/td:nth-child\(n\+4\)\s*\{\s*overflow-wrap: anywhere/);
  });
  it('level a field label with its box, whatever sits beside it', () => {
    const shell = css('shell.css');
    expect(shell).toMatch(/\.fw-field \.fw-field-label[^{]*\{[^}]*margin: 0/);
    expect(shell).toMatch(/\.fw-field \.fw-field-head \{[^}]*min-height: 29px/);
  });
});
