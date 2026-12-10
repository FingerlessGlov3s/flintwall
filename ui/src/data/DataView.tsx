import { useEffect, useState, type ReactNode } from 'react';
import { StatusValue } from '../windows/StatusView';
import { summary } from '../schema/status';
import type { StatusMeta, TypeMeta } from '../schema/types';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { ActionTag } from '../fw/bits';
import { loadZones, zoneByName, zoneColours } from '../fw/stores';
import { wm } from '../wm/store';
import { ResizableTh, useColWidths } from './colresize';

// Structured data as a person reads it, never as JSON text (A-4665): a record as named values, a list of records as
// a small table with named columns, a list of words as chips, and something deeper as a tree that opens. A typed
// value (a record's parts, an action's declared answer) is written by its type, its unit included; an untyped one
// (a json status, an answer part nobody declared) by its shape. Two shapes the firewall's answers have are drawn as
// what they are: an alias the address is in (its name, its type, why), and a rule that uses it (its name, its
// action, its zone pairs in the zones' colours).

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isScalar = (v: unknown) => v === null || ['string', 'number', 'boolean'].includes(typeof v);
const present = (v: unknown) => v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && v.length === 0);

/** An alias an address is in: its name, its type and why. */
export const isAliasHit = (r: unknown) => isObj(r) && typeof r.alias === 'string' && 'why' in r;
/** A rule that uses an alias: its name, its action and its zone pairs. */
export const isRuleUse = (r: unknown) => isObj(r) && typeof r.rule === 'string' && 'action' in r && 'pairs' in r;

/** A pair written "FROM -> TO", as the lookup gives it. */
export function splitPair(p: string): [string, string] {
  const m = /^\s*(.*?)\s*(?:->|>|→)\s*(.*?)\s*$/.exec(p);
  return m ? [m[1], m[2]] : [p, ''];
}

function AliasHits({ rows }: { rows: Obj[] }) {
  return (
    <ul className="fw-data-hits" data-testid="data-aliases">
      {rows.map((r, i) => (
        <li key={i} className="fw-data-hit" data-alias={String(r.alias)}>
          <button type="button" className="fw-chip fw-data-alias" title={t('data.alias.open')} onClick={() => wm.open({ kind: 'object', path: '/firewall/alias-list', row: String(r.alias) })} data-testid="data-alias-chip">
            <Text value={r.alias} />
          </button>
          {present(r.type) && (
            <span className="fw-chip fw-data-type" data-testid="data-alias-type">
              <Text value={r.type} />
            </span>
          )}
          {present(r.why) && (
            <span className="fw-data-why">
              <Text value={r.why} untrusted />
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

/** A zone by name in its colour, as the firewall's chips draw it; the zones are read once, then the chip redraws. */
function Zone({ name }: { name: string }) {
  const c = zoneByName(name)?.color ?? '';
  const known = c && c !== 'none' && zoneColours().includes(c);
  return (
    <span className={`fw-zone${known ? ` fw-zone-${c}` : ''}`} data-testid="zone-chip" data-zone={name} data-color={known ? c : 'none'}>
      {name}
    </span>
  );
}

function Pair({ pair }: { pair: string }) {
  const [from, to] = splitPair(pair);
  return (
    <span className="fw-pair" aria-label={`${from} > ${to}`}>
      <Zone name={from} />
      {to && (
        <>
          <span className="fw-pair-arrow" aria-hidden="true">
            {' > '}
          </span>
          <Zone name={to} />
        </>
      )}
    </span>
  );
}

function RuleUses({ rows }: { rows: Obj[] }) {
  const [, bump] = useState(0);
  useEffect(() => void loadZones().then(() => bump((n) => n + 1)), []);
  return (
    <ul className="fw-data-hits" data-testid="data-rules">
      {rows.map((r, i) => (
        <li key={i} className="fw-data-hit" data-rule={String(r.rule)}>
          <button type="button" className="fw-chip fw-data-rule" title={t('data.rule.open')} onClick={() => wm.open({ kind: 'object', path: '/firewall/rule', row: String(r.rule) })} data-testid="data-rule-chip">
            <Text value={r.rule} />
          </button>
          <ActionTag action={String(r.action ?? '')} />
          {(Array.isArray(r.pairs) ? r.pairs : []).map((p, j) => (
            <Pair key={j} pair={String(p)} />
          ))}
        </li>
      ))}
    </ul>
  );
}

/** Words as chips: a list's items, each one chip, so a list never runs on as one line. */
function Chips({ items, elem }: { items: unknown[]; elem?: TypeMeta }) {
  const [all, setAll] = useState(false);
  const many = items.length > 24 && !all;
  const shown = many ? items.slice(0, 24) : items;
  return (
    <span className="fw-data-chips" data-testid="data-chips">
      {shown.map((x, i) => (
        <span key={i} className="fw-chip fw-data-chip">
          {elem ? <StatusValue type={elem} value={x} cell /> : <Text value={x} untrusted />}
        </span>
      ))}
      {many && (
        <button type="button" className="fw-linklike" onClick={() => setAll(true)}>
          {t('data.more', { n: items.length - 24 })}
        </button>
      )}
    </span>
  );
}

/** One cell of a table: a typed value, a word, or something deeper as a tree that opens. */
function Cell({ v, type }: { v: unknown; type?: TypeMeta }) {
  if (!present(v) && v !== false && v !== 0) return <span className="fw-unset">{'–'}</span>;
  if (type && type.kind !== 'json' && type.kind !== 'record' && !(type.kind === 'list' && (type.elem?.kind === 'record' || type.elem?.kind === 'json'))) {
    if (type.kind === 'list' && Array.isArray(v)) return <Chips items={v} elem={type.elem} />;
    return <StatusValue type={type} value={v} cell />;
  }
  if (isScalar(v)) return <Text value={v} untrusted />;
  if (Array.isArray(v) && v.every(isScalar)) return <Chips items={v} />;
  return <Tree value={v} type={type} />;
}

/** Something deep, closed until opened, its summary in words on the line that opens it. */
function Tree({ value, type }: { value: unknown; type?: TypeMeta }) {
  return (
    <details className="fw-data-tree" data-testid="data-tree">
      <summary>
        <Text value={summary(value)} />
      </summary>
      <DataView value={value} type={type} />
    </details>
  );
}

/** A table with more columns than this keeps the first of them in a narrow window and says how many it leaves out (A-5266). */
export const FIT_COLUMNS = 7;

/** A list of records as a table: the declared columns that any row has, or every key the rows have. */
export function RecordTable({ rows, fields, testid, widthsId = 'answers' }: { rows: unknown[]; fields?: StatusMeta[]; testid?: string; widthsId?: string }) {
  const cw = useColWidths(widthsId);
  const objs = rows.filter(isObj);
  const cols: StatusMeta[] = fields?.length
    ? fields.filter((f) => objs.some((r) => present(r[f.name]) || r[f.name] === 0 || r[f.name] === false))
    : [...new Set(objs.flatMap((r) => Object.keys(r)))].map((name) => ({ name, type: { kind: 'json' } }));
  if (objs.length && objs.every(isAliasHit) && cols.every((c) => ['alias', 'type', 'why'].includes(c.name))) return <AliasHits rows={objs} />;
  if (objs.length && objs.every(isRuleUse) && cols.every((c) => ['rule', 'action', 'pairs'].includes(c.name))) return <RuleUses rows={objs} />;
  if (!objs.length) return <div className="fw-empty">{t('list.empty')}</div>;
  const fit = cols.length > FIT_COLUMNS;
  const lo = (i: number) => (fit && i >= FIT_COLUMNS ? 'fw-lo' : undefined);
  return (
    <div className={fit ? 'fw-data-fit' : undefined} data-fit={fit ? cols.length - FIT_COLUMNS : undefined}>
    <div className="fw-data-table" data-testid={testid ?? 'data-table'}>
      <table ref={cw.tableRef} className={cw.table.className} style={cw.table.style}>
        <thead>
          <tr>
            {cols.map((c, i) => (
              <ResizableTh key={c.name} cw={cw} id={c.name} title={c.help} scope="col" className={lo(i)}>
                {c.name}
              </ResizableTh>
            ))}
          </tr>
        </thead>
        <tbody>
          {objs.map((r, i) => (
            <tr key={i}>
              {cols.map((c, i) => (
                <td key={c.name} data-col={c.name} className={lo(i)} title={isScalar(r[c.name]) && present(r[c.name]) ? String(r[c.name]) : undefined}>
                  <Cell v={r[c.name]} type={c.type.kind === 'json' ? undefined : c.type} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
    {fit && (
      <div className="fw-data-fit-note" data-testid="data-fit-note">
        {t('data.fit.hidden', { n: cols.length - FIT_COLUMNS })}
      </div>
    )}
    </div>
  );
}

/** A record as named values: the declared parts in order, then any part nobody declared. A part with no value is left out. */
export function RecordView({ value, fields, hideEmpty = true }: { value: Obj; fields?: StatusMeta[]; hideEmpty?: boolean }) {
  const declared = fields ?? [];
  const rest = Object.keys(value).filter((k) => !declared.some((f) => f.name === k));
  const rows: { name: string; help?: string; node: ReactNode; v: unknown }[] = [
    ...declared.map((f) => ({ name: f.name, help: f.help, v: value[f.name], node: <DataView value={value[f.name]} type={f.type} name={f.name} /> })),
    ...rest.map((k) => ({ name: k, v: value[k], node: <DataView value={value[k]} name={k} /> })),
  ].filter((r) => !hideEmpty || present(r.v) || r.v === 0 || r.v === false);
  return (
    <dl className="fw-dl fw-data-record" data-testid="data-record">
      {rows.map((r) => (
        <div key={r.name} className="fw-dl-row" title={r.help}>
          <dt>{r.name}</dt>
          <dd data-name={r.name}>{r.node}</dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * Any value from the box, structured as it is. type, where known, is the status type it is declared with; name is
 * the field's, for tests to find it.
 */
export function DataView({ value, type, name }: { value: unknown; type?: TypeMeta; name?: string }) {
  const k = type?.kind;
  if (value === undefined || value === null) return <StatusValue type={type ?? { kind: 'string' }} value={undefined} name={name} />;
  if (k === 'record' && isObj(value)) return <RecordView value={value} fields={type?.fields} />;
  if (k === 'list' && Array.isArray(value)) {
    const e = type?.elem;
    if (e?.kind === 'record') return <RecordTable rows={value} fields={e.fields} />;
    if (e && e.kind !== 'json' && value.every(isScalar)) return value.length ? <Chips items={value} elem={e} /> : <span className="fw-unset">{t('data.none')}</span>;
  }
  if (type && k !== 'json' && k !== 'record' && k !== 'list') return <StatusValue type={type} value={value} name={name} />;
  // By shape: nothing typed it, or the type is structured data.
  if (isScalar(value)) return <Text value={value} untrusted />;
  if (Array.isArray(value)) {
    if (!value.length) return <span className="fw-unset">{t('data.none')}</span>;
    if (value.every(isScalar)) return <Chips items={value} />;
    if (value.every(isObj)) return <RecordTable rows={value} />;
    return (
      <ol className="fw-data-list">
        {value.map((x, i) => (
          <li key={i}>
            <DataView value={x} />
          </li>
        ))}
      </ol>
    );
  }
  if (isObj(value)) return <RecordView value={value} />;
  return <Text value={value} />;
}
