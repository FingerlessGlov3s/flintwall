import { useMemo, useRef, useState } from 'react';
import { Button } from 'antd';
import { PauseCircleOutlined, PlayCircleOutlined } from '@ant-design/icons';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { ResizableTh, useColWidths } from '../data/colresize';
import { count, kbit, MAX_FLOW_ROWS, nextSort, orderFlows, protoOf, type Sort, type SortKey, type TrafficTable } from './trafficrows';

// /tool/traffic's run (the live traffic table): the table the core sends every interval, drawn as a table.
// It is not a scroll area: the window's pane is the one scroll, and the header sticks to the top of it.

export const trafficTool = (path: string) => path === '/tool/traffic';

function Card({ label, value, testid }: { label: string; value: string; testid: string }) {
  return (
    <div className="fw-stat" data-testid={testid} data-value={value}>
      <span className="fw-stat-label">{label}</span>
      <span className="fw-stat-value">{value}</span>
    </div>
  );
}

export function TrafficResult({ table, out, running }: { table: TrafficTable | null; out: Record<string, unknown> | null; running: boolean }) {
  const cw = useColWidths('traffic');
  const [paused, setPaused] = useState(false);
  const [sort, setSort] = useState<Sort | null>(null);
  const held = useRef<TrafficTable | null>(null);
  // While paused the table stays as it was when Pause was pressed; the run goes on underneath.
  if (!paused || !held.current) held.current = table;
  const shown = paused ? held.current : table;
  const seen = useRef(new Map<string, number>());
  const rows = useMemo(() => (shown ? orderFlows(shown.flows, seen.current, sort) : []), [shown, sort]);
  const state = running ? (paused ? 'paused' : 'running') : 'stopped';
  const drawn = rows.slice(0, MAX_FLOW_ROWS);
  const vlan = rows.some((f) => f['has-vlan']);
  const dscp = rows.some((f) => f['has-dscp']);

  const head = (key: SortKey, label: string) => (
    <ResizableTh cw={cw} id={key} scope="col" className="fw-num" aria-sort={sort?.key === key ? (sort.dir === 'desc' ? 'descending' : 'ascending') : 'none'}>
      <button type="button" className="fw-th-sort" onClick={() => setSort((s) => nextSort(s, key))} title={t('tr.sort.help', { col: label })} data-testid={`tr-sort-${key}`}>
        {label}
        {sort?.key === key ? (sort.dir === 'desc' ? ' \u25BE' : ' \u25B4') : ''}
      </button>
    </ResizableTh>
  );

  return (
    <div className="fw-tool-result fw-traffic" data-testid="tool-result" data-tool="traffic" data-state={state}>
      <div className="fw-traffic-bar">
        <span className={`fw-tool-word fw-tool-${state === 'running' ? 'ok' : state === 'paused' ? 'warn' : 'bad'}`} data-testid="tr-state" data-state={state}>
          {t(state === 'running' ? 'tr.running' : state === 'paused' ? 'tr.paused' : 'tr.stopped')}
        </span>
        {shown?.time && <span className="fw-note">{t('tr.updated', { time: shown.time, seconds: String(shown.seconds ?? '') })}</span>}
        <span className="fw-grow" />
        {running && (
          <Button size="small" icon={paused ? <PlayCircleOutlined /> : <PauseCircleOutlined />} onClick={() => setPaused((p) => !p)} title={t('tr.pause.help')} data-testid="tr-pause">
            {t(paused ? 'tr.resume' : 'tr.pause')}
          </Button>
        )}
      </div>
      {shown && (
        <div className="fw-stats" data-testid="tr-summary">
          <Card label={`${t('tr.total')} ${t('tr.col.tx')}`} value={kbit(shown.total.tx)} testid="tr-total-tx" />
          <Card label={`${t('tr.total')} ${t('tr.col.rx')}`} value={kbit(shown.total.rx)} testid="tr-total-rx" />
          <Card label={t('tr.flows')} value={count(shown['flows-held'] ?? shown.flows.length)} testid="tr-held" />
          <Card label={t('tr.dropped')} value={count(shown['dropped-by-kernel'])} testid="tr-dropped" />
          <Card label={t('tr.malformed')} value={count(shown.malformed)} testid="tr-malformed" />
        </div>
      )}
      {!shown ? (
        running ? <p className="fw-note">{t('tr.waiting')}</p> : null
      ) : (
        <>
          <table ref={cw.tableRef} className={`fw-tool-table fw-flat-table ${cw.table.className}`} style={cw.table.style} data-testid="traffic-table" aria-label={t('tr.table')}>
            <thead>
              <tr>
                <ResizableTh cw={cw} id="src" scope="col">{t('tr.col.src')}</ResizableTh>
                <ResizableTh cw={cw} id="dst" scope="col">{t('tr.col.dst')}</ResizableTh>
                <ResizableTh cw={cw} id="proto" scope="col">{t('tr.col.proto')}</ResizableTh>
                {head('sport', t('tr.col.sport'))}
                {head('dport', t('tr.col.dport'))}
                {vlan && <ResizableTh cw={cw} id="vlan" scope="col" className="fw-num">{t('tr.col.vlan')}</ResizableTh>}
                {dscp && <ResizableTh cw={cw} id="dscp" scope="col" className="fw-num">{t('tr.col.dscp')}</ResizableTh>}
                {head('tx', t('tr.col.tx'))}
                {head('rx', t('tr.col.rx'))}
                {head('txp', t('tr.col.txp'))}
                {head('rxp', t('tr.col.rxp'))}
              </tr>
            </thead>
            <tbody>
              {drawn.map((f) => (
                <tr key={`${f.family}|${f['src-address']}|${f['dst-address']}|${f['src-port']}|${f['dst-port']}|${f['ip-protocol']}|${f['mac-protocol']}|${f['vlan-id']}|${f.dscp}`} data-testid="traffic-row" data-family={f.family ?? ''}>
                  <td><Text value={f['src-address'] || '\u2013'} mono untrusted /></td>
                  <td><Text value={f['dst-address'] || '\u2013'} mono untrusted /></td>
                  <td><Text value={protoOf(f) || '\u2013'} untrusted /></td>
                  <td className="fw-num">{f['src-port'] || '\u2013'}</td>
                  <td className="fw-num">{f['dst-port'] || '\u2013'}</td>
                  {vlan && <td className="fw-num">{f['has-vlan'] ? f['vlan-id'] : ''}</td>}
                  {dscp && <td className="fw-num">{f['has-dscp'] ? f.dscp : ''}</td>}
                  <td className="fw-num" data-testid="tr-tx">{kbit(f.tx)}</td>
                  <td className="fw-num" data-testid="tr-rx">{kbit(f.rx)}</td>
                  <td className="fw-num">{count(f['tx-packets'])}</td>
                  <td className="fw-num">{count(f['rx-packets'])}</td>
                </tr>
              ))}
              {rows.length === 0 && (
                <tr>
                  <td colSpan={8} className="fw-note" data-testid="traffic-empty">{t('tr.empty')}</td>
                </tr>
              )}
            </tbody>
          </table>
          {rows.length > drawn.length && <p className="fw-note" data-testid="tr-cut">{t('tr.rows.cut', { shown: drawn.length, all: rows.length })}</p>}
          {(shown['flows-folded'] ?? 0) > 0 && shown.other && (
            <p className="fw-note" data-testid="tr-folded">
              {t('tr.folded', { n: shown['flows-folded']! })}: {t('tr.col.tx')} {kbit(shown.other.tx)}, {t('tr.col.rx')} {kbit(shown.other.rx)}
            </p>
          )}
        </>
      )}
      {typeof out?.command === 'string' && (
        <p className="fw-tool-command" data-testid="tool-command">
          <span className="fw-note">{t('tool.command')} </span>
          <Text value={out.command} mono />
        </p>
      )}
    </div>
  );
}
