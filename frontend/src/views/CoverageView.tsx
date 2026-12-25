import { useCallback, useEffect, useMemo, useState } from 'react'
import { CopyButton, Empty, Sev, Spinner } from '../components/ui'
import type { AspectState, CoverageMap, Held, HostCoverage, Period } from '../data/coverage/analyse'
import { loadCoverage, readUtc, savePeriod } from '../data/coverage/load'
import { ASPECT, ASPECTS, SOURCE, type Scope } from '../data/coverage/registry'
import { coverageText } from '../data/coverage/text'
import { toast, useStore } from '../state/store'
import { fmtNum, fmtUtc } from '../util/format'

const text = coverageText('en')
const HOSTS = 50
const ACCOUNTS = 50

/**
 * Coverage: what the evidence of the case can and cannot establish. The limits in plain sentences, as
 * the report prints them, what to collect next, then what they rest on: for each host, the tenant and
 * its accounts, what was recorded and when.
 */
export function CoverageView() {
  const kase = useStore((s) => s.currentCase)
  const jobs = useStore((s) => s.jobs.length)
  const rulesVersion = useStore((s) => s.rulesVersion)
  const [map, setMap] = useState<CoverageMap | null>(null)
  const [error, setError] = useState('')

  const read = useCallback(
    async (signal?: AbortSignal) => {
      if (!kase) return
      try {
        const m = await loadCoverage(kase, undefined, undefined, signal)
        if (signal?.aborted) return
        setMap(m)
        setError('')
      } catch (e) {
        if (!signal?.aborted) setError((e as Error).message)
      }
    },
    [kase],
  )
  useEffect(() => {
    const stop = new AbortController()
    void read(stop.signal)
    return () => stop.abort()
  }, [read, jobs, rulesVersion])

  if (!kase) return null
  const setPeriod = async (p: { from: number; to: number } | null) => {
    await savePeriod(kase.id!, p)
    await read()
  }
  const empty = map && !map.hosts.length && !map.tenant
  return (
    <div className="view">
      <div className="view-header">
        <h1>Coverage</h1>
        <span className="sub">
          {map
            ? `${fmtNum(map.hosts.length)} host(s)${map.tenant ? ' · Microsoft 365' : ''} · ${fmtNum(map.limits.length)} limit(s) · ${fmtNum(map.collect.length)} to collect or turn on`
            : 'what the evidence can and cannot establish'}
        </span>
      </div>
      <div className="view-body col" style={{ gap: 14 }}>
        {error && (
          <div className="hint" role="alert">
            The coverage could not be read: {error}
          </div>
        )}
        {!map && !error && <Spinner />}
        {empty && <Empty title="No evidence to map yet" hint="Add evidence, and this page says what it can and cannot establish." />}
        {map && !empty && (
          <>
            <PeriodPanel key={`${map.period?.from}-${map.period?.to}-${map.period?.by}`} period={map.period} save={setPeriod} />
            <Limits map={map} />
            <Collect map={map} />
            {map.hosts.length > 0 && <Matrix title="What was recorded, by host" scope="host" rows={map.hosts.map((h) => ({ name: h.name, aspects: h.aspects }))} />}
            {map.hosts.length > 0 && <Logs hosts={map.hosts} period={map.period} />}
            {map.tenant && <Matrix title="What was recorded, Microsoft 365" scope="tenant" rows={[{ name: 'whole tenant', aspects: map.tenant.aspects }]} />}
            {map.tenant && (
              <div className="panel">
                <div className="panel-h">When the Microsoft 365 records were written (UTC)</div>
                <div className="panel-b">
                  <Bars held={map.tenant.held} period={map.period} />
                </div>
              </div>
            )}
            {map.accounts.length > 0 && <Accounts map={map} />}
          </>
        )}
      </div>
    </div>
  )
}

function PeriodPanel({ period, save }: { period: Period | null; save: (p: { from: number; to: number } | null) => Promise<void> }) {
  const [from, setFrom] = useState(period ? fmtUtc(period.from) : '')
  const [to, setTo] = useState(period ? fmtUtc(period.to) : '')
  const submit = () => {
    const a = readUtc(from)
    const b = readUtc(to)
    if (a == null || b == null) return toast('err', 'write both times as 2026-04-02 08:15, in UTC')
    if (a >= b) return toast('err', 'the period must end after it starts')
    void save({ from: a, to: b })
  }
  return (
    <div className="panel">
      <div className="panel-h">Period examined</div>
      <div className="panel-b col" style={{ gap: 8 }}>
        <div>{text.period(period)}</div>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          <input className="input mono" style={{ width: 200 }} aria-label="period start, UTC" placeholder="2026-04-02 08:15" value={from} onChange={(e) => setFrom(e.target.value)} />
          <span className="dim">to</span>
          <input className="input mono" style={{ width: 200 }} aria-label="period end, UTC" placeholder="2026-04-09 18:00" value={to} onChange={(e) => setTo(e.target.value)} />
          <button className="btn sm" onClick={submit}>
            set the period
          </button>
          {period?.by === 'analyst' && (
            <button className="btn ghost sm" onClick={() => void save(null)}>
              follow the findings
            </button>
          )}
        </div>
        <div className="hint">An attacker is often there before the first finding: set the period you have to answer for, and the map says which logs do not reach it.</div>
      </div>
    </div>
  )
}

function Limits({ map }: { map: CoverageMap }) {
  const lines = map.limits.map((l) => ({ weight: l.weight, text: text.limit(l.say) }))
  return (
    <div className="panel">
      <div className="panel-h">
        What the evidence cannot establish <span className="spacer" />
        {lines.length > 0 && <CopyButton text={lines.map((l) => `- ${l.text}`).join('\n')} label="copy" />}
      </div>
      <div className="panel-b col" style={{ gap: 8 }}>
        {lines.length ? (
          lines.map((l, i) => (
            <div className="row" key={i} style={{ alignItems: 'flex-start', gap: 10 }}>
              <span style={{ flex: '0 0 72px' }}>
                <Sev sev={l.weight} />
              </span>
              <span style={{ overflowWrap: 'anywhere', maxWidth: 1100 }}>{l.text}</span>
            </div>
          ))
        ) : (
          <div>No limit found: what the map asks was recorded for the whole period on every host.</div>
        )}
        <div className="hint">The report prints these under "Where it stops", in its own language. They come from what the logs hold, not from any finding.</div>
      </div>
    </div>
  )
}

function Collect({ map }: { map: CoverageMap }) {
  if (!map.collect.length) return null
  const rows = map.collect.map((c) => ({ kind: c.kind, weight: c.weight, ...text.collect(c) }))
  return (
    <div className="panel">
      <div className="panel-h">
        To collect or turn on next <span className="spacer" />
        <CopyButton text={rows.map((r) => `- ${r.what}. ${r.why}${r.when ? ` (${r.when})` : ''}`).join('\n')} label="copy" />
      </div>
      <div className="panel-b" style={{ overflowX: 'auto' }}>
        <table className="table">
          <thead>
            <tr>
              <th>Weight</th>
              <th>What and where</th>
              <th>Why</th>
              <th>Time limit</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i}>
                <td>
                  <Sev sev={r.weight} />
                </td>
                <td className="sans" style={{ whiteSpace: 'normal', minWidth: 320 }}>
                  {r.what}
                </td>
                <td className="sans" style={{ whiteSpace: 'normal', minWidth: 220 }}>
                  {r.why}
                </td>
                <td className="sans" style={{ whiteSpace: 'normal', minWidth: 150 }}>
                  {r.when || '–'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** the levels, told by a shape as well as a colour */
const LEVEL: Record<string, { mark: string; color: string; bg: string }> = {
  full: { mark: '●', color: 'var(--sev-low)', bg: 'var(--sev-low-bg)' },
  part: { mark: '◐', color: 'var(--sev-medium)', bg: 'var(--sev-medium-bg)' },
  quiet: { mark: '◌', color: 'var(--sev-medium)', bg: 'transparent' },
  none: { mark: '○', color: 'var(--sev-high)', bg: 'var(--sev-high-bg)' },
  na: { mark: '–', color: 'var(--fg-3)', bg: 'transparent' },
}

function LevelMark({ level }: { level: string }) {
  return (
    <span aria-hidden style={{ color: LEVEL[level].color, marginRight: 5 }}>
      {LEVEL[level].mark}
    </span>
  )
}

function Matrix({ title, scope, rows }: { title: string; scope: Scope; rows: { name: string; aspects: AspectState[] }[] }) {
  const [shown, setShown] = useState(HOSTS)
  const [open, setOpen] = useState<{ row: number; aspect: string } | null>(null)
  const columns = ASPECTS.filter((a) => a.scope === scope && rows.some((r) => r.aspects.some((x) => x.aspect === a.id && x.level !== 'na')))
  const picked = open && rows[open.row]?.aspects.find((a) => a.aspect === open.aspect)
  return (
    <div className="panel">
      <div className="panel-h">{title}</div>
      <div className="panel-b col" style={{ gap: 8 }}>
        <div style={{ overflowX: 'auto' }}>
          <table className="table compact">
            <thead>
              <tr>
                <th>{scope === 'host' ? 'Host' : 'Scope'}</th>
                {columns.map((c) => (
                  <th key={c.id} title={c.label.en}>
                    {c.short.en}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, shown).map((r, i) => (
                <tr key={r.name}>
                  <td style={{ whiteSpace: 'nowrap' }}>{r.name}</td>
                  {columns.map((c) => {
                    const a = r.aspects.find((x) => x.aspect === c.id)
                    if (!a || a.level === 'na')
                      return (
                        <td key={c.id} className="dim">
                          –
                        </td>
                      )
                    const { word, note, why } = text.cell(a)
                    const on = open?.row === i && open.aspect === c.id
                    return (
                      <td key={c.id} style={{ background: LEVEL[a.level].bg }}>
                        <button
                          className="btn ghost xs"
                          style={{ color: 'var(--fg-1)' }}
                          aria-expanded={on}
                          aria-label={`${r.name}, ${c.label.en}: ${word}${note ? `, ${note}` : ''}`}
                          title={why}
                          onClick={() => setOpen(on ? null : { row: i, aspect: c.id })}
                        >
                          <LevelMark level={a.level} />
                          {word}
                          {note && <span className="dim">&nbsp;*</span>}
                        </button>
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {rows.length > shown && (
          <button className="btn xs" style={{ alignSelf: 'flex-start' }} onClick={() => setShown(shown + HOSTS)}>
            show {fmtNum(Math.min(HOSTS, rows.length - shown))} more of {fmtNum(rows.length)}
          </button>
        )}
        {open && picked ? (
          <div className="card" role="status">
            <b>
              {rows[open.row].name}: {ASPECT.get(open.aspect)!.label.en}
            </b>
            <div>
              {[text.cell(picked).word, text.cell(picked).note].filter(Boolean).join(', ')}. {text.cell(picked).why}
            </div>
          </div>
        ) : (
          <div className="hint">
            Recorded: each occurrence was written down. In part: only traces that do not keep each one. * not for the whole period. Select a cell for what it rests on and what is missing.
          </div>
        )}
      </div>
    </div>
  )
}

function Logs({ hosts, period }: { hosts: HostCoverage[]; period: Period | null }) {
  const [name, setName] = useState(hosts[0].host)
  const host = hosts.find((h) => h.host === name) ?? hosts[0]
  return (
    <div className="panel">
      <div className="panel-h">
        When the logs of a host were written (UTC) <span className="spacer" />
        <select className="input" style={{ width: 'auto' }} aria-label="host" value={host.host} onChange={(e) => setName(e.target.value)}>
          {hosts.map((h) => (
            <option key={h.host} value={h.host}>
              {h.name}
            </option>
          ))}
        </select>
      </div>
      <div className="panel-b col" style={{ gap: 8 }}>
        <Bars held={host.held} period={period} />
        {host.other > 0 && <div className="hint">{fmtNum(host.other)} other log(s) of this host are in the case; the map does not use them.</div>}
      </div>
    </div>
  )
}

const pct = (v: number) => `${(v * 100).toFixed(3)}%`

/** One line per kind of evidence: solid where it holds records, empty where it holds none for six hours or more. */
function Bars({ held, period }: { held: Held[]; period: Period | null }) {
  const span = useMemo(() => {
    const at = held.flatMap((x) => [x.first, x.last, x.observed]).filter((v): v is number => v != null)
    if (period) at.push(period.from, period.to)
    if (!at.length) return null
    const from = at.reduce((a, b) => Math.min(a, b))
    const to = at.reduce((a, b) => Math.max(a, b))
    return { from, to: Math.max(to, from + 60_000) }
  }, [held, period])
  if (!held.length) return <div>None of the logs the map knows is in the case.</div>
  const x = (t: number) => (span ? (t - span.from) / (span.to - span.from) : 0)
  return (
    <div className="col" style={{ gap: 4 }}>
      {span && (
        <div className="row small dim mono" style={{ marginLeft: 230, marginRight: 100, justifyContent: 'space-between' }}>
          <span>{fmtUtc(span.from)}</span>
          <span>{fmtUtc(span.to)}</span>
        </div>
      )}
      {held.map((s) => {
        const label = SOURCE.get(s.source)!.label.en
        const said =
          s.first != null && s.last != null
            ? `${fmtNum(s.count)} record(s), ${fmtUtc(s.first)} to ${fmtUtc(s.last)}`
            : s.observed != null
              ? `${fmtNum(s.count)} row(s), taken at ${fmtUtc(s.observed)}`
              : `${fmtNum(s.count)} row(s), no time`
        return (
          <div className="row" key={s.source} style={{ gap: 10 }} title={`${label}: ${said}`}>
            <span className="small" style={{ flex: '0 0 220px', textAlign: 'right' }}>
              {label}
            </span>
            <div role="img" aria-label={`${label}: ${said}`} style={{ position: 'relative', flex: 1, height: 14, background: 'var(--surface-3)', borderRadius: 2, overflow: 'hidden' }}>
              {span && period && (
                <span style={{ position: 'absolute', top: 0, bottom: 0, left: pct(x(period.from)), width: pct(x(period.to) - x(period.from)), minWidth: 1, background: 'var(--line-2)' }} />
              )}
              {span &&
                s.runs.map((r, i) => (
                  <span
                    key={i}
                    style={{ position: 'absolute', top: 2, bottom: 2, left: `min(${pct(x(r[0]))}, calc(100% - 2px))`, width: pct(x(r[1]) - x(r[0])), minWidth: 2, background: 'var(--sev-low)' }}
                  />
                ))}
              {span && s.observed != null && <span style={{ position: 'absolute', top: 0, bottom: 0, left: `min(${pct(x(s.observed))}, calc(100% - 3px))`, width: 3, background: 'var(--fg-2)' }} />}
            </div>
            <span className="small mono dim" style={{ flex: '0 0 90px', textAlign: 'right' }}>
              {fmtNum(s.count)}
            </span>
          </div>
        )
      })}
      <div className="hint" style={{ marginLeft: 230 }}>
        Blue: records are there, with no break of six hours or more.{period ? ' Darker band: the period examined.' : ''} A thin grey mark: a snapshot, taken once.
      </div>
    </div>
  )
}

const ACCOUNT_WORD = { full: 'recorded', part: 'in part', quiet: 'none for this account', none: 'not recorded' }

function Accounts({ map }: { map: CoverageMap }) {
  const [shown, setShown] = useState(ACCOUNTS)
  const columns = ASPECTS.filter((a) => map.accounts.some((x) => x.aspects.some((y) => y.aspect === a.id)))
  const total = Math.max(map.tenant?.accountsTotal ?? 0, map.accounts.length)
  return (
    <div className="panel">
      <div className="panel-h">What was recorded, by Microsoft 365 account</div>
      <div className="panel-b col" style={{ gap: 8 }}>
        <div style={{ overflowX: 'auto' }}>
          <table className="table compact">
            <thead>
              <tr>
                <th>Account</th>
                <th>Records</th>
                {columns.map((c) => (
                  <th key={c.id} title={c.label.en}>
                    {c.short.en}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {map.accounts.slice(0, shown).map((a) => (
                <tr key={a.account}>
                  <td>
                    {a.account}
                    {a.named && <span className="dim"> · in a finding</span>}
                  </td>
                  <td>{fmtNum(a.rows)}</td>
                  {columns.map((c) => {
                    const x = a.aspects.find((y) => y.aspect === c.id)
                    if (!x)
                      return (
                        <td key={c.id} className="dim">
                          –
                        </td>
                      )
                    return (
                      <td key={c.id} style={{ background: LEVEL[x.level].bg }} title={x.first != null && x.last != null ? `${fmtUtc(x.first)} to ${fmtUtc(x.last)}` : undefined}>
                        <LevelMark level={x.level} />
                        {ACCOUNT_WORD[x.level]}
                        {x.count > 0 && <span className="dim"> {fmtNum(x.count)}</span>}
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {map.accounts.length > shown && (
          <button className="btn xs" style={{ alignSelf: 'flex-start' }} onClick={() => setShown(shown + ACCOUNTS)}>
            show {fmtNum(Math.min(ACCOUNTS, map.accounts.length - shown))} more of {fmtNum(map.accounts.length)}
          </button>
        )}
        <div className="hint">
          Accounts named by a finding first{total > map.accounts.length ? `; ${fmtNum(total)} account(s) have records, ${fmtNum(map.accounts.length)} are listed` : ''}. "None for this account": the
          tenant has such records and none is this account's.
        </div>
      </div>
    </div>
  )
}
