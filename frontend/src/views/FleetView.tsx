import { useCallback, useEffect, useMemo, useState } from 'react'
import { IconDownload } from '../components/Icons'
import { Empty, Flyout, Modal, Spinner } from '../components/ui'
import { viewerReason } from '../data/access'
import { VERDICTS, type Cite, type HostResult, type TraceResult, type Verdict } from '../data/fleet/assess'
import { addCustomChecks, loadChecks, removeCustomCheck, say, type HostCheck } from '../data/fleet/checks'
import { chooseCheck, loadDecisions, setDismissed, type FleetDecisions } from '../data/fleet/decisions'
import { fleetCsv, fleetHtml } from '../data/fleet/export'
import { loadFleet, runCheck, type FleetData } from '../data/fleet/load'
import { cells, words } from '../data/fleet/text'
import { isAbort } from '../data/queryClient'
import { loadReportSettings } from '../data/review'
import { getSource } from '../data/source'
import { toast, useStore } from '../state/store'
import { downloadBlob } from '../util/export'
import { fmtNum, fmtTs } from '../util/format'
import { printReport } from './report/reportOutput'

const w = words('en')
const FORMATS = { day: (ms: number) => fmtTs(ms, { date: true }), time: (ms: number) => fmtTs(ms), num: fmtNum }

/**
 * Hosts (docs/fleet.md): every host the case holds a package of, one row each, read against one
 * vulnerability check. A row opens the records behind each of its cells.
 */
export function FleetView() {
  const kase = useStore((s) => s.currentCase)
  const setView = useStore((s) => s.setView)
  const evidenceCount = useStore((s) => s.counts.evidence)
  const importing = useStore((s) => s.jobs.some((j) => j.phase !== 'done' && j.phase !== 'error'))
  const [checks, setChecks] = useState<{ checks: HostCheck[]; custom: Record<string, string>; errors: string[] } | null>(null)
  // the checks known when the page opened are read in one pass; one added later is read on its own
  const [known, setKnown] = useState<HostCheck[] | null>(null)
  const [decisions, setDecisions] = useState<FleetDecisions | null>(null)
  const [fleet, setFleet] = useState<FleetData | null>(null)
  const [results, setResults] = useState<{ check: string; rows: HostResult[] } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [only, setOnly] = useState<Verdict | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const caseId = kase?.id

  useEffect(() => {
    loadChecks()
      .then((c) => {
        setChecks(c)
        setKnown(c.checks)
      })
      .catch((e: Error) => setError(e.message))
    if (caseId)
      loadDecisions(caseId)
        .then(setDecisions)
        .catch((e: Error) => setError(e.message))
  }, [caseId])
  useEffect(() => {
    // an import writes the inventory the hosts are read from when it ends
    if (!kase || importing || !known) return
    const ac = new AbortController()
    setError(null)
    loadFleet(kase.id!, getSource(kase), known, ac.signal)
      .then((f) => !ac.signal.aborted && setFleet(f))
      .catch((e: Error) => !isAbort(e) && setError(e.message))
    return () => ac.abort()
  }, [kase, importing, evidenceCount, known])
  const check = checks?.checks.find((c) => c.id === decisions?.checkId) ?? checks?.checks[0] ?? null
  useEffect(() => {
    if (!kase || !fleet || !check || !decisions) return
    const ac = new AbortController()
    runCheck(check, fleet, getSource(kase), decisions.dismissed[check.id] ?? {}, ac.signal)
      .then((rows) => !ac.signal.aborted && setResults({ check: check.id, rows }))
      .catch((e: Error) => !isAbort(e) && setError(e.message))
    return () => ac.abort()
  }, [kase, fleet, check, decisions])

  const rows = useMemo(() => (check && results?.check === check.id ? results.rows : null), [results, check])
  const pick = async (id: string) => {
    if (caseId) setDecisions(await chooseCheck(caseId, id))
    setOnly(null)
    setOpen(null)
  }
  const report = useCallback(async () => {
    const settings = await loadReportSettings(caseId!)
    return { lang: settings.language, html: fleetHtml({ caseName: kase!.name, check: check!, results: rows!, lang: settings.language, branding: settings.branding, generatedAt: Date.now() }) }
  }, [caseId, kase, check, rows])
  if (!kase || !caseId) return null

  const file = (ext: string) => `hosts-${check!.id}-${new Date().toISOString().slice(0, 10)}.${ext}`
  const shown = rows?.filter((r) => !only || r.verdict === only) ?? []
  const selected = rows?.find((r) => r.key === open) ?? null
  const custom = check ? Object.keys(checks!.custom).some((k) => k.split('+').includes(check.id)) : false
  return (
    <div className="view">
      <div className="view-header">
        <div className="desc">
          <h1>Hosts</h1>
          <span className="sub">
            {check
              ? `${[...check.cves].join(', ')}${check.cves.length ? ' · ' : ''}fix published ${FORMATS.day(check.released)}${fleet ? ` · ${fmtNum(fleet.hosts.length)} host(s) with a package in this case` : ''}`
              : 'one row per host, read against one vulnerability'}
          </span>
        </div>
        <span className="spacer" />
        <select className="select" aria-label="check" value={check?.id ?? ''} onChange={(e) => void pick(e.target.value)}>
          {checks?.checks.map((c) => (
            <option key={c.id} value={c.id}>
              {c.title}
            </option>
          ))}
        </select>
        <button className="btn sm" onClick={() => setAdding(true)}>
          add a check
        </button>
        {custom && (
          <button
            className="btn sm ghost"
            onClick={async () => {
              await removeCustomCheck(check!.id)
              setChecks(await loadChecks())
            }}
          >
            remove this check
          </button>
        )}
        <button className="btn sm primary" disabled={!rows?.length} onClick={async () => downloadBlob(file('html'), new Blob([(await report()).html], { type: 'text/html;charset=utf-8' }))}>
          <IconDownload /> download HTML
        </button>
        <button
          className="btn sm"
          disabled={!rows?.length}
          onClick={async () => downloadBlob(file('csv'), new Blob(['\ufeff' + fleetCsv({ check: check!, results: rows!, lang: (await report()).lang })], { type: 'text/csv;charset=utf-8' }))}
        >
          CSV
        </button>
        <button className="btn sm" disabled={!rows?.length} onClick={async () => printReport((await report()).html)}>
          print / PDF
        </button>
      </div>
      <div className="view-body col" style={{ gap: 12 }}>
        {error && <div className="fleet-error">The hosts could not be read: {error}</div>}
        {checks?.errors.map((e) => (
          <div key={e} className="fleet-error">
            {e}
          </div>
        ))}
        {importing ? (
          <Empty title="An import is running" hint="The hosts are read when it ends." />
        ) : fleet && !fleet.hosts.length ? (
          <Empty title="No package in this case" hint="Drop one Defender for Endpoint investigation package per host, as many as you have at once, or an archive of them. Each becomes a row here.">
            <button className="btn sm" onClick={() => setView('evidence')}>
              add packages
            </button>
          </Empty>
        ) : !rows ? (
          !error && (
            <div className="row muted">
              <Spinner /> reading the hosts…
            </div>
          )
        ) : (
          <>
            <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
              {VERDICTS.map((v) => {
                const n = rows.filter((r) => r.verdict === v).length
                return n ? (
                  <button key={v} className={'btn sm' + (only === v ? ' active' : '')} aria-pressed={only === v} title={w.verdictMeans[v]} onClick={() => setOnly(only === v ? null : v)}>
                    {fmtNum(n)} {w.verdict[v].toLowerCase()}
                  </button>
                ) : null
              })}
            </div>
            <div className="fleet-scroll">
              <table className="table fleet-table">
                <thead>
                  <tr>
                    {Object.values(w.columns).map((c) => (
                      <th key={c} className="sans">
                        {c}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {shown.map((r) => {
                    const c = cells(check!, r, 'en', FORMATS)
                    return (
                      <tr key={r.key}>
                        <td className="sans">
                          <button className="fleet-host" onClick={() => setOpen(r.key)}>
                            {r.name}
                          </button>
                          {r.fix.os && <div className="dim small">{r.fix.os.replace(/^Microsoft /, '')}</div>}
                          {r.named === 'file' && <div className="dim small">{w.guessed}</div>}
                          {r.packages.length > 1 && <div className="dim small">{r.packages.length} packages</div>}
                        </td>
                        <td className="sans" title={w.verdictMeans[r.verdict]}>
                          <span className={`fleet-verdict ${r.verdict}`}>{w.verdict[r.verdict]}</span>
                        </td>
                        <Lines lines={c.exposure} />
                        <Lines lines={c.fix} />
                        <Lines lines={c.traces} />
                        <Lines lines={c.blind} max={2} />
                        <Lines lines={c.next} max={2} />
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
      {selected && check && (
        <HostPanel
          key={selected.key}
          check={check}
          host={selected}
          onClose={() => setOpen(null)}
          onDismiss={async (trace, reason) => setDecisions(await setDismissed(caseId, check.id, selected.key, trace, reason))}
        />
      )}
      {adding && (
        <AddCheck
          onClose={() => setAdding(false)}
          onAdded={async (id) => {
            setAdding(false)
            setChecks(await loadChecks())
            await pick(id)
          }}
        />
      )}
    </div>
  )
}

function Lines({ lines, max = 4 }: { lines: string[]; max?: number }) {
  return (
    <td className="sans">
      {lines.slice(0, max).map((l) => (
        <div key={l} className="fleet-line">
          {l}
        </div>
      ))}
      {lines.length > max && <div className="dim small">{lines.length - max} more in the host's detail</div>}
    </td>
  )
}

function Cites({ cites, count }: { cites: Cite[]; count: number }) {
  const setView = useStore((s) => s.setView)
  const setFilter = useStore((s) => s.setEventsFilter)
  if (!cites.length) return null
  const show = (ids: number[]) => {
    setFilter({ conditions: [{ field: 'id', op: 'in', value: ids }] })
    setView('events')
  }
  return (
    <div className="fleet-cites">
      {cites.slice(0, 5).map((c) => (
        <button key={c.id} className="fleet-cite" onClick={() => show([c.id])} title={c.file}>
          {c.ts != null && <span className="dim">{fmtTs(c.ts)} </span>}
          {c.text}
        </button>
      ))}
      {count > 5 && (
        <button className="btn ghost xs" onClick={() => show(cites.map((c) => c.id))}>
          open {count > cites.length ? `the first ${cites.length} of ${fmtNum(count)}` : `all ${count}`} in Events
        </button>
      )}
    </div>
  )
}

function HostPanel({ check, host, onClose, onDismiss }: { check: HostCheck; host: HostResult; onClose: () => void; onDismiss: (trace: string, reason: string | null) => void }) {
  const c = cells(check, host, 'en', FORMATS)
  const cited = [...new Map([...host.fix.cites, ...(host.fix.boot?.cites ?? [])].map((x) => [x.id, x])).values()]
  return (
    <Flyout title={host.name} meta={`${w.verdict[host.verdict]} · ${host.packages.join(', ')}`} onClose={onClose} width="min(640px, 92vw)">
      <Section title={w.columns.next}>
        <ol className="fleet-steps">
          {c.next.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ol>
      </Section>
      <Section title={w.columns.exposure}>
        {host.exposure.tests.length ? (
          host.exposure.tests.map((t) => (
            <div key={say(t.title)}>
              {say(t.title)}
              <Cites cites={t.cites} count={t.count} />
            </div>
          ))
        ) : (
          <div>{w.exposure[host.exposure.reason]}</div>
        )}
      </Section>
      <Section title={w.columns.fix}>
        {c.fix.map((l) => (
          <div key={l}>{l}</div>
        ))}
        <Cites cites={cited} count={cited.length} />
      </Section>
      <Section title={w.columns.traces}>
        {host.traces.map((t) => (
          <TraceLine key={t.id} trace={t} onDismiss={onDismiss} />
        ))}
      </Section>
      <Section title={w.columns.blind}>
        {c.blind.length ? c.blind.map((l) => <div key={l}>{l}</div>) : <div className="muted">Nothing this check asks for is missing.</div>}
        {host.blind.map((b) => (
          <Cites key={b.id} cites={b.cites} count={b.count} />
        ))}
      </Section>
    </Flyout>
  )
}

const Section = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <section className="fleet-section">
    <h2>{title}</h2>
    {children}
  </section>
)

function TraceLine({ trace: t, onDismiss }: { trace: TraceResult; onDismiss: (trace: string, reason: string | null) => void }) {
  const viewer = viewerReason(useStore((s) => s.health))
  const [reason, setReason] = useState<string | null>(null)
  const listed = t.read.find((r) => r.kind === 'process')
  return (
    <div className="fleet-trace">
      <div>
        <b>{say(t.title)}</b>{' '}
        <span className={t.state === 'found' ? '' : 'muted'}>
          {t.state === 'found'
            ? `${fmtNum(t.count)} ${t.severity === 'lead' ? 'to read' : 'found'}`
            : t.state === 'dismissed'
              ? `${fmtNum(t.count)}, set aside${t.note ? `: ${t.note}` : ''}`
              : t.state === 'none'
                ? 'none seen'
                : 'not checked'}
        </span>
      </div>
      {t.count > 0 && t.explain && <div className="muted small">{say(t.explain)}</div>}
      <div className="muted small">
        {t.state === 'not-checked' ? (listed ? w.notCheckedList(listed.rows) : w.notChecked) : t.read.length ? `Read: ${t.read.map((r) => w.read(r, FORMATS.time, fmtNum)).join('; ')}` : ''}
      </div>
      {t.gaps.map((g) => (
        <div key={w.gap(g, FORMATS.time)} className="muted small">
          {w.gap(g, FORMATS.time)}
        </div>
      ))}
      <Cites cites={t.cites} count={t.count} />
      {t.state === 'found' && reason == null && (
        <button className="btn ghost xs" disabled={!!viewer} title={viewer || 'say why this is normal here; it stays in the report'} onClick={() => setReason('')}>
          set aside
        </button>
      )}
      {t.state === 'found' && reason != null && (
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault()
            if (reason.trim()) onDismiss(t.id, reason.trim())
          }}
        >
          <input className="input" style={{ flex: 1 }} autoFocus aria-label="reason" placeholder="why this is normal here" value={reason} onChange={(e) => setReason(e.target.value)} />
          <button className="btn sm" disabled={!reason.trim()}>
            set aside
          </button>
        </form>
      )}
      {t.state === 'dismissed' && (
        <button className="btn ghost xs" disabled={!!viewer} onClick={() => onDismiss(t.id, null)}>
          count it again
        </button>
      )}
    </div>
  )
}

function AddCheck({ onClose, onAdded }: { onClose: () => void; onAdded: (id: string) => void }) {
  const [text, setText] = useState('')
  const [errors, setErrors] = useState<string[]>([])
  const save = async () => {
    const r = await addCustomChecks(text)
    setErrors(r.errors)
    if (!r.errors.length) {
      toast('ok', `check added: ${r.added.join(', ')}`)
      onAdded(r.added[0])
    }
  }
  return (
    <Modal
      wide
      title="Add a check"
      onClose={onClose}
      footer={
        <button className="btn primary" disabled={!text.trim()} onClick={() => void save()}>
          add
        </button>
      }
    >
      <p className="muted">
        A check is a YAML text: what shows the role, which updates fix the flaw, what an attack leaves behind. The format is in docs/fleet.md. It is kept in this browser and usable in every case.
      </p>
      <textarea className="textarea mono" style={{ minHeight: 340, width: '100%' }} aria-label="check in YAML" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
      {errors.map((e) => (
        <div key={e} className="fleet-error">
          {e}
        </div>
      ))}
    </Modal>
  )
}
