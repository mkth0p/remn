import { Fragment, useCallback, useEffect, useMemo, useState } from 'react'
import { Badge, Dot, Empty, Spinner } from '../components/ui'
import { pressable } from '../components/pressable'
import { ACT_LABEL, buildSessions, loadSessions, sessionsStale, type M365Session, type SessionLink, type SessionPlace, type SessionResult, type SessionStep } from '../data/sessions'
import { toast, useStore } from '../state/store'
import { fmtDuration, fmtNum, fmtTs } from '../util/format'

type Shown = 'found' | 'quiet'

const ROLE: Record<SessionPlace['role'], { label: string; sev: string }> = {
  owner: { label: "owner's", sev: 'ok' },
  relay: { label: 'relay', sev: 'critical' },
  attacker: { label: 'attacker', sev: 'critical' },
  suspect: { label: 'to check', sev: 'medium' },
}
const VERDICT = { attacker: { label: 'stolen', sev: 'critical' }, suspect: { label: 'to check', sev: 'medium' }, none: { label: 'no sign', sev: 'info' } } as const
const LINK_LABEL: Record<SessionLink['on'], string> = {
  session: 'session id',
  token: 'token id',
  request: 'request id',
  correlation: 'correlation id',
  address: 'address and time',
  device: 'device id',
  app: 'application id',
}
const LINK_SEV: Record<SessionLink['strength'], string> = { strong: 'ok', medium: 'medium', weak: 'low' }
const place = (p: SessionPlace) => [p.country, p.city].filter(Boolean).join(' ')
const theirs = (s: SessionStep) => s.by !== 'owner'

/**
 * The Microsoft 365 sessions of the case (docs/sessions.md): on the left those someone other than the
 * account's owner used, on the right where one was used from, why it was judged so, and what was done
 * with it, each record with the identifier that puts it there.
 */
export function SessionsView() {
  const kase = useStore((s) => s.currentCase)
  const rulesVersion = useStore((s) => s.rulesVersion)
  const setView = useStore((s) => s.setView)
  const setFocus = useStore((s) => s.setFocus)
  const setEntity = useStore((s) => s.setEntity)
  const setEventsFilter = useStore((s) => s.setEventsFilter)
  const [res, setRes] = useState<SessionResult | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [stale, setStale] = useState(false)
  const [busy, setBusy] = useState(false)
  const [shown, setShown] = useState<Shown>('found')
  const [find, setFind] = useState('')
  const [open, setOpen] = useState<string | null>(null)
  const [stepAt, setStepAt] = useState<number | null>(null)
  const [withOwner, setWithOwner] = useState(false)
  const caseId = kase?.id

  useEffect(() => {
    if (caseId == null) return
    let alive = true
    loadSessions(caseId).then(async (r) => {
      const old = !!r && (await sessionsStale(caseId, r))
      if (!alive) return
      setRes(r)
      setStale(old)
      setLoaded(true)
    })
    return () => {
      alive = false
    }
  }, [caseId, rulesVersion])

  const read = useCallback(async () => {
    if (!kase) return
    setBusy(true)
    try {
      const r = await buildSessions(kase)
      setRes(r)
      setStale(false)
      if (!r) toast('info', 'the case holds no Microsoft 365 or Entra ID record')
      useStore.getState().bumpRules()
    } catch (e) {
      toast('err', `the sessions were not read: ${(e as Error).message}`, 0)
    } finally {
      setBusy(false)
    }
  }, [kase])

  const list = useMemo(() => {
    const all = (shown === 'found' ? res?.sessions : res?.quiet) ?? []
    const q = find.trim().toLowerCase()
    return q
      ? all.filter((s) => s.user.toLowerCase().includes(q) || s.id.toLowerCase().includes(q) || s.places.some((p) => p.network.label.toLowerCase().includes(q) || p.ips.some((ip) => ip.includes(q))))
      : all
  }, [res, shown, find])
  const session = list.find((s) => s.id === open) ?? list[0] ?? null
  const steps = useMemo(() => (session?.steps ?? []).filter((s) => withOwner || theirs(s)), [session, withOwner])
  const step = stepAt != null ? (steps[stepAt] ?? null) : null

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null
      if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable)) return
      if (!steps.length || (e.key !== 'j' && e.key !== 'k')) return
      setStepAt((i) => (e.key === 'j' ? Math.min(steps.length - 1, (i ?? -1) + 1) : Math.max(0, (i ?? 1) - 1)))
    }
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [steps])

  if (!kase) return null

  const openRows = (ids: number[]) => {
    if (!ids.length) return
    if (ids.length === 1) setFocus({ source: 'events', id: ids[0] })
    else setEventsFilter({ conditions: [{ field: 'id', op: 'in', value: ids.slice(0, 500) }], sort: { field: 'ts', dir: 'asc' } })
    setView('events')
  }
  const select = (id: string) => {
    setOpen(id)
    setStepAt(null)
  }
  const st = res?.stats
  const table = st?.networkTable

  return (
    <div className="view">
      <div className="view-header">
        <div className="desc">
          <h1>Sessions</h1>
          <span className="sub">
            {st
              ? `${fmtNum(st.attacker)} stolen, ${fmtNum(st.suspect)} to check, of ${fmtNum(st.sessions)} Microsoft 365 session(s) in ${fmtNum(st.rows)} record(s)${res?.builtAt ? ` · read ${fmtTs(res.builtAt)}` : ''}`
              : loaded
                ? 'not read yet'
                : ''}
          </span>
        </div>
        <button className="btn sm" style={{ marginLeft: 'auto' }} disabled={busy} onClick={read}>
          {busy ? <Spinner /> : null} {res ? 'Read again' : 'Read the sessions'}
        </button>
      </div>
      {stale && (
        <div className="hint" role="status" style={{ padding: '6px 16px' }}>
          The evidence changed after these sessions were read. Read them again before relying on them.
        </div>
      )}
      {!loaded ? null : !res ? (
        <Empty
          title="No session read"
          hint="Sign-in, audit and mailbox records of Microsoft 365 and Entra ID are put back into the session each one states, to find a session used by someone other than its owner. They are read with the rules once the case holds such records."
        />
      ) : (
        <div className="split" style={{ gridTemplateColumns: '320px minmax(0, 1fr)', flex: 1 }}>
          <div className="left">
            <div className="col" style={{ padding: '8px 12px', gap: 6, borderBottom: '1px solid var(--line)' }}>
              <div className="segmented">
                <button className={shown === 'found' ? 'active' : ''} onClick={() => setShown('found')}>
                  stolen or to check ({fmtNum(res.sessions.length)})
                </button>
                <button className={shown === 'quiet' ? 'active' : ''} onClick={() => setShown('quiet')}>
                  no sign ({fmtNum(st!.quiet)})
                </button>
              </div>
              <input className="input" aria-label="Find a session" placeholder="account, address, network, session id" value={find} onChange={(e) => setFind(e.target.value)} />
            </div>
            {!list.length && (
              <div className="muted small" style={{ padding: 14 }}>
                {find ? 'No session matches.' : shown === 'found' ? 'No session shows signs of someone else. See the limits of the reading below.' : 'None.'}
              </div>
            )}
            {list.map((s) => (
              <div {...pressable} key={s.id} className={'story-row' + (session?.id === s.id ? ' active' : '')} onClick={() => select(s.id)} aria-label={`Session of ${s.user}`}>
                <Dot sev={VERDICT[s.verdict].sev} />
                <div style={{ minWidth: 0 }}>
                  <div className="ellipsis name">{s.user}</div>
                  <div className="small" style={{ color: 'var(--fg-2)' }}>
                    {s.howLabel || s.places.map((p) => p.network.label).join(', ')}
                  </div>
                  <div className="small mono" style={{ color: 'var(--fg-3)' }}>
                    {fmtTs(s.since ?? s.start)}
                  </div>
                </div>
                <div className="meta">
                  <span>{VERDICT[s.verdict].label}</span>
                  <span>{fmtNum(s.rowCount || s.records)} rec.</span>
                </div>
              </div>
            ))}
            {shown === 'quiet' && st!.quiet > res.quiet.length && (
              <div className="hint" style={{ padding: 12 }}>
                The first {fmtNum(res.quiet.length)} of {fmtNum(st!.quiet)} are listed.
              </div>
            )}
            <div className="section" style={{ padding: 12 }}>
              <h3>What was read</h3>
              <ul className="small muted" style={{ margin: 0, paddingLeft: 16 }}>
                <li>
                  {fmtNum(st!.signInsWithSession)} of {fmtNum(st!.signIns)} sign-in record(s) state a session id
                </li>
                <li>
                  {fmtNum(st!.auditsWithSession)} of {fmtNum(st!.audits)} audit record(s) state one; {fmtNum(st!.unlinked)} could not be put in any session
                </li>
                {table && (
                  <li>
                    networks named from the {table.table} table of {table.date}, without any lookup
                  </li>
                )}
                {res.limits.map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
            </div>
          </div>
          <div className="right" style={{ overflow: 'auto' }}>
            {session && (
              <div className="col" style={{ padding: '14px 16px', gap: 16 }}>
                <div className="section">
                  <div className="row wrap" style={{ gap: 8 }}>
                    <Badge sev={VERDICT[session.verdict].sev}>{VERDICT[session.verdict].label}</Badge>
                    <span {...pressable} style={{ fontWeight: 600, color: 'var(--fg-1)', cursor: 'pointer' }} onClick={() => setEntity({ kind: 'user', value: session.user })}>
                      {session.user}
                    </span>
                    {session.howLabel && <span className="small">{session.howLabel}</span>}
                    {session.certainty && <span className="small muted">certainty {session.certainty}</span>}
                  </div>
                  <div className="kv" style={{ marginTop: 8 }}>
                    <div className="k">session id</div>
                    <div className="v">{session.sessionId ?? 'none stated: joined by address and time'}</div>
                    {session.since != null && (
                      <>
                        <div className="k">attacker in it</div>
                        <div className="v">
                          {fmtTs(session.since)} to {fmtTs(session.until)} ({fmtDuration((session.until ?? session.since) - session.since)})
                        </div>
                        <div className="k">done with it</div>
                        <div className="v">
                          {Object.entries(session.acts)
                            .map(([a, n]) => `${ACT_LABEL[a] ?? a} ${fmtNum(n)}`)
                            .join(' · ')}
                        </div>
                      </>
                    )}
                  </div>
                  {session.rowIds.length > 0 && session.verdict !== 'none' && (
                    <div className="row" style={{ marginTop: 8 }}>
                      <button className="btn sm" onClick={() => openRows(session.rowIds)}>
                        Open {session.rowCount > 500 ? `the first 500 of ${fmtNum(session.rowCount)}` : `the ${fmtNum(session.rowCount)}`} record(s)
                      </button>
                    </div>
                  )}
                </div>

                <Places session={session} onRows={openRows} onIp={(ip) => setEntity({ kind: 'ip', value: ip })} />

                {session.steps && (
                  <div className="section">
                    <div className="row" style={{ gap: 10, justifyContent: 'space-between' }}>
                      <h3>What happened in it</h3>
                      <label className="row small" style={{ gap: 6 }}>
                        <input
                          type="checkbox"
                          checked={withOwner}
                          onChange={(e) => {
                            setWithOwner(e.target.checked)
                            setStepAt(null)
                          }}
                        />
                        with the owner's own records
                      </label>
                    </div>
                    <table className="table compact">
                      <thead>
                        <tr>
                          <th>time</th>
                          <th>by</th>
                          <th className="sans">record</th>
                          <th>from</th>
                          <th>in the session by</th>
                        </tr>
                      </thead>
                      <tbody>
                        {steps.map((s, i) => (
                          <Fragment key={`${s.ts}-${s.rows[0]}-${i}`}>
                            <tr className={stepAt === i ? 'active' : ''}>
                              <td style={{ whiteSpace: 'nowrap' }}>{fmtTs(s.ts)}</td>
                              <td>
                                <Badge sev={ROLE[s.by]?.sev}>{ROLE[s.by]?.label ?? s.by}</Badge>
                              </td>
                              <td className="sans">
                                <span {...pressable} style={{ cursor: 'pointer' }} onClick={() => setStepAt(stepAt === i ? null : i)} aria-expanded={stepAt === i}>
                                  <b>{ACT_LABEL[s.act] ?? s.act}</b>
                                  {s.count > 1 ? ` ×${fmtNum(s.count)}` : ''} <span className="muted">{s.summary || s.operation}</span>
                                </span>
                              </td>
                              <td>{s.ip}</td>
                              <td>
                                <Badge sev={LINK_SEV[s.link.strength]} title={`${s.link.field} = ${s.link.value}${s.link.note ? `\n${s.link.note}` : ''}`}>
                                  {LINK_LABEL[s.link.on]}
                                </Badge>
                              </td>
                            </tr>
                            {stepAt === i && step && (
                              <tr>
                                <td colSpan={5}>
                                  <StepDetail step={step} place={step.place != null ? session.places[step.place] : undefined} onRows={openRows} />
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        ))}
                      </tbody>
                    </table>
                    {!!session.stepsCut && <div className="hint">{fmtNum(session.stepsCut)} more step(s) are not listed; the records button above opens them.</div>}
                    <div className="hint">j / k move between records</div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

function Places({ session, onRows, onIp }: { session: M365Session; onRows: (ids: number[]) => void; onIp: (ip: string) => void }) {
  return (
    <div className="section">
      <h3>Where it was used from</h3>
      <div className="col" style={{ gap: 8 }}>
        {session.places.map((p, i) => (
          <div key={i} className="panel" style={{ padding: '10px 12px' }}>
            <div className="row wrap" style={{ gap: 8 }}>
              <Badge sev={ROLE[p.role].sev}>{ROLE[p.role].label}</Badge>
              <span style={{ fontWeight: 600, color: 'var(--fg-1)' }}>{p.network.label}</span>
              {!['other', 'unknown'].includes(p.network.kind) && <Badge>{p.network.kind}</Badge>}
              <span className="small muted">
                {[place(p), p.os, p.browsers.join(', ')].filter(Boolean).join(' · ')} · {fmtNum(p.records)} record(s), {fmtNum(p.signIns)} sign-in(s)
              </span>
            </div>
            <div className="small mono" style={{ marginTop: 4 }}>
              {p.ips.slice(0, 6).map((ip) => (
                <span key={ip} {...pressable} style={{ cursor: 'pointer', marginRight: 10 }} onClick={() => onIp(ip)}>
                  {ip}
                </span>
              ))}
              {p.ipCount > 6 && <span className="muted">+{fmtNum(p.ipCount - 6)}</span>}
              <span className="muted">
                {fmtTs(p.first)} to {fmtTs(p.last)}
              </span>
            </div>
            {p.usual && <div className="small muted">{p.usual}</div>}
            {p.reasons.length > 0 && (
              <ul className="small" style={{ margin: '6px 0 0', paddingLeft: 16 }}>
                {p.reasons.map((r) => (
                  <li key={r.code}>
                    {r.text}{' '}
                    <span className="muted" title="what the sign weighs">
                      ({r.points > 0 ? '+' : ''}
                      {r.points})
                    </span>{' '}
                    {r.rows.length > 0 && (
                      <button className="btn sm ghost" onClick={() => onRows(r.rows)}>
                        {r.rows.length === 1 ? 'record' : `${fmtNum(r.rows.length)} records`}
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}

function StepDetail({ step, place: p, onRows }: { step: SessionStep; place?: SessionPlace; onRows: (ids: number[]) => void }) {
  const l = step.link
  return (
    <div className="col" style={{ gap: 8, padding: '4px 0 8px' }}>
      <div className="kv">
        <div className="k">in the session by</div>
        <div className="v">
          {LINK_LABEL[l.on]}, a {l.strength} link
        </div>
        <div className="k">stated in</div>
        <div className="v">{l.field}</div>
        <div className="k">value</div>
        <div className="v">{l.value}</div>
        {l.to != null && (
          <>
            <div className="k">same value in</div>
            <div {...pressable} className="v click" onClick={() => onRows([l.to!])}>
              record {l.to}
              {l.toField ? `, ${l.toField}` : ''}
            </div>
          </>
        )}
        {l.note && (
          <>
            <div className="k">note</div>
            <div className="v">{l.note}</div>
          </>
        )}
        <div className="k">operation</div>
        <div className="v">{step.operation}</div>
        {step.app && (
          <>
            <div className="k">application</div>
            <div className="v">{step.app}</div>
          </>
        )}
        {p && (
          <>
            <div className="k">network</div>
            <div className="v">{p.network.label}</div>
          </>
        )}
        {step.end > step.ts && (
          <>
            <div className="k">until</div>
            <div className="v">{fmtTs(step.end)}</div>
          </>
        )}
      </div>
      <div className="row">
        <button className="btn sm" onClick={() => onRows(step.rows)}>
          Open {fmtNum(Math.min(step.rows.length, 500))} record(s)
        </button>
      </div>
    </div>
  )
}
