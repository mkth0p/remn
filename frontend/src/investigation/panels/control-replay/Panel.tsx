import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Badge, Empty, Spinner } from '../../../components/ui'
import { readControls, type Effect, type ReadStep, type Reading, type Verdict } from '../../../data/controls/load'
import { bill, counted, emptyPlan, rank, replay, shortest, standingByStep, tally, type Call, type Cost, type KeptReplay, type Outcome, type Plan, type StepState } from '../../../data/controls/replay'
import { controlName, controlWords, whyText } from '../../../data/controls/words'
import { fmtDuration, fmtNum, fmtTs } from '../../../util/format'
import type { Paint, PanelProps, Tone } from '../../contract'
import { Guide } from '../../Guide'
import { usePaint } from '../../paint'
import { loadPanelState, savePanelState } from '../../panelState'
import './panel.css'

const W = controlWords('en')
const GROUPS = ['identity', 'mail', 'exposure', 'host', 'network'] as const
const STATES: StepState[] = ['stopped', 'unreached', 'maybe', 'goes-on']
const TONE: Record<StepState, Tone> = { stopped: 'stopped', unreached: 'after', maybe: 'maybe', 'goes-on': 'bad' }
/** how long the replay stays on a step */
const PACE_MS = 700
const day = (ms: number) => new Date(ms).toISOString().slice(0, 10)

/**
 * A story replayed with security controls in place (docs/controls.md): the controls that bear on it on
 * the left, its steps on the right with what becomes of each, and the controls switched on as a list
 * of fixes the analyst prices. The verdicts come from the records; the analyst can overrule each.
 */
export default function ControlReplayPanel(props: PanelProps) {
  const { kase, story, changed, openRecord, paint, goOn, did } = props
  const [reading, setReading] = useState<Reading | null>(null)
  const [plan, setPlan] = useState<Plan>(emptyPlan)
  const [error, setError] = useState('')
  const [saveError, setSaveError] = useState('')
  const [tries, setTries] = useState(0)
  const [open, setOpen] = useState<string | null>(null)
  // the step the replay is at; null when all of it is shown
  const [at, setAt] = useState<number | null>(null)
  const [playing, setPlaying] = useState(false)
  const subject = useRef(props)
  useEffect(() => {
    subject.current = props
  })
  const saving = useRef<Promise<void>>(Promise.resolve())

  const keep = useCallback(
    (next: Plan, read: Reading) => {
      const s = subject.current
      const value: KeptReplay = { plan: next, reading: read, title: s.story!.story.title, readAt: Date.now() }
      // one after the other, so the last choice is the one kept
      saving.current = saving.current
        .then(() => savePanelState('control-replay', s, value))
        .then(
          () => {
            setSaveError('')
            changed()
          },
          (e: Error) => setSaveError(e.message),
        )
    },
    [changed],
  )

  const steps = story?.story.steps
  useEffect(() => {
    if (!story) return
    let alive = true
    void (async () => {
      try {
        setError('')
        const saved = await loadPanelState<KeptReplay>('control-replay', subject.current)
        const read = await readControls(kase, story)
        if (!alive) return
        const p = saved?.value.plan ?? emptyPlan()
        setPlan(p)
        setReading(read)
        // read again from the case as it is now: what is kept follows
        if (saved?.stale.length) keep(p, read)
      } catch (e) {
        if (alive) setError((e as Error).message)
      }
    })()
    return () => {
      alive = false
    }
    // the steps change with the story and with the analyst's decisions on it, not with each render of the area
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kase.id, steps, tries, keep])

  const change = (next: Partial<Plan>) => {
    if (!reading) return
    const p = { ...plan, ...next }
    setPlan(p)
    keep(p, reading)
  }

  /** a choice whose undo the area offers: what is kept goes back to the plan of before */
  const decide = (text: string, next: Partial<Plan>) => {
    if (!reading) return
    const was: KeptReplay = { plan, reading, title: story!.story.title, readAt: Date.now() }
    change(next)
    did?.(text, async () => {
      await saving.current
      await savePanelState('control-replay', subject.current, was)
    })
  }

  const verdicts = useMemo(() => (reading ? standingByStep(reading, plan) : new Map<string, (Verdict & { call?: Call })[]>()), [reading, plan])
  const out = useMemo(() => (reading ? replay(reading, plan, plan.on, verdicts) : new Map<string, Outcome>()), [reading, plan, verdicts])
  const attack = useMemo(() => (reading ? counted(reading) : []), [reading])
  const alone = useMemo(() => new Map(reading ? reading.controls.map((c) => [c.id, tally(reading, replay(reading, plan, [c.id], verdicts))]) : []), [reading, plan, verdicts])
  const byId = useMemo(() => new Map((reading?.steps ?? []).map((s) => [s.id, s])), [reading])

  const last = attack.length - 1
  useEffect(() => {
    if (!playing) return
    const t = setInterval(() => setAt((i) => (i == null || i >= last ? last : i + 1)), PACE_MS)
    return () => clearInterval(t)
  }, [playing, last])
  const running = playing && (at ?? 0) < last

  const painted = useMemo<Paint | null>(
    () =>
      attack.length
        ? {
            legend: STATES.map((s) => ({ tone: TONE[s], label: W.state[s] })),
            marks: new Map(
              attack.map((s) => {
                const state = out.get(s.id)?.state ?? 'goes-on'
                return [s.id, { tone: TONE[state], label: W.state[state] }]
              }),
            ),
            here: at == null ? null : (attack[at]?.id ?? null),
          }
        : null,
    [attack, out, at],
  )
  usePaint(paint, painted)

  if (!story) return <Empty title="Choose a story" hint="The controls are replayed on the steps of one story: choose it above." />
  if (error)
    return (
      <Empty title="The story could not be read against the controls" hint={error}>
        <button className="btn sm" onClick={() => setTries((n) => n + 1)}>
          Try again
        </button>
      </Empty>
    )
  if (!reading)
    return (
      <div className="empty" role="status">
        <Spinner /> reading the records behind the steps
      </div>
    )
  if (!attack.length) return <Empty title="No step to replay" hint="No step of this story carries a finding or comes from an address its findings name." />

  const t = tally(reading, out)
  const count: Record<StepState, number> = { stopped: t.stopped, unreached: t.unreached, maybe: t.maybe, 'goes-on': t.goesOn }
  const shownTo = at ?? last
  const toggle = (id: string) => change({ on: plan.on.includes(id) ? plan.on.filter((x) => x !== id) : [...plan.on, id] })
  const best = shortest(reading, plan)
  const ended = t.stopped + t.unreached
  const isBest = best.length === plan.on.length && best.every((id) => plan.on.includes(id))

  return (
    <div className="cr">
      <section className="cr-result" aria-label="Result">
        <div className="cr-counts" aria-live="polite">
          {STATES.map((s) => (
            <div key={s} className={`cr-count cr-${s}`}>
              <b>{fmtNum(count[s])}</b>
              <span>{W.state[s]}</span>
            </div>
          ))}
        </div>
        <div className="cr-play">
          <button
            className="btn sm"
            onClick={() => {
              if (running) return setPlaying(false)
              if (at == null || at >= last) setAt(0)
              setPlaying(true)
            }}
          >
            {running ? 'Pause' : 'Replay'}
          </button>
          <input
            type="range"
            min={0}
            max={last}
            value={shownTo}
            aria-label="Step of the replay"
            onChange={(e) => {
              setPlaying(false)
              setAt(Number(e.target.value))
            }}
          />
          <span className="mono small">
            {fmtTs(attack[shownTo].ts)} · +{fmtDuration(attack[shownTo].ts - attack[0].ts)}
          </span>
          {at != null && (
            <button
              className="btn sm ghost"
              onClick={() => {
                setPlaying(false)
                setAt(null)
              }}
            >
              Show all
            </button>
          )}
        </div>
      </section>

      <div className="cr-cols">
        <section aria-label="Controls">
          <div className="cr-head">
            <h3>Controls</h3>
            <button className="btn link" disabled={!plan.on.length} onClick={() => decide('Every control switched off', { on: [] })}>
              All off
            </button>
          </div>
          {!reading.controls.length && <p className="small muted">No control of the catalogue bears on these steps.</p>}
          {GROUPS.map((g) => {
            const mine = reading.controls.filter((c) => c.group === g)
            return (
              !!mine.length && (
                <div key={g} className="cr-group">
                  <h4>{W.group[g]}</h4>
                  {mine.map((c) => {
                    const { name, set } = controlName(W, c.id)
                    const a = alone.get(c.id)!
                    const dated = reading.verdicts.some((v) => v.control === c.id && v.dated)
                    const on = plan.on.includes(c.id)
                    return (
                      <div key={c.id} className={`cr-control${on ? ' on' : ''}`}>
                        <label>
                          <input type="checkbox" checked={on} onChange={() => toggle(c.id)} />
                          <span>
                            <span className="cr-name">{name}</span>
                            <span className="small muted">
                              {a.stopped + a.unreached ? `alone, ends ${fmtNum(a.stopped + a.unreached)} of ${fmtNum(a.attack)}` : a.maybe ? 'alone, ends none surely' : 'would not have stopped it'}
                              {a.maybe ? `, ${fmtNum(a.maybe)} uncertain` : ''}
                            </span>
                          </span>
                        </label>
                        {(on || (dated && plan.since[c.id] == null)) && (
                          <div className="cr-more small">
                            {on && (
                              <p>
                                {set}{' '}
                                <a href={c.source} target="_blank" rel="noreferrer">
                                  {c.cve ? 'advisory' : 'documentation'}
                                </a>{' '}
                                <span className="muted">ATT&CK {c.mitigations.join(', ')}</span>
                              </p>
                            )}
                            <label className="cr-since">
                              {dated ? 'fix published on' : 'in place from'}
                              <input
                                className="input"
                                type="date"
                                aria-label={`${name}: ${dated ? 'fix published on' : 'in place from'}`}
                                value={plan.since[c.id] != null ? day(plan.since[c.id]) : ''}
                                onChange={(e) => {
                                  const since = { ...plan.since }
                                  const ms = Date.parse(`${e.target.value}T00:00:00Z`)
                                  if (Number.isNaN(ms)) delete since[c.id]
                                  else since[c.id] = ms
                                  change({ since })
                                }}
                              />
                              {!dated && plan.since[c.id] == null && <span className="muted">before the attack</span>}
                            </label>
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              )
            )
          })}
        </section>

        <section aria-label="Steps">
          <div className="cr-head">
            <h3>Steps</h3>
            <span className="small muted">
              {reading.stats.failed ? `Refused at the time, so not counted: ${fmtNum(reading.stats.failed)}. ` : ''}
              {reading.stats.withoutRecord ? `${fmtNum(reading.stats.withoutRecord)} read without their record.` : ''}
            </span>
          </div>
          <ol className="cr-steps">
            {attack.slice(0, shownTo + 1).map((s) => (
              <StepRow
                key={s.id}
                step={s}
                start={attack[0].ts}
                outcome={out.get(s.id)!}
                fell={out.get(s.id)?.from ? byId.get(out.get(s.id)!.from!) : undefined}
                need={reading.needs.find((n) => n.to === s.id && n.from === out.get(s.id)?.from)}
                verdicts={verdicts.get(s.id) ?? []}
                on={plan.on}
                open={open === s.id}
                onOpen={() => setOpen(open === s.id ? null : s.id)}
                onRecord={() => openRecord(s.id)}
                onCall={(control, effect, reason) => {
                  const calls = plan.calls.filter((c) => !(c.control === control && (c.step === s.id || c.keys.some((k) => s.keys.includes(k)))))
                  change({ calls: effect ? [...calls, { control, effect, reason, keys: s.keys, step: s.id, title: s.title, ts: s.ts, at: Date.now() }] : calls })
                }}
              />
            ))}
          </ol>
        </section>
      </div>

      <Guide
        tag={plan.printed && plan.on.length ? 'In the report' : 'Next'}
        head={!plan.on.length ? 'Find what would have stopped it' : `${fmtNum(ended)} of ${fmtNum(t.attack)} steps would have ended`}
        why={
          !plan.on.length
            ? `${fmtNum(t.attack)} steps of the attack, as recorded. Switch on a control to see which it would have ended, or let REMN look for the fewest that end the most.`
            : t.first
              ? `First stopped ${t.first.ts > attack[0].ts ? `${fmtDuration(t.first.ts - attack[0].ts)} after the first step` : 'at the first step'}: ${t.first.title}`
              : 'No step is surely stopped by these controls.'
        }
        acts={[
          ...(plan.on.length && !plan.printed ? [{ name: 'Put the fixes in the report', main: true, run: () => decide('The fixes go in the report', { printed: true }) }] : []),
          ...(best.length && !isBest
            ? [
                {
                  name: 'Shortest list',
                  main: !plan.on.length,
                  title: 'The fewest controls found that end every step a control surely ends',
                  run: () => decide(`${fmtNum(best.length)} controls switched on`, { on: best }),
                },
              ]
            : []),
          ...(goOn ? [{ ...goOn, main: plan.on.length ? plan.printed : !best.length }] : []),
        ]}
        did={[
          `${fmtNum(reading.controls.length)} controls tried on ${fmtNum(t.attack)} steps, each verdict from the records`,
          reading.stats.failed > 0 && `${fmtNum(reading.stats.failed)} refused at the time and not counted`,
        ]}
      />

      <Fixes reading={reading} plan={plan} change={change} />
      {saveError && (
        <p className="small" role="alert">
          Not saved: {saveError}
        </p>
      )}
      <section className="small muted cr-limits">
        <h3>What this does not say</h3>
        <ul>
          {W.report.limits.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      </section>
    </div>
  )
}

function StepRow(p: {
  step: ReadStep
  start: number
  outcome: Outcome
  fell?: ReadStep
  need?: Reading['needs'][number]
  verdicts: (Verdict & { call?: Call })[]
  on: string[]
  open: boolean
  onOpen: () => void
  onRecord: () => void
  onCall: (control: string, effect: Effect | null, reason: string) => void
}) {
  const { step: s, outcome: o } = p
  const lead = o.from ? undefined : p.verdicts.find((v) => v.control === o.by[0])
  const others = o.from ? 0 : o.by.length - 1
  // the controls switched on first, then those that would do the most
  const order: Effect[] = ['stops', 'may', 'no']
  const all = [...p.verdicts].sort((a, b) => Number(p.on.includes(b.control)) - Number(p.on.includes(a.control)) || order.indexOf(a.effect) - order.indexOf(b.effect))
  return (
    <li className={`cr-step cr-${o.state}`}>
      <button className="cr-step-head" aria-expanded={p.open} onClick={p.onOpen}>
        <span className="mono small cr-time">
          {fmtTs(s.ts)}
          <span className="muted">+{fmtDuration(s.ts - p.start)}</span>
        </span>
        <span className="cr-what">
          <span className="cr-title">{s.title}</span>
          <span className="small muted">
            {s.host ? `${s.host} · ` : ''}
            {lead
              ? `${controlName(W, lead.control).name}${others > 0 ? ` and ${others} more` : ''}: ${whyText(W, lead, fmtTs)}`
              : p.fell
                ? `${o.state === 'maybe' ? 'May fall' : 'Falls'} with “${p.fell.title}”: ${p.need ? W.need[p.need.kind] : ''}`
                : p.verdicts.length
                  ? `${p.verdicts.filter((v) => v.effect !== 'no').length} control(s) could act on it`
                  : 'no control of the catalogue acts on it directly'}
          </span>
        </span>
        <span className="cr-state">{W.state[o.state]}</span>
      </button>
      {p.open && (
        <div className="cr-detail">
          <button className="btn sm" onClick={p.onRecord}>
            Open the record
          </button>
          {!all.length && <p className="small muted">It can only end with an earlier step it depends on.</p>}
          {all.map((v) => (
            <CallRow key={v.control} v={v} on={p.on.includes(v.control)} onCall={(e, r) => p.onCall(v.control, e, r)} />
          ))}
        </div>
      )}
    </li>
  )
}

/** A control's verdict on a step, and the analyst's own in its place, with the reason it is given. */
function CallRow({ v, on, onCall }: { v: Verdict & { call?: Call }; on: boolean; onCall: (effect: Effect | null, reason: string) => void }) {
  const [draft, setDraft] = useState<Effect | null>(null)
  const [reason, setReason] = useState('')
  const name = controlName(W, v.control).name
  return (
    <div className="cr-verdict">
      <Badge sev={v.effect === 'stops' ? 'ok' : v.effect === 'may' ? 'medium' : 'info'}>{W.effect[v.effect]}</Badge>
      <div>
        <div>
          {name}
          {on ? <span className="small muted"> · on</span> : null}
        </div>
        <div className="small muted">{whyText(W, v, fmtTs)}</div>
        {draft && (
          <form
            className="row"
            style={{ gap: 6, marginTop: 6 }}
            onSubmit={(e) => {
              e.preventDefault()
              if (!reason.trim()) return
              onCall(draft, reason.trim())
              setDraft(null)
            }}
          >
            <input className="input" autoFocus aria-label={`Why ${name} ${W.effect[draft]}`} placeholder={`why it ${W.effect[draft]}`} value={reason} onChange={(e) => setReason(e.target.value)} />
            <button className="btn sm" disabled={!reason.trim()}>
              Save
            </button>
            <button type="button" className="btn sm ghost" onClick={() => setDraft(null)}>
              Cancel
            </button>
          </form>
        )}
      </div>
      <select
        className="select"
        aria-label={`Your verdict on ${name}`}
        value={draft ?? v.call?.effect ?? ''}
        onChange={(e) => {
          const effect = (e.target.value || null) as Effect | null
          setReason(v.call?.reason ?? '')
          setDraft(effect)
          if (!effect) onCall(null, '')
        }}
      >
        <option value="">from the records</option>
        <option value="stops">I say: {W.effect.stops}</option>
        <option value="may">I say: {W.effect.may}</option>
        <option value="no">I say: {W.effect.no}</option>
      </select>
    </div>
  )
}

/** The controls switched on as a list of fixes, the most useful first, with the prices the analyst enters. */
function Fixes({ reading, plan, change }: { reading: Reading; plan: Plan; change: (next: Partial<Plan>) => void }) {
  const list = useMemo(
    () =>
      rank(
        reading,
        plan,
        plan.on.filter((id) => reading.controls.some((c) => c.id === id)),
      ),
    [reading, plan],
  )
  if (!list.length) return null
  const b = bill(plan)
  const price = (id: string, next: Partial<Cost> | null) => {
    const cost = { ...plan.cost }
    if (next === null) delete cost[id]
    else cost[id] = { ...{ amount: 0, per: 'once' as const, basis: 'estimate' as const }, ...cost[id], ...next }
    change({ cost })
  }
  const money = (n: number) => `${fmtNum(n)} ${plan.currency}`
  return (
    <section aria-label="List of fixes">
      <div className="cr-head">
        <h3>List of fixes</h3>
        <label className="row small" style={{ gap: 6 }}>
          currency
          <input className="input" style={{ width: 64 }} aria-label="Currency" maxLength={5} value={plan.currency} onChange={(e) => change({ currency: e.target.value })} />
        </label>
        <label className="row small" style={{ gap: 6 }}>
          <input type="checkbox" checked={plan.printed} onChange={(e) => change({ printed: e.target.checked })} />
          in the report
        </label>
      </div>
      <p className="small muted">REMN knows no price. Enter a quote, or an estimate of yours: the report prints which it is.</p>
      <table className="table compact cr-fixes">
        <thead>
          <tr>
            <th className="sans">fix</th>
            <th>steps it adds</th>
            <th>cost</th>
            <th>basis</th>
            <th className="sans">source or note</th>
          </tr>
        </thead>
        <tbody>
          {list.map((r) => {
            const name = controlName(W, r.control).name
            const c = plan.cost[r.control]
            return (
              <tr key={r.control}>
                <td className="sans cr-fix">{name}</td>
                <td title="in addition to the fixes above it">{r.adds.sure || r.adds.maybe > 0 ? W.report.adds(r.adds.sure, r.adds.maybe) : 'none'}</td>
                <td>
                  <div className="row" style={{ gap: 4 }}>
                    <input
                      className="input"
                      style={{ width: 112 }}
                      type="number"
                      min={0}
                      step="any"
                      aria-label={`Cost of ${name}`}
                      placeholder="not priced"
                      value={c?.amount ?? ''}
                      onChange={(e) => {
                        const n = Number(e.target.value)
                        price(r.control, e.target.value === '' || !Number.isFinite(n) || n < 0 ? null : { amount: n })
                      }}
                    />
                    <select className="select" aria-label={`Period of ${name}`} disabled={!c} value={c?.per ?? 'once'} onChange={(e) => price(r.control, { per: e.target.value as Cost['per'] })}>
                      {(['once', 'month', 'year'] as const).map((x) => (
                        <option key={x} value={x}>
                          {W.per[x]}
                        </option>
                      ))}
                    </select>
                  </div>
                </td>
                <td>
                  <select
                    className="select"
                    aria-label={`Basis of the cost of ${name}`}
                    disabled={!c}
                    value={c?.basis ?? 'estimate'}
                    onChange={(e) => price(r.control, { basis: e.target.value as Cost['basis'] })}
                  >
                    <option value="estimate">{W.basis.estimate}</option>
                    <option value="quote">{W.basis.quote}</option>
                  </select>
                </td>
                <td>
                  <input
                    className="input"
                    aria-label={`Source of the cost of ${name}`}
                    disabled={!c}
                    maxLength={120}
                    value={c?.note ?? ''}
                    onChange={(e) => price(r.control, { note: e.target.value })}
                  />
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
      {b.priced > 0 && (
        <p className="small">
          <b>{[b.once ? `${money(b.once)} once` : '', b.year ? `${money(b.year)} a year` : ''].filter(Boolean).join(' and ') || money(0)}</b>
          {b.quoted ? ', all from quotes' : ', with estimates in it'}
          {b.unpriced.length ? `. ${b.unpriced.length} not priced, left out of the total.` : '.'}
        </p>
      )}
    </section>
  )
}
