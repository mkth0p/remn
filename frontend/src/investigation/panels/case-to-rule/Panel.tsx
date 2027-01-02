import { useCallback, useEffect, useMemo, useState } from 'react'
import './panel.css'
import { confirmAction } from '../../../components/confirm'
import { Badge, Sev, Spinner } from '../../../components/ui'
import {
  approvalBar,
  approveProposal,
  buildAttackRules,
  confirmedStories,
  loadAttackRules,
  rejectProposal,
  reopenProposal,
  retestProposal,
  stillOn,
  type AttackRules,
  type OnCase,
  type Proposal,
  type RuleTests,
} from '../../../data/attackRules'
import { useStore } from '../../../state/store'
import { fmtNum } from '../../../util/format'
import type { Paint, PanelProps, Subject, Tone } from '../../contract'
import { Guide } from '../../Guide'
import { stepsCited, usePaint } from '../../paint'

const WHY: Record<Proposal['why'], string> = {
  missed: 'No rule flagged this part of the attack.',
  weak: 'Only a low finding pointed at this part of the attack.',
  chain: 'Its steps close together, each of which may be ordinary alone.',
}
const plural = (n: number, one: string, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`

const DETECTED = { tone: 'mark', label: 'already detected' } as const
const PROPOSED = { tone: 'stopped', label: 'would be detected by a rule below' } as const
const NO_RULE = { tone: 'maybe', label: 'no rule made' } as const

type Act = (run: () => Promise<AttackRules>) => Promise<AttackRules | null>

/** Rules written from the confirmed attack, each with its tests, for the analyst to turn on (docs/attack-rules.md). */
export default function Panel(props: PanelProps) {
  const { changed, openRecord, paint, goOn, did, goTo, ...subject } = props
  const [value, setValue] = useState<AttackRules | null>(null)
  const [stale, setStale] = useState<string[]>([])
  const [ready, setReady] = useState(false)
  const [stage, setStage] = useState('')
  const [error, setError] = useState('')
  const confirmed = confirmedStories(subject).length
  const storyId = subject.story?.story.id ?? null

  useEffect(() => {
    let alive = true
    loadAttackRules(subject)
      .then((s) => {
        if (!alive) return
        setValue(s?.value ?? null)
        setStale(s?.stale ?? [])
      })
      .catch((e: Error) => alive && setError(e.message))
      .finally(() => alive && setReady(true))
    return () => {
      alive = false
    }
    // the panel is mounted afresh for each story
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [storyId, subject.kase.id])

  const steps = subject.story?.story.steps
  const painted = useMemo<Paint | null>(() => {
    if (!value || !steps) return null
    const marks = new Map<string, { tone: Tone; label: string }>()
    for (const d of value.setAside) marks.set(d.step, NO_RULE)
    for (const d of value.detected) marks.set(d.step, DETECTED)
    for (const p of value.proposals) if (p.decision?.what !== 'rejected') for (const id of stepsCited(p.cites, steps)) marks.set(id, PROPOSED)
    return { legend: [DETECTED, PROPOSED, NO_RULE], marks }
  }, [value, steps])
  usePaint(paint, painted)

  const act: Act = useCallback(
    async (run) => {
      setError('')
      try {
        const v = await run()
        setValue(v)
        changed()
        return v
      } catch (e) {
        setError((e as Error).message)
        return null
      }
    },
    [changed],
  )
  const search = async () => {
    setStage('Reading the records of the attack')
    await act(async () => {
      const v = await buildAttackRules(subject, setStage)
      setStale([])
      return v
    })
    setStage('')
  }

  if (!ready) return <p className="muted">Reading…</p>
  if (!confirmed)
    return (
      <>
        <p className="inv-quiet">Rules are written only from an attack you confirmed.</p>
        <Guide
          head="Confirm the story first"
          why={subject.story ? 'This story is not marked as a confirmed incident.' : 'No story of the case is marked as a confirmed incident.'}
          acts={[{ name: 'Go to Events', main: true, run: () => goTo('events') }, ...(goOn ? [{ ...goOn, main: false }] : [])]}
        />
      </>
    )
  const open = value?.proposals.filter((p) => !p.decision) ?? []
  const decided = value?.proposals.filter((p) => p.decision) ?? []
  const on = decided.filter((p) => p.decision?.what === 'approved').length
  const facts = value
    ? [
        `${plural(value.detected.length, 'step')} found already detected`,
        `${plural(value.proposals.length, 'rule')} written for the rest, without a name, host or address of the case`,
        'Each one run on altered copies of the attack, on clean machines and on this case',
      ]
    : []
  return (
    <div className="ctr">
      <div className="ctr-top">
        <p className="muted">
          A rule is written for each part of the attack the rules missed, then run on altered copies of the attack, on clean Windows machines and on this case. No name, host or address of the case
          goes into it. It is off until you turn it on.
        </p>
        {value && (
          <button className="btn link" disabled={!!stage} onClick={() => void search()}>
            Search again
          </button>
        )}
      </div>
      {stage && (
        <div className="row small muted" role="status" style={{ gap: 8 }}>
          <Spinner /> {stage}
        </div>
      )}
      {error && (
        <div role="alert" className="ctr-alert">
          {error}
        </div>
      )}
      {value && stale.length > 0 && !stage && <p className="small muted">Searched before the case changed: {stale.join('; ')}.</p>}
      {value && !value.proposals.length && !stage && (
        <section className="panel">
          <div className="panel-b">No rule came out of this attack. Below is what was already detected, and why nothing was written from the rest.</div>
        </section>
      )}
      {open.map((p, i) => (
        <Card key={p.id} p={p} subject={subject} act={act} openRecord={openRecord} did={did} lead={i === 0 ? { goOn, others: open.length - 1, facts } : undefined} />
      ))}
      {decided.length > 0 && (
        <>
          <h3 className="ctr-h">Decided</h3>
          {decided.map((p) => (
            <Card key={p.id} p={p} subject={subject} act={act} openRecord={openRecord} did={did} />
          ))}
        </>
      )}
      {value && value.detected.length > 0 && (
        <details className="panel ctr-more">
          <summary>{plural(value.detected.length, 'step')} already detected</summary>
          <ul>
            {value.detected.map((d) => (
              <li key={d.step}>
                <button className="inv-step" onClick={() => openRecord(d.step)}>
                  {d.title}
                </button>
                <span className="muted">{d.by.join('; ')}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {value && value.setAside.length > 0 && (
        <details className="panel ctr-more">
          <summary>{plural(value.setAside.length, 'step')} no rule was made from</summary>
          <ul>
            {value.setAside.map((d, i) => (
              <li key={i}>
                <button className="inv-step" onClick={() => openRecord(d.step)}>
                  {d.title || 'Open the record'}
                </button>
                <span className="muted">{d.why}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {value?.cut && <p className="small muted">The attack has more records than one search reads: some of its later steps were not tried.</p>}
      {!value ? (
        <Guide
          tag={stage ? 'Searching' : 'Next'}
          head="Write a rule for what was missed"
          why="What no rule flagged here would be missed in the next case too. REMN writes a rule for each such part and tries it before you see it."
          acts={[{ name: 'Look for rules', main: true, disabled: !!stage, run: () => void search() }, ...(goOn ? [{ ...goOn, main: false }] : [])]}
        />
      ) : (
        !open.length && (
          <Guide
            tag={on ? 'Turned on' : 'Next'}
            head={on ? `${plural(on, 'rule')} on` : value.proposals.length ? 'Every rule was set aside' : 'No rule to add'}
            why={on ? 'It runs from the next time the rules run.' : undefined}
            acts={goOn ? [goOn] : []}
            did={facts}
          />
        )
      )}
    </div>
  )
}

function Card({
  p,
  subject,
  act,
  openRecord,
  did,
  lead,
}: {
  p: Proposal
  subject: Subject
  act: Act
  openRecord: PanelProps['openRecord']
  did: PanelProps['did']
  /** the one the guide asks about: its decision is taken there */
  lead?: { goOn: PanelProps['goOn']; others: number; facts: string[] }
}) {
  const [edit, setEdit] = useState<string | null>(null)
  const [reason, setReason] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [on, setOn] = useState(true)
  const rulesVersion = useStore((s) => s.rulesVersion)
  const caseId = subject.kase.id!
  const what = p.decision?.what
  useEffect(() => {
    if (what !== 'approved') return
    let alive = true
    void stillOn(p, caseId).then((x) => alive && setOn(x))
    return () => {
      alive = false
    }
  }, [p, what, caseId, rulesVersion])
  const run = async (f: () => Promise<AttackRules>) => {
    setBusy(true)
    const v = await act(f)
    setBusy(false)
    return v
  }
  const bar = approvalBar(p)
  const approve = async (scope: 'every' | 'case') => {
    const doubts = [
      ...p.tests.problems.filter((x) => scope === 'every' || x.code !== 'names').map((x) => x.text),
      ...(p.onCase?.dismissed ? [`it fires on ${plural(p.onCase.dismissed, 'record')} you marked a false positive`] : []),
    ]
    if (doubts.length && !(await confirmAction(`This rule did not pass every test: ${doubts.join('; ')}.`, { title: 'Turn it on anyway?', action: 'Turn on' }))) return
    decided(await run(() => approveProposal(subject, p, scope)), scope === 'case' ? 'Rule turned on for this case' : 'Rule turned on in every case')
  }
  const decided = (v: AttackRules | null, text: string) => {
    const now = v?.proposals.find((x) => x.id === p.id)
    if (now) did?.(text, () => reopenProposal(subject, now))
  }
  const turnOn = [
    { name: 'Turn on in every case', main: true, disabled: busy || !!bar.every, title: bar.every || undefined, run: () => void approve('every') },
    { name: 'This case only', disabled: busy || !!bar.here, title: bar.here || undefined, run: () => void approve('case') },
  ]
  return (
    <article className="panel ctr-card" aria-label={p.title}>
      <header className="ctr-card-h">
        <Sev sev={p.severity} />
        <h3>{p.title}</h3>
        {p.edited && <Badge>edited</Badge>}
        {what === 'approved' && <Badge sev={on ? 'ok' : 'info'}>{on ? (p.decision?.scope === 'case' ? 'on, this case only' : 'on in every case') : 'turned off in Rules'}</Badge>}
        {what === 'rejected' && <Badge sev="info">set aside</Badge>}
      </header>
      <div className="ctr-card-b">
        <p>{WHY[p.why]}</p>
        {p.tests.problems.length > 0 && (
          <ul className="ctr-problems">
            {p.tests.problems.map((x) => (
              <li key={x.code}>{x.text}</li>
            ))}
          </ul>
        )}
        {p.decision?.reason && <p className="muted">{p.decision.reason}</p>}
        <Tests tests={p.tests} onCase={p.onCase} openRecord={openRecord} />
        {p.withheld.length > 0 && (
          <details>
            <summary>{plural(p.withheld.length, 'word')} of the attack kept out of the rule</summary>
            <p className="small muted">They name someone of the case, or stand in no public rule and on no clean machine, so they could. They are kept with this case only.</p>
            <ul className="ctr-words">
              {p.withheld.map((w, i) => (
                <li key={i} title={w.why === 'name' ? 'a name of this case' : 'not a public word'}>
                  {w.value}
                </li>
              ))}
            </ul>
          </details>
        )}
        <details>
          <summary>Written from {plural(p.cites.length, 'record')}</summary>
          <ul className="ctr-cites">
            {p.cites.map((c, i) => (
              <li key={i}>
                <button className="inv-step" onClick={() => openRecord(c)}>
                  {c.label}
                </button>
              </li>
            ))}
          </ul>
        </details>
        {edit === null ? (
          <details>
            <summary>The rule</summary>
            <pre className="ctr-yaml">{p.yaml}</pre>
          </details>
        ) : (
          <label className="col" style={{ gap: 6 }}>
            <span className="small muted">The rule as written in docs/rules.md. It is tested again before it is kept.</span>
            <textarea className="ctr-yaml" rows={18} spellCheck={false} value={edit} onChange={(e) => setEdit(e.target.value)} />
          </label>
        )}
        {reason !== null && (
          <label className="col" style={{ gap: 6 }}>
            <span className="small muted">Why it is set aside (optional, kept with this case)</span>
            <input className="input" value={reason} onChange={(e) => setReason(e.target.value)} />
          </label>
        )}
      </div>
      {lead && (
        <Guide
          tag="To decide"
          head={p.title}
          why={[WHY[p.why], tried(p), lead.others > 0 && `${plural(lead.others, 'other rule')} after it.`].filter(Boolean).join(' ')}
          acts={[...turnOn, ...(lead.goOn ? [{ ...lead.goOn, main: false, name: 'Later' }] : [])]}
          did={lead.facts}
        />
      )}
      <footer className="ctr-card-f">
        {busy && <Spinner />}
        {edit !== null ? (
          <>
            <button
              className="btn sm primary"
              disabled={busy || edit === p.yaml}
              onClick={() =>
                void run(async () => {
                  const v = await retestProposal(subject, p, edit)
                  setEdit(null)
                  return v
                })
              }
            >
              Test and keep
            </button>
            <button className="btn sm ghost" disabled={busy} onClick={() => setEdit(null)}>
              Cancel
            </button>
          </>
        ) : reason !== null ? (
          <>
            <button
              className="btn sm"
              disabled={busy}
              onClick={() =>
                void run(() => rejectProposal(subject, p, reason)).then((v) => {
                  setReason(null)
                  decided(v, 'Rule set aside')
                })
              }
            >
              Set aside
            </button>
            <button className="btn sm ghost" disabled={busy} onClick={() => setReason(null)}>
              Cancel
            </button>
          </>
        ) : what ? (
          <>
            <button className="btn sm ghost" disabled={busy} onClick={() => void run(() => reopenProposal(subject, p))}>
              {what === 'approved' ? 'Turn off' : 'Take back'}
            </button>
            {what === 'approved' && on && <span className="small muted">It runs from the next time the rules run.</span>}
          </>
        ) : (
          <>
            {!lead &&
              turnOn.map((a) => (
                <button key={a.name} className="btn sm" disabled={a.disabled} title={a.title} onClick={a.run}>
                  {a.name}
                </button>
              ))}
            <button className="btn sm ghost" disabled={busy} onClick={() => setEdit(p.yaml)}>
              Edit
            </button>
            <button className="btn sm ghost" disabled={busy} onClick={() => setReason('')}>
              Set aside
            </button>
          </>
        )}
      </footer>
    </article>
  )
}

/** What its tests say, in a line: the card has the detail. */
function tried({ tests, onCase }: Proposal): string {
  const again = tests.variations.filter((v) => v.group !== 'original')
  const c = tests.clean
  return [
    `Done again, the attack is seen in ${again.filter((v) => v.seen).length} of ${again.length} ways.`,
    c.tested ? (c.machines ? `It fires on ${c.machines} of ${c.of} clean machines.` : 'It never fires on clean machines.') : 'It could not be tried on clean machines.',
    onCase && !onCase.error && onCase.outside > 0 && `In this case it makes ${plural(onCase.outside, 'finding')} besides the attack.`,
  ]
    .filter(Boolean)
    .join(' ')
}

const GROUP: Record<string, string> = { elsewhere: 'On another machine', written: 'Typed otherwise', hidden: 'Hidden on purpose' }

function Tests({ tests, onCase, openRecord }: { tests: RuleTests; onCase?: OnCase; openRecord: PanelProps['openRecord'] }) {
  const again = tests.variations.filter((v) => v.group !== 'original')
  const seen = again.filter((v) => v.seen).length
  const c = tests.clean
  const misses = again.filter((v) => !v.seen)
  return (
    <dl className="ctr-tests">
      <div>
        <dt>The attack done again</dt>
        <dd>
          <b className={misses.some((v) => v.group !== 'hidden') ? 'bad' : ''}>
            {seen} of {again.length} ways seen
          </b>
          {misses.length > 0 && <span>Not seen: {misses.map((v) => v.label.toLowerCase()).join('; ')}.</span>}
          <details>
            <summary>Every way tried</summary>
            {(['elsewhere', 'written', 'hidden'] as const).map((g) => {
              const of = again.filter((v) => v.group === g)
              return of.length ? (
                <div key={g}>
                  <span className="muted">{GROUP[g]}</span>
                  <ul>
                    {of.map((v) => (
                      <li key={v.id}>
                        <span className={v.seen ? '' : 'bad'}>{v.seen ? 'seen' : v.caught ? `${v.caught} of ${v.of}` : 'missed'}</span> {v.label}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null
            })}
          </details>
        </dd>
      </div>
      <div>
        <dt>Clean Windows machines</dt>
        <dd>
          {c.tested ? (
            <>
              <b className={c.machines ? 'bad' : ''}>{c.machines ? `Fires on ${c.machines} of ${c.of}` : 'Never fires'}</b>
              <span>
                Tried on {plural(c.scope ?? 0, 'record')} of {plural(c.scopeMachines ?? 0, 'machine')}. No administrator works on them, so an administrator's habits can still match.
              </span>
              {c.examples?.map((e, i) => (
                <code key={i}>{e}</code>
              ))}
            </>
          ) : (
            <>
              <b>Not tested</b>
              <span>{c.why && c.why[0].toUpperCase() + c.why.slice(1)}.</span>
            </>
          )}
        </dd>
      </div>
      <div>
        <dt>This case</dt>
        <dd>
          {!onCase || onCase.error ? (
            <>
              <b>Not tested</b>
              {onCase?.error && <span>{onCase.error}</span>}
            </>
          ) : (
            <>
              <b className={onCase.dismissed ? 'bad' : ''}>
                {onCase.outside ? `${onCase.cut ? 'At least ' : ''}${plural(onCase.outside, 'finding')} besides the attack` : onCase.findings ? 'Only the attack' : 'Finds nothing here'}
              </b>
              {onCase.dismissed > 0 && <span>{plural(onCase.dismissed, 'finding')} on what you marked a false positive.</span>}
              {onCase.outside > 0 && <span>Harmless, or a part of the attack not found yet:</span>}
              {onCase.cites.map((x, i) => (
                <button key={i} className="inv-step" onClick={() => openRecord(x)}>
                  {x.label}
                </button>
              ))}
            </>
          )}
        </dd>
      </div>
    </dl>
  )
}
