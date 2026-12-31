import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Badge, Empty, Spinner } from '../../../components/ui'
import { SOURCE } from '../../../data/coverage/registry'
import { fmtNum, fmtTs } from '../../../util/format'
import type { Paint, PanelProps } from '../../contract'
import { stepsCited, usePaint } from '../../paint'
import { loadPanelState, savePanelState, type Saved } from '../../panelState'
import { investigate } from './investigate'
import { standing, survivorOf, verdictLine, type Answers, type Check, type CheckResult, type Investigation, type Matter, type OpenQuestion, type Rival } from './model'
import './panel.css'

const DID: Record<CheckResult, string> = { contradicts: 'rules it out', against: 'speaks against', for: 'speaks for', open: 'cannot be checked' }
const ORDER: CheckResult[] = ['contradicts', 'for', 'against', 'open']
const WHY: Record<Exclude<OpenQuestion['reason'], 'ask'>, string> = {
  absent: 'No log of the case would show it.',
  outside: 'The log is in the case and does not cover that time.',
  'not-recorded': 'The log is in the case and this was not being recorded: it cannot be collected afterwards, another source may tell.',
}

const CITED = { tone: 'mark', label: 'of these steps speak for or against an explanation below' } as const
const TALLY: Record<CheckResult, string> = { contradicts: 'ruling it out', against: 'against', for: 'for', open: 'not checkable' }

export default function Panel(props: PanelProps) {
  const [saved, setSaved] = useState<Saved<Investigation> | null>(null)
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  // the case as it is now; the panel is mounted afresh for each story
  const now = useRef(props)
  useEffect(() => {
    now.current = props
  })
  const alive = useRef(true)

  const run = useCallback(async (answers: Answers) => {
    setBusy(true)
    setError(null)
    try {
      const value = await investigate(now.current, answers)
      await savePanelState('investigator', now.current, value)
      if (alive.current) setSaved({ value, savedAt: Date.now(), stale: [] })
      now.current.changed()
    } catch (e) {
      if (alive.current) setError((e as Error).message)
    } finally {
      if (alive.current) setBusy(false)
    }
  }, [])

  useEffect(() => {
    alive.current = true
    loadPanelState<Investigation>('investigator', now.current)
      .then((s) => {
        if (!alive.current) return
        setSaved(s)
        if (s) setBusy(false)
        else void run({})
      })
      .catch((e: Error) => {
        if (!alive.current) return
        setError(e.message)
        setBusy(false)
      })
    return () => {
      alive.current = false
    }
  }, [run])

  const res = saved?.value
  const answers = res?.answers ?? {}
  const say = (id: string, value: Answers[string] | null) => {
    const { [id]: _was, ...rest } = answers
    void run(value ? { ...rest, [id]: value } : rest)
  }
  const matter = res?.matters.find((m) => m.id === open) ?? res?.matters[0]
  const steps = props.story?.story.steps
  const painted = useMemo<Paint | null>(() => {
    if (!matter || !steps) return null
    const cited = stepsCited(
      matter.rivals.flatMap((r) => r.checks.flatMap((c) => c.cites)),
      steps,
    )
    return cited.length ? { legend: [CITED], marks: new Map(cited.map((id) => [id, CITED])) } : null
  }, [matter, steps])
  usePaint(props.paint, painted)

  return (
    <div className="ivg">
      <div className="ivg-bar">
        <span role="status">
          {busy ? (
            <>
              <Spinner /> Testing each explanation against the records…
            </>
          ) : res ? (
            `${fmtNum(res.stats.answered)} answered, ${fmtNum(res.stats.unsettled)} not settled, on ${fmtNum(res.stats.records)} records`
          ) : (
            ''
          )}
        </span>
        <span className="spacer" />
        {!busy && (
          <button className="btn sm" onClick={() => void run(answers)}>
            Test again
          </button>
        )}
      </div>
      {error && (
        <div className="ivg-note bad" role="alert">
          The explanations could not be tested: {error}
        </div>
      )}
      {!busy &&
        saved?.stale.map((s) => (
          <div key={s} className="ivg-note">
            These answers are out of date: {s}
          </div>
        ))}
      {!!res?.stats.truncated?.length && <div className="ivg-note">The case holds more records around its flags than one run reads: some were left out, and an explanation may rest on them.</div>}
      {!!res?.stats.cut && <div className="ivg-note">{fmtNum(res.stats.cut)} more matters are not listed.</div>}
      {res && !matter && !busy && (
        <Empty
          title="Nothing here to explain"
          hint="An explanation is asked for flagged activity on a host, for failed logons, and for a session used from an unusual place. These records hold none."
        />
      )}
      {res && matter && (
        <div className={res.matters.length > 1 ? 'ivg-split' : undefined}>
          {res.matters.length > 1 && (
            <nav className="ivg-list" aria-label="Matters">
              {res.matters.map((m) => (
                <button key={m.id} className={m === matter ? 'active' : ''} aria-current={m === matter ? 'true' : undefined} onClick={() => setOpen(m.id)}>
                  <span className="t">{m.ask}</span>
                  <span className={m.survivor ? 'v' : 'v unsettled'}>{verdictLine(m)}</span>
                  <span className="when">{fmtTs(m.start)}</span>
                </button>
              ))}
            </nav>
          )}
          <MatterView key={matter.id} matter={matter} questions={res.questions.filter((q) => q.matter === matter.id)} answers={answers} busy={busy} say={say} props={props} />
        </div>
      )}
    </div>
  )
}

interface Shared {
  answers: Answers
  busy: boolean
  say: (id: string, value: Answers[string] | null) => void
  props: PanelProps
}

function MatterView({ matter: m, questions, ...shared }: { matter: Matter; questions: OpenQuestion[] } & Shared) {
  const survivor = survivorOf(m)
  // the answer first, then what still stands, then what fell
  const rivals = [...m.rivals].sort((a, b) => Number(b === survivor) - Number(a === survivor) || Number(b.stands) - Number(a.stands))
  return (
    <article className="ivg-matter" aria-labelledby={`ivg-${m.id}`}>
      <h2 id={`ivg-${m.id}`}>{m.ask}</h2>
      <div className="small muted">
        {fmtTs(m.start)}
        {m.end !== m.start && ` to ${fmtTs(m.end)}`} · {fmtNum(m.records)} record{m.records === 1 ? '' : 's'}
      </div>
      <div className={survivor ? 'ivg-verdict' : 'ivg-verdict unsettled'}>
        <b>{survivor ? survivor.claim : 'Not settled'}</b>
        <span>{m.why}</span>
      </div>
      {questions.length > 0 && (
        <section aria-label="What would settle it">
          <h3>What would settle it</h3>
          {questions.map((q) => (
            <QuestionView key={q.id} q={q} matter={m} {...shared} />
          ))}
        </section>
      )}
      <section aria-label="Explanations">
        <h3>
          {m.rivals.length} explanations, {standing(m).length} left
        </h3>
        {rivals.map((r) => (
          <RivalView key={r.id} rival={r} survives={r === survivor} {...shared} />
        ))}
      </section>
    </article>
  )
}

function RivalView({ rival: r, survives, ...shared }: { rival: Rival; survives: boolean } & Shared) {
  const checks = [...r.checks].sort((a, b) => ORDER.indexOf(a.result) - ORDER.indexOf(b.result))
  return (
    <details className={r.stands ? 'ivg-rival' : 'ivg-rival fell'} open={r.stands || undefined}>
      <summary>
        <span className="claim">{r.claim}</span>
        <span className="ivg-tally">
          {(['for', 'against', 'contradicts', 'open'] as const).map((k) => {
            const n = checks.filter((c) => c.result === k && c.setAside == null).length
            return n ? (
              <span key={k} className={k}>
                <i aria-hidden="true">
                  {Array.from({ length: Math.min(n, 8) }, (_, i) => (
                    <b key={i} />
                  ))}
                </i>
                {fmtNum(n)} {TALLY[k]}
              </span>
            ) : null
          })}
        </span>
        <Badge sev={survives ? 'accent' : undefined}>{survives ? 'the answer' : r.stands ? 'still stands' : 'ruled out'}</Badge>
        {!r.stands && <span className="first">{checks.find((c) => c.result === 'contradicts' && c.setAside == null)?.text}</span>}
      </summary>
      {checks.length ? (
        <ul>
          {checks.map((c) => (
            <CheckView key={c.id} check={c} {...shared} />
          ))}
        </ul>
      ) : (
        <p className="small muted">No record speaks for or against it.</p>
      )}
    </details>
  )
}

function CheckView({ check: c, answers, busy, say, props }: { check: Check } & Shared) {
  const [asking, setAsking] = useState(false)
  const [note, setNote] = useState('')
  const aside = c.setAside != null
  const answered = c.question && answers[c.question] ? c.question : null
  return (
    <li className={`ivg-check ${c.result}${aside ? ' aside' : ''}`}>
      <span className="did">{DID[c.result]}</span>
      <div>
        {c.cites.length ? (
          <button className="ivg-link" title="Show the record" onClick={() => props.openRecord(c.cites[0])}>
            {c.text}
          </button>
        ) : (
          <span>{c.text}</span>
        )}
        {c.cites.length > 1 && (
          <span className="ivg-refs">
            {c.cites.map((x, i) => (
              <button key={i} className="btn ghost xs mono" title={x.label} aria-label={`Record ${i + 1}: ${x.label}`} onClick={() => props.openRecord(x)}>
                {i + 1}
              </button>
            ))}
            {c.count > c.cites.length && <span className="small muted">of {fmtNum(c.count)}</span>}
          </span>
        )}
        {c.covers.map((v, i) => (
          <div key={i} className="small muted">
            {v.log} of {v.host}: {fmtNum(v.count)} such records from {fmtTs(v.from)} to {fmtTs(v.to)}
          </div>
        ))}
        {aside && (
          <div className="small">
            Set aside{c.setAside ? `: ${c.setAside}` : ''}.{' '}
            <button className="btn ghost xs" disabled={busy} onClick={() => say(c.id, null)}>
              Count it again
            </button>
          </div>
        )}
        {answered && (
          <button className="btn ghost xs" disabled={busy} onClick={() => say(answered, null)}>
            Take the answer back
          </button>
        )}
        {!aside && !answered && c.result !== 'open' && !asking && (
          <button className="btn ghost xs ivg-aside" onClick={() => setAsking(true)}>
            Set aside
          </button>
        )}
        {asking && !aside && (
          <form
            className="ivg-ask"
            onSubmit={(e) => {
              e.preventDefault()
              say(c.id, { value: 'aside', note: note.trim() })
            }}
          >
            <input className="input" autoFocus aria-label="Why it does not count" placeholder="Why it does not count" value={note} onChange={(e) => setNote(e.target.value)} />
            <button className="btn sm" disabled={busy || !note.trim()}>
              Set aside
            </button>
            <button type="button" className="btn ghost sm" onClick={() => setAsking(false)}>
              Cancel
            </button>
          </form>
        )}
      </div>
    </li>
  )
}

function QuestionView({ q, matter, busy, say, props }: { q: OpenQuestion; matter: Matter } & Shared) {
  const [note, setNote] = useState('')
  const answer = (value: 'yes' | 'no') => say(q.id, { value, ...(note.trim() ? { note: note.trim() } : {}) })
  const request = () =>
    props.goTo('evidence-requests', {
      from: 'investigator',
      text: q.ask,
      hosts: q.host ? [q.host] : [],
      accounts: q.account ? [q.account] : [],
      sources: q.sources,
      period: { from: q.from, to: q.to },
      cites: q.cites,
    })
  return (
    <div className="ivg-question">
      {q.cites.length ? (
        <button className="ivg-link" title="Show the record that raises it" onClick={() => props.openRecord(q.cites[0])}>
          <b>{q.ask}</b>
        </button>
      ) : (
        <b>{q.ask}</b>
      )}
      <dl>
        <dt>{q.reason === 'ask' ? 'if yes' : 'if it is found'}</dt>
        <dd>{q.ifFound}</dd>
        <dt>{q.reason === 'ask' ? 'if no' : 'if it is not'}</dt>
        <dd>{q.ifNot}</dd>
      </dl>
      {q.reason === 'ask' ? (
        <div className="ivg-ask">
          <input className="input" aria-label="Who said so, or how you know" placeholder="Who said so, or how you know" value={note} onChange={(e) => setNote(e.target.value)} />
          <button className="btn sm" disabled={busy} onClick={() => answer('yes')}>
            Yes
          </button>
          <button className="btn sm" disabled={busy} onClick={() => answer('no')}>
            No
          </button>
        </div>
      ) : (
        <div className="ivg-ask">
          <span className="small muted">
            {WHY[q.reason]} Collect from {matter.host && q.scope === 'host' ? q.host : 'the tenant'}, {fmtTs(q.from)} to {fmtTs(q.to)}: {q.sources.map((s) => SOURCE.get(s)?.label.en ?? s).join(', ')}.
          </span>
          {props.has('evidence-requests') && (
            <button className="btn sm" onClick={request}>
              Request it
            </button>
          )}
        </div>
      )}
    </div>
  )
}
