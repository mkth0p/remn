import { useState } from 'react'
import type { GapStatement } from '../data/evidenceGaps'
import { storyCoverageWarnings, storyOwnGaps, type StoryStep as Step } from '../data/stories'
import { STORY_VERDICT_LABEL, dismissed, type StoryVerdict } from '../data/storyDecisions'
import { useStore } from '../state/store'
import { fmtNum, fmtTs } from '../util/format'
import { Mark } from './CellGrid'
import { hostName, kindOf, type CellRow } from './cells'
import type { Handoff, PanelId, StepId, Subject } from './contract'
import { Guide, type Act } from './Guide'

const SEVERITY = ['info', 'low', 'medium', 'high', 'critical']
const rank = (s: Step) => SEVERITY.indexOf(s.severity ?? '')
const SHOWN = 120
const GAPS = 5
const clock = (ts: number) => fmtTs(ts).split(' ')[1]?.slice(0, 5) ?? ''

/** The findings that weigh most, in time order: what the decision rests on. */
function weightiest(steps: Step[], n = 3): Step[] {
  const seen = new Set<string>()
  return steps
    .filter((s) => s.findings.length)
    .sort((a, b) => rank(b) - rank(a) || a.ts - b.ts)
    .filter((s) => {
      const key = s.findings[0].title ?? s.title
      return !seen.has(key) && !!seen.add(key)
    })
    .slice(0, n)
    .sort((a, b) => a.ts - b.ts)
}
const said = (s: Step) => s.findings[0]?.title ?? s.title

/** The second step: what happened, record by record, and whether it is an incident. */
export function EventsStep({
  subject,
  rows,
  match,
  current,
  gaps,
  has,
  goTo,
  goOn,
  openRecord,
  decide,
}: {
  subject: Subject
  rows: ReadonlyMap<string, CellRow>
  /** what the search leaves in the list; null when nothing is searched */
  match: ReadonlySet<string> | null
  current: string | null
  gaps: GapStatement[]
  has: (p: PanelId) => boolean
  goTo: (p: StepId, h?: Handoff) => void
  goOn: Act
  openRecord: (ref: string) => void
  decide: (verdict: StoryVerdict, reason: string) => Promise<void>
}) {
  const view = subject.story
  const story = view?.story
  const steps = story?.steps ?? []
  const main = weightiest(steps)
  const [reason, setReason] = useState(() => view?.call?.reason || main.map(said).join(', then '))
  const [shown, setShown] = useState(SHOWN)
  const [busy, setBusy] = useState(false)
  const toStories = () => {
    if (story) useStore.getState().setFocusChain(story.id)
    useStore.getState().setView('stories')
  }
  const nameOf = new Map(subject.identities.map((i) => [i.id, i.label]))
  const missing = [...new Set([...(story ? storyOwnGaps(story) : []), ...gaps.map((g) => g.text)])]
  const limits = [...missing.map((text) => ({ text, ask: true })), ...storyCoverageWarnings(subject.result?.stats).map((text) => ({ text, ask: false }))]
  const request = (text: string) =>
    goTo('evidence-requests', {
      from: 'events',
      text,
      hosts: story?.hosts,
      accounts: story?.accounts.map((a) => nameOf.get(a) ?? a),
      period: story ? { from: story.start, to: story.end } : undefined,
    })
  const list = match ? steps.filter((s) => match.has(s.id)) : steps
  const flagged = steps.filter((s) => s.findings.length)
  const critical = flagged.filter((s) => s.severity === 'critical').length
  const verdict = view?.call?.verdict ?? 'open'
  const settled = verdict === 'confirmed' || dismissed(verdict)
  const say = async (v: StoryVerdict) => {
    setBusy(true)
    await decide(v, reason)
    setBusy(false)
  }
  return (
    <>
      {!story && <p className="inv-quiet">The whole case is open: its records are on the Events page. Choose a story in the first step to go through them in order.</p>}
      {story && (
        <div className="inv-events">
          {list.slice(0, shown).map((s) => (
            <button key={s.id} className={`inv-tr${current && (s.id === current || s.refs.includes(current)) ? ' on' : ''}`} onClick={() => openRecord(s.id)}>
              <Mark kind={kindOf(s, rows.get(s.id))} />
              <span className="num">{fmtTs(s.ts)}</span>
              <span className="what">
                {s.title}
                {s.count > 1 && <span className="dim"> {fmtNum(s.count)} records</span>}
              </span>
              <span className="dim wide">
                {s.host ? hostName(s.host) : s.source === 'mails' ? 'Mailbox' : s.origin === 'cloud' ? 'Cloud' : ''}
                {rows.get(s.id)?.eventId != null && `, event ${rows.get(s.id)!.eventId}`}
              </span>
              <span className={`wide ${s.severity === 'critical' ? 'hot' : 'dim'}`}>{s.severity ?? ''}</span>
            </button>
          ))}
          {!list.length && <p className="inv-quiet">{match ? 'No record of this story matches the search.' : 'This story holds no step.'}</p>}
          {list.length > shown && (
            <button className="btn sm" onClick={() => setShown(shown + SHOWN)}>
              Show {fmtNum(Math.min(SHOWN, list.length - shown))} more of {fmtNum(list.length)}
            </button>
          )}
        </div>
      )}
      {limits.length > 0 && (
        <section className="inv-limits" aria-label="What the records cannot show">
          <h3>What the records cannot show</h3>
          {limits.slice(0, GAPS).map((g) => (
            <div key={g.text}>
              <span>{g.text}</span>
              {g.ask && has('evidence-requests') && (
                <button className="btn link" onClick={() => request(g.text)}>
                  Request it
                </button>
              )}
            </div>
          ))}
          {limits.length > GAPS && (
            <button className="btn link" onClick={() => useStore.getState().setView('coverage')}>
              {fmtNum(limits.length - GAPS)} more on the Coverage page
            </button>
          )}
        </section>
      )}
      {story ? (
        <Guide
          tag={settled ? 'Decided' : 'To decide'}
          head={settled ? STORY_VERDICT_LABEL[verdict][0].toUpperCase() + STORY_VERDICT_LABEL[verdict].slice(1) : 'Is this an incident?'}
          why={
            settled
              ? (view?.call?.reason ?? '')
              : main.length
                ? `What weighs most: ${main.map((s) => `${said(s)} at ${clock(s.ts)}`).join('; ')}. Correct the reason if you read it otherwise.`
                : 'No finding of medium severity or more rests on its records. Read them before you decide.'
          }
          acts={
            settled
              ? [goOn, { name: 'Open in Stories', run: toStories }]
              : [
                  { name: 'Confirm incident', main: true, disabled: busy || !reason.trim(), run: () => void say('confirmed') },
                  { name: 'Benign', disabled: busy || !reason.trim(), run: () => void say('benign'), title: 'It happened, and it was legitimate' },
                  { name: 'False positive', disabled: busy || !reason.trim(), run: () => void say('false_positive'), title: 'The rules were wrong' },
                  { ...goOn, main: false, name: 'Later' },
                ]
          }
          did={[
            `${fmtNum(story.records)} records put in order, read as ${fmtNum(steps.length)} events`,
            `${fmtNum(flagged.length)} of them matched a rule${critical ? `, ${fmtNum(critical)} critical` : ''}`,
            story.confidenceBasis,
          ]}
        >
          {!settled && <textarea className="input" rows={3} aria-label="Reason for the decision" value={reason} onChange={(e) => setReason(e.target.value)} />}
        </Guide>
      ) : (
        <Guide
          head="Choose a story"
          why="A decision is made on one story."
          acts={[
            { name: 'See the stories', main: true, run: () => goTo('story') },
            { ...goOn, main: false },
          ]}
        />
      )}
    </>
  )
}
