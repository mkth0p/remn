import { useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react'
import { IconChevron } from '../components/Icons'
import { Spinner } from '../components/ui'
import { STORY_VERDICT_LABEL, dismissed, type StoryView } from '../data/storyDecisions'
import { PHASE_LABEL, type StoryStep } from '../data/stories'
import { fmtNum, fmtTs } from '../util/format'
import { spanText } from '../views/stories/model'
import type { Paint, Subject } from './contract'
import { pathLine, stagePath } from './stagePath'

const LANE = 28
const TOP = 26
const BOTTOM = 22
/** under this many pixels a step, the path scrolls instead of closing up */
const STEP_MIN = 24
const PICKS = 6
const optionText = (v: StoryView) => `${v.story.title}${v.part === 'split' ? ' (second part)' : ''} · ${v.story.severity}, ${STORY_VERDICT_LABEL[v.call?.verdict ?? 'open']}`
const placeOf = (s: StoryStep) => s.host ?? (s.source === 'mails' ? 'mail' : s.origin)

/**
 * The top of the Investigation area: the story under investigation and its attack drawn as a path,
 * a line for each place it touched. It stays while the parts change, and the open part marks its
 * steps (`paint`, contract.ts).
 */
export function Stage({
  subject,
  steps,
  paint,
  compact,
  ready,
  working,
  current,
  onChoose,
  openRecord,
  children,
}: {
  subject: Subject
  /** the steps on the path (stagePath.ts stageSteps); empty when the whole case is under investigation */
  steps: StoryStep[]
  paint: Paint | null
  /** one line instead of one a place: a part is open under it */
  compact: boolean
  ready: boolean
  /** what the page is busy with, in words */
  working: string | null
  /** the record shown beside the part, as a step reference */
  current: string | null
  onChoose: (id: string) => void
  openRecord: (ref: string) => void
  children: ReactNode
}) {
  const view = subject.story
  const story = view?.story ?? null
  const verdict = view?.call?.verdict ?? 'open'
  return (
    <section className={`inv-stage${compact ? ' compact' : ''}`} data-theme="dark" aria-label="Path of the attack">
      <header className="inv-top">
        <div className="inv-id">
          <h1>Investigation</h1>
          <div className="inv-title">
            <Picker subject={subject} ready={ready} working={!!working} onChoose={onChoose} />
            {view && <span className={`inv-verdict ${verdict}`}>{STORY_VERDICT_LABEL[verdict]}</span>}
            {working && (
              <span className="inv-working" role="status">
                <Spinner /> {working}
              </span>
            )}
          </div>
        </div>
        {story && (
          <dl className="inv-facts">
            <Fact name="lasted" value={spanText(story.end - story.start)} title={`${fmtTs(story.start)} to ${fmtTs(story.end)}`} />
            <Fact name="records" value={fmtNum(story.records)} />
            <Fact name={story.hosts.length === 1 ? 'host' : 'hosts'} value={fmtNum(story.hosts.length)} title={story.hosts.join(', ')} />
            <Fact name="confidence" value={story.confidence} title={story.confidenceBasis} />
          </dl>
        )}
      </header>
      {steps.length > 0 && story ? (
        <Path key={story.id} steps={steps} rest={story.headline} paint={paint} compact={compact} current={current} openRecord={openRecord} />
      ) : (
        <NoPath subject={subject} ready={ready && !working} onChoose={onChoose} />
      )}
      {children}
    </section>
  )
}

const Fact = ({ name, value, title }: { name: string; value: string; title?: string }) => (
  <div title={title}>
    <dt>{name}</dt>
    <dd>{value}</dd>
  </div>
)

/** The story's name, with the list of stories under it: the browser's own list, laid over the title. */
function Picker({ subject, ready, working, onChoose }: { subject: Subject; ready: boolean; working: boolean; onChoose: (id: string) => void }) {
  const { story, stories } = subject
  const active = stories.filter((v) => !dismissed(v.call?.verdict))
  const aside = stories.filter((v) => dismissed(v.call?.verdict))
  const options = (list: StoryView[]) =>
    list.map((v) => (
      <option key={v.story.id} value={v.story.id}>
        {optionText(v)}
      </option>
    ))
  return (
    <span className="inv-pick">
      <span className="inv-name" aria-hidden="true">
        {story ? `${story.story.title}${story.part === 'split' ? ' (second part)' : ''}` : 'The whole case'}
      </span>
      <IconChevron />
      <select aria-label="Story under investigation" value={story?.story.id ?? ''} disabled={!ready} onChange={(e) => onChoose(e.target.value)}>
        <option value="">{stories.length ? 'The whole case' : `The whole case (${ready && !working ? 'no story yet' : 'reading…'})`}</option>
        {active.length > 0 && <optgroup label="Stories">{options(active)}</optgroup>}
        {aside.length > 0 && <optgroup label="Set aside">{options(aside)}</optgroup>}
      </select>
    </span>
  )
}

function NoPath({ subject, ready, onChoose }: { subject: Subject; ready: boolean; onChoose: (id: string) => void }) {
  const stories = subject.stories.filter((v) => !dismissed(v.call?.verdict)).slice(0, PICKS)
  if (!ready && !stories.length) return <div className="inv-shimmer" aria-hidden="true" />
  if (subject.story) return <p className="inv-nopath">No step of this story carries a finding.</p>
  if (!stories.length) return <p className="inv-nopath">No story yet. The path of an attack is drawn from one.</p>
  return (
    <div className="inv-nopath">
      <span>Choose a story to see its path</span>
      <div className="inv-picks">
        {stories.map((v) => (
          <button key={v.story.id} onClick={() => onChoose(v.story.id)}>
            <i className={`sev-${v.story.severity}`} />
            {v.story.title}
          </button>
        ))}
      </div>
    </div>
  )
}

function Path({
  steps,
  rest,
  paint,
  compact,
  current,
  openRecord,
}: {
  steps: StoryStep[]
  rest: string
  paint: Paint | null
  compact: boolean
  current: string | null
  openRecord: (ref: string) => void
}) {
  const [over, setOver] = useState<number | null>(null)
  const [stop, setStop] = useState(0)
  const nodes = useRef<(HTMLButtonElement | null)[]>([])
  const path = useMemo(() => stagePath(steps), [steps])
  const marks = useMemo(() => steps.map((s) => [s.id, ...s.refs].map((r) => paint?.marks.get(r)).find(Boolean) ?? null), [steps, paint])
  const y = (lane: number) => (compact ? 17 : TOP + lane * LANE + LANE / 2)
  const height = compact ? 34 : TOP + path.lanes.length * LANE + BOTTOM
  const line = pathLine(path.nodes, y)
  const here = paint?.here ? steps.findIndex((s) => s.id === paint.here) : -1
  const shown = over ?? (here >= 0 ? here : current ? steps.findIndex((s) => s.id === current || s.refs.includes(current)) : -1)
  const step = shown >= 0 ? steps[shown] : null
  const mark = shown >= 0 ? marks[shown] : null
  const move = (e: KeyboardEvent, i: number) => {
    const to = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: steps.length - 1 }[e.key]
    if (to === undefined) return
    e.preventDefault()
    nodes.current[Math.max(0, Math.min(steps.length - 1, to))]?.focus()
  }
  return (
    <>
      <div className="inv-path">
        {!compact && (
          <ul className="inv-lanes" aria-hidden="true">
            {path.lanes.map((l, i) => (
              <li key={l} style={{ top: y(i) }} className={step && path.nodes[shown].lane === i ? 'on' : undefined}>
                {l}
              </li>
            ))}
          </ul>
        )}
        <div className="inv-track-box">
          <div className="inv-track" role="group" aria-label={`${fmtNum(steps.length)} steps in time order`} style={{ height, minWidth: steps.length * STEP_MIN }}>
            <svg viewBox={`0 0 1000 ${height}`} preserveAspectRatio="none" aria-hidden="true" key={compact ? 'one' : 'all'}>
              {!compact && path.lanes.map((l, i) => <line key={l} x1="0" x2="1000" y1={y(i)} y2={y(i)} />)}
              <path className="glow" d={line} />
              <path d={line} />
            </svg>
            {here >= 0 && <span className="inv-head" style={{ left: `${path.nodes[here].x * 100}%` }} />}
            {!compact &&
              path.gaps.map((g) => (
                <span key={g.x} className="inv-gap" style={{ left: `${g.x * 100}%` }}>
                  {spanText(g.ms)}
                </span>
              ))}
            {path.nodes.map((n, i) => {
              const s = n.step
              const m = marks[i]
              return (
                <button
                  key={s.id}
                  ref={(el) => {
                    nodes.current[i] = el
                  }}
                  className={['inv-node', `sev-${s.severity ?? 'info'}`, paint && (m ? `t-${m.tone}` : 't-none'), i === shown && 'on', here >= 0 && i > here && 'later'].filter(Boolean).join(' ')}
                  style={{ left: `${n.x * 100}%`, top: y(n.lane), '--i': i } as CSSProperties}
                  tabIndex={i === Math.min(stop, steps.length - 1) ? 0 : -1}
                  aria-label={[fmtTs(s.ts), s.title, placeOf(s), m?.label].filter(Boolean).join(', ')}
                  onKeyDown={(e) => move(e, i)}
                  onFocus={() => {
                    setStop(i)
                    setOver(i)
                  }}
                  onBlur={() => setOver(null)}
                  onMouseEnter={() => setOver(i)}
                  onMouseLeave={() => setOver(null)}
                  onClick={() => openRecord(s.id)}
                >
                  {!compact && n.code && <span className="inv-code">{n.code}</span>}
                </button>
              )
            })}
          </div>
        </div>
      </div>
      <div className="inv-readout">
        {step ? (
          <>
            <span className="mono">{fmtTs(step.ts)}</span>
            <b>{step.title}</b>
            <span className="inv-where">
              {[placeOf(step), step.phase && PHASE_LABEL[step.phase]].filter(Boolean).join(' · ')}
              {mark && <em className={`t-${mark.tone}`}>{mark.label}</em>}
            </span>
          </>
        ) : paint ? (
          <ul className="inv-legend">
            {paint.legend.map((l) => (
              <li key={l.label} className={`t-${l.tone}`}>
                <i />
                <b>{fmtNum(marks.filter((m) => m?.label === l.label).length)}</b> {l.label}
              </li>
            ))}
          </ul>
        ) : (
          <span className="inv-headline" title={rest}>
            {rest}
          </span>
        )}
      </div>
    </>
  )
}
