import { IconChevron } from '../components/Icons'
import { Badge, Sev } from '../components/ui'
import type { GapStatement } from '../data/evidenceGaps'
import { runEnabledRules } from '../data/findingsState'
import { spineSteps } from '../data/storyFlow'
import { storyCoverageWarnings, storyOwnGaps } from '../data/stories'
import { useStore, type View } from '../state/store'
import { fmtNum, fmtTs } from '../util/format'
import { PhaseRail } from '../views/stories/StoryList'
import { spanText } from '../views/stories/model'
import type { Handoff, PanelId, Subject } from './contract'
import type { Step } from './next'
import { PANEL_TEXT } from './registry'

const RANK = { 1: 'needed', 2: 'to decide', 3: 'would add' } as const
const RANK_SEV = { 1: 'high', 2: 'medium', 3: 'info' } as const
const STEPS = 12
const GAPS = 6
const PAGE: Partial<Record<View, string>> = { evidence: 'Evidence', stories: 'Stories' }

/** Where the investigation of this story stands: what to do next, what the records show, what they cannot. */
export function Overview({
  subject,
  steps,
  reading,
  gaps,
  has,
  goTo,
  openRecord,
  onBuild,
}: {
  subject: Subject
  steps: Step[]
  /** some panel has not said yet where it stands */
  reading: boolean
  gaps: GapStatement[]
  has: (p: PanelId) => boolean
  goTo: (p: PanelId, h?: Handoff) => void
  openRecord: (ref: string) => void
  onBuild: () => void
}) {
  const setView = useStore((s) => s.setView)
  const setFocusChain = useStore((s) => s.setFocusChain)
  const story = subject.story?.story ?? null
  const toStories = () => {
    if (story) setFocusChain(story.id)
    setView('stories')
  }
  const follow = (s: Step) => {
    if ('panel' in s.at) goTo(s.at.panel)
    else if ('view' in s.at && s.at.view === 'stories') toStories()
    else if ('view' in s.at) setView(s.at.view)
    else if (s.at.run === 'stories') onBuild()
    else void runEnabledRules(subject.kase).catch((e: Error) => useStore.getState().toast('err', `the rules did not run: ${e.message}`, 0))
  }
  const where = (s: Step) => ('panel' in s.at ? PANEL_TEXT[s.at.panel].title : 'view' in s.at ? PAGE[s.at.view] : s.at.run === 'rules' ? 'Rules' : 'Stories')
  const spine = story ? (spineSteps(story) ?? story.steps.filter((s) => s.findings.length)) : []
  // evidence that is missing can be asked for; what the build itself left out cannot
  const missing = [...new Set([...(story ? storyOwnGaps(story) : []), ...gaps.map((g) => g.text)])]
  const limits = [...missing.map((text) => ({ text, ask: true })), ...storyCoverageWarnings(subject.result?.stats).map((text) => ({ text, ask: false }))]
  const nameOf = new Map(subject.identities.map((i) => [i.id, i.label]))
  const request = (text: string) =>
    goTo('evidence-requests', {
      from: 'overview',
      text,
      hosts: story?.hosts,
      accounts: story?.accounts.map((a) => nameOf.get(a) ?? a),
      period: story ? { from: story.start, to: story.end } : undefined,
    })
  return (
    <div className="inv-overview">
      <section className="panel" aria-labelledby="inv-next">
        <h2 className="panel-h" id="inv-next">
          Next
        </h2>
        {steps.length ? (
          <ol className="inv-next">
            {steps.map((s, i) => (
              <li key={i}>
                <button onClick={() => follow(s)}>
                  <Badge sev={RANK_SEV[s.rank]}>{RANK[s.rank]}</Badge>
                  <span className="inv-next-text">
                    <b>{s.text}</b>
                    {s.why && <span className="muted">{s.why}</span>}
                  </span>
                  <span className="inv-next-at">
                    {where(s)} <IconChevron />
                  </span>
                </button>
              </li>
            ))}
          </ol>
        ) : (
          <div className="panel-b muted">{reading ? 'Reading where each part stands…' : 'Nothing is waiting on this story.'}</div>
        )}
      </section>

      {story && (
        <section className="panel" aria-labelledby="inv-story">
          <h2 className="panel-h" id="inv-story">
            What the records show
            <span className="spacer" />
            <button className="btn ghost xs" onClick={toStories}>
              Open in Stories
            </button>
          </h2>
          <div className="panel-b col" style={{ gap: 8 }}>
            <div className="row wrap" style={{ gap: 8 }}>
              <Sev sev={story.severity} />
              <b style={{ color: 'var(--fg-1)' }}>{story.headline}</b>
            </div>
            <div className="small muted">
              {fmtTs(story.start)} to {fmtTs(story.end)} ({spanText(story.end - story.start)}) · {fmtNum(story.records)} record(s) · {story.confidence} confidence
              {story.confidenceBasis ? `: ${story.confidenceBasis}` : ''}
            </div>
          </div>
          <PhaseRail story={story} active={null} onPick={toStories} />
          <div className="inv-scroll">
            <table className="table compact">
              <thead>
                <tr>
                  <th>time</th>
                  <th className="sans">main step</th>
                  <th>host</th>
                </tr>
              </thead>
              <tbody>
                {spine.slice(0, STEPS).map((s) => (
                  <tr key={s.id}>
                    <td style={{ whiteSpace: 'nowrap' }}>{fmtTs(s.ts)}</td>
                    <td className="sans">
                      <button className="inv-step" onClick={() => openRecord(s.id)}>
                        {s.title}
                      </button>
                    </td>
                    <td style={{ whiteSpace: 'nowrap' }}>{s.host}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {spine.length > STEPS && <div className="hint inv-pad">{fmtNum(spine.length - STEPS)} more in Stories.</div>}
        </section>
      )}

      {limits.length > 0 && (
        <section className="panel" aria-labelledby="inv-limits">
          <h2 className="panel-h" id="inv-limits">
            What they cannot show
            <span className="spacer" />
            <button className="btn ghost xs" onClick={() => setView('coverage')}>
              Open Coverage
            </button>
          </h2>
          <ul className="inv-limits">
            {limits.slice(0, GAPS).map((g) => (
              <li key={g.text}>
                <span>{g.text}</span>
                {g.ask && has('evidence-requests') && (
                  <button className="btn xs" onClick={() => request(g.text)}>
                    Request it
                  </button>
                )}
              </li>
            ))}
          </ul>
          {limits.length > GAPS && <div className="hint inv-pad">{fmtNum(limits.length - GAPS)} more limit(s) are listed in Stories and Coverage.</div>}
        </section>
      )}
    </div>
  )
}
