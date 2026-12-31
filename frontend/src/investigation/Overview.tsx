import { IconChevron } from '../components/Icons'
import type { GapStatement } from '../data/evidenceGaps'
import { runEnabledRules } from '../data/findingsState'
import { spineSteps } from '../data/storyFlow'
import { PHASE_LABEL, storyCoverageWarnings, storyOwnGaps } from '../data/stories'
import { useStore, type View } from '../state/store'
import { fmtNum, fmtTs } from '../util/format'
import type { Handoff, PanelId, Subject } from './contract'
import type { Step } from './next'
import { PANEL_TEXT } from './registry'

const RANK = { 1: 'needed', 2: 'to decide', 3: 'would add' } as const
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
      <section aria-labelledby="inv-next" className="inv-todo">
        <h2 id="inv-next">Next</h2>
        {steps.length ? (
          <ol className="inv-next">
            {steps.map((s, i) => (
              <li key={i}>
                <button onClick={() => follow(s)}>
                  <span className="inv-next-text">
                    <b>{s.text}</b>
                    {s.why && <span>{s.why}</span>}
                  </span>
                  <span className="inv-next-at">
                    <span className={`inv-rank r${s.rank}`}>{RANK[s.rank]}</span>
                    {where(s)}
                    <IconChevron />
                  </span>
                </button>
              </li>
            ))}
          </ol>
        ) : (
          <p className="inv-quiet">{reading ? 'Reading where each part stands…' : 'Nothing is waiting on this story.'}</p>
        )}
      </section>

      {limits.length > 0 && (
        <section aria-labelledby="inv-limits" className="inv-unseen">
          <h2 id="inv-limits">
            What the records cannot show
            <button className="btn ghost xs" onClick={() => setView('coverage')}>
              Open Coverage
            </button>
          </h2>
          <ul className="inv-limits">
            {limits.slice(0, GAPS).map((g) => (
              <li key={g.text}>
                <span>{g.text}</span>
                {g.ask && has('evidence-requests') && (
                  <button className="btn link small" onClick={() => request(g.text)}>
                    Request it
                  </button>
                )}
              </li>
            ))}
          </ul>
          {limits.length > GAPS && <p className="hint">{fmtNum(limits.length - GAPS)} more limit(s) are listed in Stories and Coverage.</p>}
        </section>
      )}

      {story && spine.length > 0 && (
        <section aria-labelledby="inv-story" className="inv-main-steps">
          <h2 id="inv-story">
            Main steps
            <button className="btn ghost xs" onClick={toStories}>
              Open in Stories
            </button>
          </h2>
          <ol className="inv-steps">
            {spine.slice(0, STEPS).map((s) => (
              <li key={s.id}>
                <button onClick={() => openRecord(s.id)}>
                  <span className="mono">{fmtTs(s.ts)}</span>
                  <i className={`sev-${s.severity ?? 'info'}`} title={s.severity ? `${s.severity} severity` : 'no finding'} />
                  <span className="inv-step-t">{s.title}</span>
                  <span className="inv-step-w">{[s.host ?? (s.source === 'mails' ? 'mail' : s.origin), s.phase && PHASE_LABEL[s.phase]].filter(Boolean).join(' · ')}</span>
                </button>
              </li>
            ))}
          </ol>
          {spine.length > STEPS && <p className="hint">{fmtNum(spine.length - STEPS)} more in Stories.</p>}
        </section>
      )}
    </div>
  )
}
