import { useMemo } from 'react'
import { PHASES } from '../data/stories'
import { STORY_VERDICT_LABEL, dismissed, type StoryView } from '../data/storyDecisions'
import { fmtNum, fmtTs } from '../util/format'
import { Cells, type Drawn } from './CellGrid'
import { columns, hostName, kindOf, sameSchedule, type CellRow } from './cells'
import type { Subject } from './contract'
import { Guide, type Act } from './Guide'
import { compared, recommend, telling } from './recommend'

const MIN = 60_000
const nameOf = (v: StoryView) => `${v.story.title.replace(/@.*/, '')}${v.part === 'split' ? ' (second part)' : ''}`
const timesOf = (v: StoryView, rows: ReadonlyMap<string, CellRow>) => {
  const steps = telling(v)
  return { id: v.story.id, marks: steps.map((s) => ({ at: s.ts - v.story.start, kind: kindOf(s, rows.get(s.id)) })) }
}

/** Every story over the others, by the time since its first record. */
export function StoriesGrid({ subject, rows, onChoose }: { subject: Subject; rows: ReadonlyMap<string, CellRow>; onChoose: (id: string) => void }) {
  const views = useMemo(() => compared(subject), [subject])
  const times = useMemo(() => views.map((v) => timesOf(v, rows)), [views, rows])
  const { unit, cols, colOf } = useMemo(() => columns(times.flatMap((t) => t.marks.map((m) => m.at))), [times])
  const on = subject.story?.story.id
  if (!views.length) return null
  const cells: Drawn[] = times.flatMap((t, lane) => {
    const byCol = new Map(t.marks.map((m) => [colOf(m.at), m.kind]))
    return [...byCol].map(([col, kind]) => ({
      lane,
      col,
      span: 1,
      kind,
      look: t.id === on ? 'full' : 'soft',
      label: `${views[lane].story.title}, ${offset(cols[col].t, unit)}`,
      pick: () => onChoose(t.id),
    }))
  })
  const axis = cols.flatMap((c, i) => (!c.gap && i % 12 === 0 && cols.length - i > 3 ? [{ at: i, text: offset(c.t, unit) }] : []))
  return (
    <Cells
      label="Stories from their first record on"
      cols={cols}
      lanes={views.map((v) => (
        <button key={v.story.id} className={v.story.id === on ? 'on' : undefined} onClick={() => onChoose(v.story.id)}>
          {nameOf(v)}
        </button>
      ))}
      cells={cells}
      axis={axis}
      legend={[
        { look: 'full', label: 'the story open' },
        { look: 'soft', label: 'the others, each from its first record' },
      ]}
      rowHeight={30}
    />
  )
}
function offset(ms: number, unit: number): string {
  if (!ms) return 'first record'
  const m = ms / MIN
  return unit >= 86_400_000 || m >= 2880 ? `+${Math.round(m / 1440)} d` : m >= 180 ? `+${Math.round(m / 60)} h` : `+${Math.round(m)} min`
}

/** The first step: the stories of the case, what each did, and the one to open. */
export function StoryStep({
  subject,
  rows,
  ready,
  onChoose,
  goOn,
  onWhole,
}: {
  subject: Subject
  rows: ReadonlyMap<string, CellRow>
  ready: boolean
  onChoose: (id: string) => void
  goOn: Act
  /** work on the whole case instead of one story */
  onWhole: () => void
}) {
  const { stories, story, result } = subject
  const views = useMemo(() => compared(subject), [subject])
  const first = useMemo(() => recommend(stories), [stories])
  const same = useMemo(() => sameSchedule(views.map((v) => timesOf(v, rows))), [views, rows])
  const names = (ids: string[]) => ids.flatMap((id) => views.filter((v) => v.story.id === id).map(nameOf))
  const phases = PHASES.filter((p) => views.some((v) => v.story.phases.some((x) => x.phase === p.id && x.findings)))
  const other = first && first.view.story.id !== story?.story.id ? first : null
  const records = Number(result?.stats.events ?? 0) + Number(result?.stats.mails ?? 0)
  if (!stories.length)
    return ready ? (
      <p className="inv-quiet">No story yet: the findings of this case do not add up to one. The steps can still be used on the whole case.</p>
    ) : (
      <p className="inv-quiet">Reading the stories…</p>
    )
  return (
    <>
      <div className="inv-stories">
        <div className="inv-tr inv-th">
          <span>Story</span>
          <span>Records</span>
          <span>Hosts</span>
          <span>First record</span>
          <span>State</span>
        </div>
        {stories.map((v) => {
          const s = v.story
          const verdict = v.call?.verdict ?? 'open'
          return (
            <button
              key={s.id}
              className={`inv-tr${s.id === story?.story.id ? ' on' : ''}`}
              aria-current={s.id === story?.story.id ? 'true' : undefined}
              onClick={() => onChoose(s.id)}
              title={s.headline}
            >
              <b>{`${s.title}${v.part === 'split' ? ' (second part)' : ''}`}</b>
              <span className="wide">{fmtNum(s.records)}</span>
              <span className="wide">{s.hosts.map(hostName).join(', ') || 'none'}</span>
              <span className="full">
                {fmtTs(s.start)} <span className="dim">{s.headline}</span>
              </span>
              <span className={verdict === 'confirmed' ? 'hot' : dismissed(verdict) ? 'dim' : 'amb'}>
                {s.severity}, {STORY_VERDICT_LABEL[verdict]}
              </span>
            </button>
          )
        })}
      </div>
      {phases.length > 0 && (
        <div className="inv-matrix" style={{ gridTemplateColumns: `minmax(0, 2.2fr) repeat(${views.length}, minmax(0, 1fr))` }} role="table" aria-label="What was found in each story">
          <div role="row">
            <span role="columnheader" className="dim">
              Findings by phase
            </span>
            {views.map((v) => (
              <span key={v.story.id} role="columnheader" className={v.story.id === story?.story.id ? '' : 'dim'}>
                {nameOf(v)}
              </span>
            ))}
          </div>
          {phases.map((p) => (
            <div role="row" key={p.id}>
              <span role="rowheader">{p.label}</span>
              {views.map((v) => {
                const n = v.story.phases.find((x) => x.phase === p.id)?.findings ?? 0
                return (
                  <span key={v.story.id} role="cell">
                    <i className={n ? 'yes' : undefined} /> {n ? fmtNum(n) : ''}
                  </span>
                )
              })}
            </div>
          ))}
        </div>
      )}
      {same && (
        <p className="inv-note">
          <b>{names(same.ids).join(', ')} follow the same schedule.</b> {fmtNum(same.shared)} of their records do the same thing in the same minute after the first one. Treat them as one attack until
          something says otherwise.
        </p>
      )}
      <Guide
        tag={story && !other ? 'Next' : 'Recommended'}
        head={other ? `Open the story of ${nameOf(other.view)}` : story ? `Go through the story of ${nameOf(story)}` : 'Choose a story'}
        why={other ? other.why : (first?.why ?? 'None of the stories is open any more.')}
        acts={[
          ...(other ? [{ name: 'Open this story', main: true, run: () => onChoose(other.view.story.id) }] : []),
          ...(story ? [other ? { ...goOn, main: false, name: `Keep ${nameOf(story)}` } : goOn] : []),
          ...(story ? [{ name: 'Whole case', run: onWhole, title: 'Use the steps on all the records of the case' }] : []),
        ]}
        did={[
          records > 0 && `${fmtNum(records)} records read into ${fmtNum(stories.length)} ${stories.length === 1 ? 'story' : 'stories'}`,
          views.length > 1 && 'The stories set side by side, each from its first record',
          same && `${fmtNum(same.ids.length)} of them found to follow the same schedule`,
        ]}
      />
    </>
  )
}
