import { useMemo } from 'react'
import type { OpenQuestion } from '../data/requests/build'
import type { StoryStep } from '../data/stories'
import { fmtNum, fmtTs } from '../util/format'
import { Cells, type Drawn, type LegendItem } from './CellGrid'
import { gridOf, hostName, kindOf, timeAxis, type CellRow } from './cells'
import type { Paint, StepId, Subject } from './contract'
import { LOOK, TONE_ORDER } from './look'
import { useAround } from './useCells'

const SEVERITY = ['info', 'low', 'medium', 'high', 'critical']
const DARK_LANES = 2

/** What the Events step says of each record: whether a rule flagged it, and how badly. */
function eventsPaint(steps: StoryStep[]): Paint {
  const critical = { tone: 'bad', label: 'critical' } as const
  const flagged = { tone: 'mark', label: 'matched a rule' } as const
  return {
    legend: [critical, flagged],
    marks: new Map(steps.flatMap((s) => (s.findings.length ? [[s.id, s.severity === 'critical' ? critical : flagged] as const] : []))),
  }
}

/** The logs a question needs and the case lacks, one line a host: where nobody was recording. */
function darkLanes(questions: OpenQuestion[], hosts: string[], from: number, to: number) {
  const mine = new Set(hosts.map(hostName))
  const by = new Map<string, { from: number; to: number }>()
  for (const q of questions) {
    if (!q.host || !mine.has(hostName(q.host)) || !q.sources.length) continue
    const [a, z] = [q.from ?? from, q.to ?? to]
    if (z < from || a > to) continue
    const was = by.get(hostName(q.host))
    by.set(hostName(q.host), was ? { from: Math.min(was.from, a), to: Math.max(was.to, z) } : { from: a, to: z })
  }
  return [...by].slice(0, DARK_LANES).map(([host, span]) => ({ name: `${host} missing logs`, ...span }))
}

/** The records of the story under investigation, and what the open step says of each. */
export function StoryGrid({
  subject,
  steps,
  rows,
  step,
  paint,
  match,
  current,
  questions,
  openRecord,
}: {
  subject: Subject
  steps: StoryStep[]
  rows: ReadonlyMap<string, CellRow>
  step: StepId
  paint: Paint | null
  /** the steps a search found; null when nothing is searched */
  match: ReadonlySet<string> | null
  current: string | null
  questions: OpenQuestion[]
  openRecord: (ref: string) => void
}) {
  const grid = useMemo(() => gridOf(steps, rows), [steps, rows])
  const around = useAround(subject.kase, grid, steps, rows)
  const { cols, lanes, unit } = grid
  const end = cols.length ? cols[cols.length - 1].t + unit : 0
  const dark = useMemo(() => (cols.length ? darkLanes(questions, subject.story?.story.hosts ?? [], cols[0].t, end) : []), [questions, subject, cols, end])
  if (!steps.length) return null
  const shown = step === 'events' ? eventsPaint(steps) : paint
  const markOf = (s: StoryStep) => [s.id, ...s.refs].map((r) => shown?.marks.get(r)).find(Boolean)
  const counted = new Map<string, number>()
  for (const s of steps) {
    const m = markOf(s)
    if (m) counted.set(m.label, (counted.get(m.label) ?? 0) + 1)
  }
  const cells = grid.cells.map((c): Drawn => {
    const marks = c.items.flatMap((s) => markOf(s) ?? []).sort((a, b) => TONE_ORDER.indexOf(a.tone) - TONE_ORDER.indexOf(b.tone))
    // the search first, then what the step says, then the worst
    const worth = (s: StoryStep) => (match?.has(s.id) ? 100 : 0) + (markOf(s) && markOf(s)!.tone === marks[0]?.tone ? 10 : 0) + SEVERITY.indexOf(s.severity ?? '')
    const items = [...c.items].sort((a, b) => worth(b) - worth(a))
    const at = items.findIndex((s) => current && (s.id === current || s.refs.includes(current)))
    const top = items[Math.max(0, at)]
    const found = !match || items.some((s) => match.has(s.id))
    return {
      lane: c.lane,
      col: c.col,
      span: c.span,
      kind: kindOf(top, rows.get(top.id)),
      look: !found ? 'dim' : match ? 'full' : marks[0] ? LOOK[marks[0].tone] : shown ? 'quiet' : 'soft',
      current: at >= 0,
      label: [fmtTs(top.ts), top.title, lanes[c.lane], marks[0]?.label, items.length > 1 && `${items.length} in this cell`].filter(Boolean).join(', '),
      // a cell of several records goes through them
      pick: () => openRecord(items[(at + 1) % items.length].id),
    }
  })
  const colAt = (t: number) => {
    let i = cols.length - 1
    while (i > 0 && cols[i].t > t) i--
    return i
  }
  const legend: LegendItem[] = match
    ? [{ look: 'full', label: 'found', n: match.size }]
    : [
        ...(shown?.legend.map((l) => ({ look: LOOK[l.tone], label: l.label, n: counted.get(l.label) ?? 0 })) ?? []),
        ...(shown
          ? shown.legend.length && counted.size && [...counted.values()].reduce((a, b) => a + b, 0) < steps.length
            ? [{ look: 'quiet', label: 'the rest of the story' }]
            : []
          : [{ look: 'soft', label: 'records of the story' }]),
      ]
  if (around?.some((l) => l.some(Boolean))) legend.push({ look: 'dots', label: 'other activity at that time' })
  if (dark.length) legend.push({ look: 'gap', label: 'logs the case lacks' })
  return (
    <Cells
      label={`${fmtNum(steps.length)} events of the story, in time order`}
      cols={cols}
      lanes={[...lanes, ...dark.map((d) => d.name)]}
      cells={cells}
      around={around}
      gaps={new Map(dark.map((d, i) => [lanes.length + i, [colAt(d.from), colAt(d.to)]]))}
      axis={timeAxis(cols, unit)}
      legend={legend}
    />
  )
}
