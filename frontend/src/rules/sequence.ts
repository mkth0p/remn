/**
 * Rules that match several steps, in order or not, within a time window (`sequence:` in a rule).
 * The matching is the one of backend/services/store/sequences.py, line for line, so that both
 * engines give the same findings; that file says how a sequence is matched.
 */
import type { FindingStep } from '../db/schema'
import type { Row } from './filter'

type Cond = Record<string, unknown>

export interface SequenceStep {
  name: string
  where: Cond
  exclude?: Cond
  /** the fields holding the values of the sequence's `by`, when this step names them otherwise */
  by?: string[]
  /** `a=b`: field a of the step before equals field b of this one (`a` alone: the same field) */
  link?: string[]
  /** rows (or different values of `distinct`) the step needs within `window` (default: the sequence's `within`) */
  count?: number
  distinct?: string
  window?: string
  /** the longest time since the step before */
  within?: string
}

export interface Sequence {
  by?: string[]
  within: string
  /** false: the steps may come in any order, and `min_steps` of them are enough */
  ordered?: boolean
  min_steps?: number
  steps: SequenceStep[]
}

interface SequenceRule {
  where?: Cond
  sequence?: Sequence
}

type Duration = (s: string | number | undefined) => number | null

const NOT_WITH = ['group_by', 'threshold', 'window', 'distinct', 'any_in_group', 'then', 'then_flags', 'time', 'collapse_after']
const STEP_KEYS = new Set(['name', 'where', 'exclude', 'by', 'link', 'count', 'distinct', 'window', 'within'])
const SEQUENCE_KEYS = new Set(['by', 'within', 'ordered', 'min_steps', 'steps'])

const isMap = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)

export function stepsOf(rule: SequenceRule): SequenceStep[] {
  const steps = rule.sequence?.steps
  return Array.isArray(steps) ? steps.filter(isMap) : []
}

/** The rows of a step: its own condition and the rule's, which holds for every step. */
export function stepWhere(rule: SequenceRule, step: SequenceStep): Cond {
  return rule.where ? { all_of: [rule.where, step.where ?? {}] } : (step.where ?? {})
}

/** The condition a row meets to be read by the rule: its where, or that of any step of a sequence. */
export function ruleScope(rule: SequenceRule): Cond | undefined {
  if (!rule.sequence) return rule.where
  const anyStep = { any_of: stepsOf(rule).map((s) => s.where ?? {}) }
  return rule.where ? { all_of: [rule.where, anyStep] } : anyStep
}

/** How many of its steps a sequence needs. */
export function stepsNeeded(rule: SequenceRule): number {
  const seq = rule.sequence!
  return seq.ordered === false && seq.min_steps ? seq.min_steps : stepsOf(rule).length
}

/** Why neither engine would run the sequence as written, or null (sequences.problem on the server). */
export function sequenceProblem(rule: SequenceRule, parseDuration: Duration): string | null {
  const seq: unknown = rule.sequence
  if (!isMap(seq)) return 'sequence must be a mapping with steps and within'
  const whole = (v: unknown, least: number) => typeof v === 'number' && Number.isInteger(v) && v >= least
  const texts = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string' && x.trim())
  const duration = (v: unknown) => !!parseDuration(v as string)
  const set = (v: unknown) => !!v && !(Array.isArray(v) && !v.length) && !(isMap(v) && !Object.keys(v).length)
  const clash = NOT_WITH.filter((k) => set((rule as Record<string, unknown>)[k]))
  if (clash.length) return `sequence cannot be combined with ${clash.join(', ')}`
  const unknown = Object.keys(seq)
    .filter((k) => !SEQUENCE_KEYS.has(k))
    .sort()
  if (unknown.length) return `unknown key in sequence: ${unknown.join(', ')}`
  if (!duration(seq.within)) return 'sequence needs within: the time from its first step to its last'
  const steps = seq.steps
  if (!Array.isArray(steps) || steps.length < 2 || !steps.every(isMap)) return 'sequence needs at least two steps'
  const by = seq.by ?? []
  if (!texts(by)) return 'by must be a list of fields'
  const ordered = seq.ordered !== false
  if (seq.min_steps != null && (ordered || !whole(seq.min_steps, 2) || (seq.min_steps as number) > steps.length)) return 'min_steps is for ordered: false, from 2 to the number of steps'
  if (!ordered && !by.length) return 'ordered: false needs by'
  const names = new Set<string>()
  for (let n = 1; n <= steps.length; n++) {
    const s = steps[n - 1] as Record<string, unknown>
    const extra = Object.keys(s)
      .filter((k) => !STEP_KEYS.has(k))
      .sort()
    if (extra.length) return `unknown key in step ${n}: ${extra.join(', ')}`
    if (typeof s.name !== 'string' || !s.name.trim() || names.has(s.name)) return `step ${n} needs a name of its own`
    names.add(s.name)
    if (!isMap(s.where) || !Object.keys(s.where).length) return `step ${n} needs a where`
    if (s.by != null && (!texts(s.by) || s.by.length !== by.length)) return `step ${n}: by names one field for each field of the sequence's by`
    if (s.link != null) {
      if (!texts(s.link) || !s.link.length) return `step ${n}: link must be a list of fields`
      if (n === 1 || !ordered) return `step ${n}: link is for the steps after the first of an ordered sequence`
    } else if (n > 1 && !by.length) return `step ${n} needs a link, as the sequence has no by`
    if (s.count != null && !whole(s.count, 1)) return `step ${n}: count must be a whole number`
    if ((s.distinct || s.window) && !s.count) return `step ${n}: distinct and window need a count`
    if (s.window != null && !duration(s.window)) return `step ${n}: invalid window`
    if (s.within != null && (n === 1 || !ordered || !duration(s.within))) return `step ${n}: within is the longest time since the step before it`
  }
  return null
}

/** A step's links: the field of the step before it, and its own. */
export function linkPairs(step: SequenceStep | undefined): [string, string][] {
  return (step?.link ?? []).map((text) => {
    const at = text.indexOf('=')
    const a = (at < 0 ? text : text.slice(0, at)).trim()
    return [a, (at < 0 ? '' : text.slice(at + 1)).trim() || a]
  })
}

/** The fields a sequence reads besides its conditions. */
export function sequenceFields(rule: SequenceRule): string[] {
  return [...(rule.sequence?.by ?? []), ...stepsOf(rule).flatMap((s) => [...(s.by ?? []), ...linkPairs(s).flat(), ...(s.distinct ? [s.distinct] : [])])]
}

/** A row as one step reads it. */
export interface StepRow {
  row: Row
  id: number
  ts: number
  step: number
  /** what links it to the step before it, and what the step after it is linked to */
  into: string | null
  out: string | null
  /** what a distinct count counts */
  value: string | null
}

interface StepEvent {
  step: number
  start: number
  end: number
  rows: StepRow[]
}

interface Chain {
  event: StepEvent
  before: Chain | null
  start: number
}

export interface SequenceMatch {
  start: number
  end: number
  steps: Map<number, StepRow>[]
}

function events(rows: StepRow[], steps: SequenceStep[], windows: number[]): StepEvent[] {
  const out: StepEvent[] = []
  const held = new Map<string, StepRow[]>()
  for (const r of rows) {
    const s = steps[r.step]
    const n = s.count ?? 1
    if (n <= 1) {
      out.push({ step: r.step, start: r.ts, end: r.ts, rows: [r] })
      continue
    }
    if (s.distinct && !r.value) continue
    const key = `${r.step} ${r.into ?? ''}`
    let win = held.get(key) ?? []
    // a value seen again counts at its latest row
    if (s.distinct) win = win.filter((x) => x.value !== r.value)
    win.push(r)
    while (r.ts - win[0].ts > windows[r.step] || win.length > n) win.shift()
    held.set(key, win)
    if (win.length === n) out.push({ step: r.step, start: win[0].ts, end: r.ts, rows: [...win] })
  }
  return out
}

function holds(chain: Chain | null, rows: StepRow[]): boolean {
  const ids = new Set(rows.map((r) => r.id))
  for (let c = chain; c; c = c.before) if (c.event.rows.some((r) => ids.has(r.id))) return true
  return false
}

function* inOrder(all: StepEvent[], steps: SequenceStep[], within: number, gaps: (number | null)[]): Generator<StepEvent[]> {
  const last = steps.length - 1
  const chains = steps.map(() => new Map<string, Chain[]>())
  for (const e of all) {
    let before: Chain | null = null
    let start = e.start
    if (e.step) {
      const list = chains[e.step - 1].get(steps[e.step].link ? (e.rows[0].into ?? '') : '') ?? []
      const gap = gaps[e.step]
      for (let i = list.length - 1; i >= 0; i--) {
        const c = list[i]
        if (c.event.end > e.start) continue
        if (e.end - c.start > within || (gap != null && e.start - c.event.end > gap)) break
        if (!holds(c, e.rows)) {
          before = c
          break
        }
      }
      if (!before) continue
      start = before.start
    }
    const chain: Chain = { event: e, before, start }
    if (e.step === last) {
      const found: StepEvent[] = []
      for (let c: Chain | null = chain; c; c = c.before) found.push(c.event)
      yield found.reverse()
      continue
    }
    if (e.end - e.start > within) continue
    let key = ''
    if (steps[e.step + 1].link) {
      key = e.rows[e.rows.length - 1].out ?? ''
      if (!key) continue
    }
    const list = chains[e.step].get(key)
    if (list) list.push(chain)
    else chains[e.step].set(key, [chain])
  }
}

function* anyOrder(all: StepEvent[], steps: SequenceStep[], within: number, need: number): Generator<StepEvent[]> {
  const latest: (StepEvent | undefined)[] = steps.map(() => undefined)
  for (const e of all) {
    latest[e.step] = e
    const near = latest.filter((x): x is StepEvent => !!x && e.end - x.start <= within)
    if (near.includes(e) && near.length >= need) yield near
  }
}

/** The findings of one group (rows in the order of time, step and id): its matches, those no further apart than `within` taken together. */
export function sequenceMatches(rule: SequenceRule, rows: StepRow[], parseDuration: Duration): SequenceMatch[] {
  const seq = rule.sequence!
  const steps = stepsOf(rule)
  const within = parseDuration(seq.within) ?? 0
  const ordered = seq.ordered !== false
  if (!ordered) {
    // a row stands for one step only: the first it meets
    const seen = new Set<number>()
    rows = rows.filter((r) => !seen.has(r.id) && !!seen.add(r.id))
  }
  const all = events(
    rows,
    steps,
    steps.map((s) => parseDuration(s.window) || within),
  )
  const found = ordered
    ? inOrder(
        all,
        steps,
        within,
        steps.map((s) => parseDuration(s.within)),
      )
    : anyOrder(all, steps, within, stepsNeeded(rule))
  const out: SequenceMatch[] = []
  for (const es of found) {
    const start = es.reduce((n, e) => Math.min(n, e.start), Infinity)
    const end = es.reduce((n, e) => Math.max(n, e.end), -Infinity)
    let m = out[out.length - 1]
    if (!m || start - m.end > within) out.push((m = { start, end, steps: steps.map(() => new Map<number, StepRow>()) }))
    m.start = Math.min(m.start, start)
    m.end = Math.max(m.end, end)
    for (const e of es) for (const r of e.rows) m.steps[e.step].set(r.id, r)
  }
  return out
}

/** Each step of a finding with the rows that met it: `refs` holds them step after step. */
export function stepRefs(f: { refs: number[]; steps?: FindingStep[] }): (FindingStep & { refs: number[] })[] {
  let at = 0
  return (f.steps ?? []).map((s) => ({ ...s, refs: f.refs.slice(at, (at += s.rows)) }))
}
