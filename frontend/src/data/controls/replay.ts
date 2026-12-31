/**
 * The replay: a story's steps with some controls switched on. Pure, so a switch answers at once.
 *
 * A step is `stopped` when a control switched on stops it, `unreached` when a step it could not do
 * without is, `maybe` when either is only possible, `goes-on` otherwise. It says what the records
 * would have looked like, not what the intruder would have tried next.
 */
import type { Effect, Reading, ReadStep, Verdict } from './load'

export interface Cost {
  amount: number
  per: 'once' | 'month' | 'year'
  /** a price someone quoted, or the analyst's estimate: REMN knows no price */
  basis: 'quote' | 'estimate'
  note?: string
}
/** The analyst's own verdict on a control and a step, in place of the records'. */
export interface Call {
  control: string
  /** the record keys of the step when it was decided */
  keys: string[]
  /** the step's id, for one whose records have no key */
  step: string
  title: string
  ts: number
  effect: Effect
  reason: string
  at: number
}
export interface Plan {
  /** the controls switched on */
  on: string[]
  /** in place from (UTC ms), by control; for the fix of a vulnerability, when it was available */
  since: Record<string, number>
  cost: Record<string, Cost>
  currency: string
  calls: Call[]
  /** whether the report prints it */
  printed: boolean
}
export const emptyPlan = (): Plan => ({ on: [], since: {}, cost: {}, currency: 'EUR', calls: [], printed: false })

/** What of the replay is kept with the case: the plan, and the reading it was made on for the report. */
export interface KeptReplay {
  plan: Plan
  reading: Reading
  title: string
  readAt: number
}

export type StepState = 'stopped' | 'unreached' | 'maybe' | 'goes-on'
export interface Outcome {
  state: StepState
  /** the controls that act on it, the ones that stop it first */
  by: string[]
  /** the earlier step it falls with */
  from?: string
}
export interface Tally {
  attack: number
  stopped: number
  unreached: number
  maybe: number
  goesOn: number
  /** the first step a control stops */
  first: ReadStep | null
}

const callFits = (c: Call, control: string, step: ReadStep) => c.control === control && (c.keys.length ? c.keys.some((k) => step.keys.includes(k)) : c.step === step.id)

export function callOn(plan: Plan, control: string, step: ReadStep): Call | undefined {
  return plan.calls.find((c) => callFits(c, control, step))
}

/** A verdict as it stands: the analyst's when there is one, dated by when the control was in place. */
export function standing(v: Verdict, step: ReadStep, plan: Plan): Verdict & { call?: Call } {
  const call = callOn(plan, v.control, step)
  if (call) return { ...v, effect: call.effect, why: 'analyst', args: { reason: call.reason }, call }
  const since = plan.since[v.control]
  if (since != null && since > step.ts) return { ...v, effect: 'no', why: v.dated ? 'patch-late' : 'not-yet', args: { ...v.args, since } }
  if (v.dated && since != null) return { ...v, effect: 'stops', why: 'patch-dated', args: { ...v.args, since } }
  return v
}

/** The verdicts by step, each as it stands. */
export function standingByStep(reading: Reading, plan: Plan): Map<string, (Verdict & { call?: Call })[]> {
  const steps = new Map(reading.steps.map((s) => [s.id, s]))
  const out = new Map<string, (Verdict & { call?: Call })[]>()
  for (const v of reading.verdicts) {
    const step = steps.get(v.step)
    if (step) out.set(v.step, [...(out.get(v.step) ?? []), standing(v, step, plan)])
  }
  return out
}

const LEVEL: Record<StepState, number> = { stopped: 2, unreached: 2, maybe: 1, 'goes-on': 0 }

/** Every step of the story with these controls on. The reading holds its steps in time order. */
export function replay(reading: Reading, plan: Plan, on: readonly string[] = plan.on, verdicts = standingByStep(reading, plan)): Map<string, Outcome> {
  const active = new Set(on)
  const needs = new Map<string, Reading['needs']>()
  for (const n of reading.needs) needs.set(n.to, [...(needs.get(n.to) ?? []), n])
  const out = new Map<string, Outcome>()
  for (const step of reading.steps) {
    const mine = (verdicts.get(step.id) ?? []).filter((v) => active.has(v.control))
    const stops = mine.filter((v) => v.effect === 'stops').map((v) => v.control)
    if (stops.length) {
      out.set(step.id, { state: 'stopped', by: stops })
      continue
    }
    // how surely an earlier step takes this one with it: a tie by time or place alone says "may"
    const fall = (n: Reading['needs'][number]) => Math.min(LEVEL[out.get(n.from)?.state ?? 'goes-on'], n.sure ? 2 : 1)
    const all = needs.get(step.id) ?? []
    const must = all.filter((n) => n.all)
    const ways = all.filter((n) => !n.all)
    let level = 0
    let from: string | undefined
    for (const n of must)
      if (fall(n) > level) {
        level = fall(n)
        from = n.from
      }
    // of several ways to it, all have to fall
    const least = ways.length ? ways.reduce((a, b) => (fall(b) < fall(a) ? b : a)) : null
    if (least && fall(least) > level) {
      level = fall(least)
      from = least.from
    }
    const may = mine.filter((v) => v.effect === 'may').map((v) => v.control)
    if (level === 2) out.set(step.id, { state: 'unreached', by: out.get(from!)!.by, from })
    else if (may.length) out.set(step.id, { state: 'maybe', by: may })
    else if (level === 1) out.set(step.id, { state: 'maybe', by: out.get(from!)!.by, from })
    else out.set(step.id, { state: 'goes-on', by: [] })
  }
  return out
}

/** The steps the replay counts: what the intruder did and was not refused at the time. */
export const counted = (reading: Reading): ReadStep[] => reading.steps.filter((s) => s.attack && !s.failed)

export function tally(reading: Reading, out: Map<string, Outcome>): Tally {
  const t: Tally = { attack: 0, stopped: 0, unreached: 0, maybe: 0, goesOn: 0, first: null }
  for (const s of counted(reading)) {
    const state = out.get(s.id)?.state ?? 'goes-on'
    t.attack++
    if (state === 'stopped') {
      t.stopped++
      t.first ??= s
    } else if (state === 'unreached') t.unreached++
    else if (state === 'maybe') t.maybe++
    else t.goesOn++
  }
  return t
}

export interface Ranked {
  control: string
  /** what it does on its own */
  alone: Tally
  /** what it adds to those before it in the list */
  adds: { sure: number; maybe: number }
}

/**
 * These controls, the one that ends the most steps first, each with what it adds to those before it:
 * a control that only stops what another already stopped adds nothing.
 */
export function rank(reading: Reading, plan: Plan, among: readonly string[]): Ranked[] {
  const verdicts = standingByStep(reading, plan)
  const run = (on: string[]) => {
    const t = tally(reading, replay(reading, plan, on, verdicts))
    return { t, sure: t.stopped + t.unreached, touched: t.stopped + t.unreached + t.maybe }
  }
  const alone = new Map(among.map((c) => [c, run([c])]))
  const left = [...among]
  const out: Ranked[] = []
  const chosen: string[] = []
  let now = run([])
  while (left.length) {
    let best = { at: 0, got: run([...chosen, left[0]]) }
    for (let i = 1; i < left.length; i++) {
      const got = run([...chosen, left[i]])
      const by = got.sure - best.got.sure || got.touched - best.got.touched || alone.get(left[i])!.sure - alone.get(left[best.at])!.sure
      if (by > 0) best = { at: i, got }
    }
    const [control] = left.splice(best.at, 1)
    chosen.push(control)
    out.push({ control, alone: alone.get(control)!.t, adds: { sure: best.got.sure - now.sure, maybe: best.got.t.maybe - now.t.maybe } })
    now = best.got
  }
  return out
}

/** The fewest controls found that end every step any control surely ends: each adds at least one. */
export function shortest(reading: Reading, plan: Plan): string[] {
  return rank(
    reading,
    plan,
    reading.controls.map((c) => c.id),
  )
    .filter((r) => r.adds.sure > 0)
    .map((r) => r.control)
}

export interface Bill {
  once: number
  year: number
  /** every price in it is a quote */
  quoted: boolean
  /** the controls switched on without a price */
  unpriced: string[]
  priced: number
}

/** What the controls switched on cost, from the prices the analyst entered. */
export function bill(plan: Plan): Bill {
  const out: Bill = { once: 0, year: 0, quoted: true, unpriced: [], priced: 0 }
  for (const id of plan.on) {
    const c = plan.cost[id]
    if (!c) {
      out.unpriced.push(id)
      continue
    }
    out.priced++
    if (c.basis !== 'quote') out.quoted = false
    if (c.per === 'once') out.once += c.amount
    else out.year += c.per === 'month' ? 12 * c.amount : c.amount
  }
  return out
}
