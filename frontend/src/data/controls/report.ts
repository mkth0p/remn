/**
 * The replay in the report: the controls switched on, what each adds and costs, and the attack step
 * by step with them. The HTML and the Word writers print the same blocks.
 */
import { getDb } from '../../db/schema'
import { PANEL_STATE_KEY } from '../../investigation/panelState'
import type { Block } from '../exposure/report'
import { storiesStaleness, type StoryInputs } from '../stories'
import { bill, counted, rank, replay, standingByStep, tally, type Cost, type KeptReplay } from './replay'
import { controlName, whyText, type ControlWords } from './words'

export interface PrintedReplay {
  kept: KeptReplay
  stale: boolean
}
interface Fmt {
  ts: (ms: number | null | undefined) => string
  num: (n: number | null | undefined) => string
}
/** the steps the report lists: past it, the ones that go on, which matter least to a list of fixes, are counted only */
const MAX_ROWS = 60

/** The replays the analyst left in the report, in the order of their attacks. */
export async function loadPrintedReplays(caseId: number, now: StoryInputs): Promise<PrintedReplay[]> {
  const row = (await getDb().kv.get(PANEL_STATE_KEY('control-replay', caseId)))?.value as { entries?: { value: KeptReplay; inputs: StoryInputs }[] } | undefined
  return (row?.entries ?? [])
    .filter((e) => e.value?.plan?.printed && e.value.plan.on.length && e.value.reading)
    .map((e) => ({ kept: e.value, stale: storiesStaleness({ inputs: e.inputs } as never, now).length > 0 }))
    .sort((a, b) => (a.kept.reading.steps[0]?.ts ?? 0) - (b.kept.reading.steps[0]?.ts ?? 0))
}

export const priceText = (c: Cost, currency: string, w: ControlWords, num: Fmt['num']): string => `${num(c.amount)} ${currency} ${w.per[c.per]} (${w.basis[c.basis]}${c.note ? `, ${c.note}` : ''})`

export function replayBlocks({ kept, stale }: PrintedReplay, w: ControlWords, f: Fmt): Block[] {
  const { plan, reading, title } = kept
  const verdicts = standingByStep(reading, plan)
  const out = replay(reading, plan, plan.on, verdicts)
  const t = tally(reading, out)
  const cost = bill(plan)
  const money = (n: number) => (n ? `${f.num(n)} ${plan.currency}` : null)
  const steps = counted(reading)
  const byId = new Map(reading.steps.map((s) => [s.id, s]))
  const shown =
    steps.length > MAX_ROWS
      ? [...steps.filter((s) => out.get(s.id)!.state !== 'goes-on'), ...steps.filter((s) => out.get(s.id)!.state === 'goes-on')].slice(0, MAX_ROWS).sort((a, b) => a.ts - b.ts)
      : steps
  const why = (id: string): string => {
    const o = out.get(id)!
    const v = o.from ? undefined : (verdicts.get(id) ?? []).find((x) => x.control === o.by[0])
    if (v) return `${controlName(w, v.control).name}. ${whyText(w, v, f.ts)}`
    if (!o.from) return ''
    const tie = reading.needs.find((n) => n.to === id && n.from === o.from)
    return `${byId.get(o.from)?.title ?? ''} (${f.ts(byId.get(o.from)?.ts)})${tie ? `: ${w.need[tie.kind]}` : ''}`
  }
  return [
    { h: w.report.story(title) },
    ...(stale ? [{ warn: w.report.stale }] : []),
    { p: w.report.result({ attack: f.num(t.attack), stopped: f.num(t.stopped), unreached: f.num(t.unreached), maybe: f.num(t.maybe), goesOn: f.num(t.goesOn) }) },
    {
      head: w.report.head,
      rows: rank(reading, plan, plan.on).map((r) => {
        const { name, set } = controlName(w, r.control)
        const c = plan.cost[r.control]
        return [name, set, w.report.adds(r.adds.sure, r.adds.maybe), c ? priceText(c, plan.currency, w, f.num) : w.report.noPrice]
      }),
    },
    ...(cost.priced ? [{ p: `${w.report.total(money(cost.once), money(cost.year) ?? (cost.once ? null : `0 ${plan.currency}`))} ${cost.quoted ? w.report.quoted : w.report.estimated}` }] : []),
    ...(cost.priced && cost.unpriced.length ? [{ note: w.report.unpriced(cost.unpriced.length) }] : []),
    { h: w.report.steps },
    { head: w.report.stepHead, rows: shown.map((s) => [f.ts(s.ts), `${s.title}${s.host ? ` (${s.host})` : ''}`, w.state[out.get(s.id)!.state], why(s.id)]) },
    ...(steps.length > shown.length ? [{ note: w.report.more(steps.length - shown.length) }] : []),
  ]
}

/** The whole section: its introduction once, each attack replayed, and what the replay does not say. */
export function replaysBlocks(all: PrintedReplay[], w: ControlWords, f: Fmt): Block[] {
  return [{ p: w.report.intro }, ...all.flatMap((r) => replayBlocks(r, w, f)), { h: w.report.limitsHead }, { list: w.report.limits }]
}
