/**
 * From what a case cannot answer to what would have to be collected: the coverage map's gaps, the
 * questions the investigator left open and those other panels send, as one list of items by host and
 * kind of evidence, over the periods the case does not hold. Nothing is asked twice: what the case
 * has, and what a script already looked for, is left out.
 */
import { hostKey, spansOf, wantsOf, onlyOf, type AspectState, type CollectItem, type CoverageMap, type Held, type Period } from '../coverage/analyse'
import { ASPECT, SOURCE } from '../coverage/registry'
import { latestSettings, settledBy, type Answer, type Span } from './answers'

export type ScriptKind = 'windows' | 'm365'

/** What collect-windows.ps1 and collect-m365.ps1 know how to read. */
export const WINDOWS_ITEMS = [
  'settings',
  'security',
  'system',
  'sysmon',
  'powershell',
  'task-scheduler',
  'rdp',
  'defender',
  'dns-client',
  'web',
  'prefetch',
  'amcache',
  'shimcache',
  'bam',
  'srum',
  'ps-history',
  'processes',
  'connections',
  'services',
  'tasks',
  'registry',
  'mft',
]
export const M365_ITEMS = ['entra-signin', 'entra-audit', 'ual-entra', 'ual-exchange', 'ual-files', 'message-trace']

/** A question the case leaves open, whoever asks it: the investigator's, or another panel's. */
export interface OpenQuestion {
  id: string
  ask: string
  scope: 'host' | 'tenant'
  host: string | null
  /** coverage source ids, best first */
  sources: string[]
  aspect?: string
  from: number | null
  to: number | null
  operations?: string[]
  /** whether one of the sources is there without the records that would answer */
  notRecorded?: boolean
}

export interface RequestItem {
  /** as the case names it; null for the tenant */
  host: string | null
  source: string
  spans: Span[]
  only?: string
  weight: CollectItem['weight']
  /** the coverage questions it helps answer */
  aspects: string[]
  /** the open questions it helps answer */
  questions: { id: string; ask: string }[]
}
/** Why an item cannot be taken by a script. */
export type ByHandWhy = 'other' | 'locked' | 'address' | 'name'
export interface ByHand extends RequestItem {
  why: ByHandWhy
}
export interface Plan {
  items: RequestItem[]
  byHand: ByHand[]
  /** hosts the case knows by their web server logs alone: the script is for Windows and they may not be */
  webOnly: Set<string>
}

const DAY = 86_400_000
/** an attacker is often there before the first finding: how far a period taken from the findings is widened */
export const BEFORE_FINDINGS_MS = 7 * DAY
const AFTER_FINDINGS_MS = 7 * DAY
const RANK = { high: 0, medium: 1, low: 2 }
/** what a computer name may be to stand in a script: names come from the evidence, which an attacker writes */
const SAFE_HOST = /^[A-Za-z0-9_-]{1,63}$/
export const safeHost = (host: string): boolean => SAFE_HOST.test(host.split('.')[0]) && !isAddress(host)
const isAddress = (host: string) => /^[0-9.]+$/.test(host) || (host.includes(':') && /^[0-9a-f:.%]+$/i.test(host))

/** Joins periods that touch, in order. */
export function joined(spans: Span[]): Span[] {
  const low = (v: number | null) => v ?? -Infinity
  const high = (v: number | null) => v ?? Infinity
  const out: Span[] = []
  for (const [a, z] of [...spans].sort((x, y) => low(x[0]) - low(y[0]))) {
    const last = out[out.length - 1]
    if (last && low(a) <= high(last[1])) last[1] = high(z) > high(last[1]) ? z : last[1]
    else out.push([a, z])
  }
  return out
}

/** The period to collect: the analyst's as it was set, one taken from the findings a week wider on each side. */
export function collectPeriod(period: Period | null): { from: number; to: number } | null {
  if (!period) return null
  return period.by === 'analyst' ? { from: period.from, to: period.to } : { from: period.from - BEFORE_FINDINGS_MS, to: period.to + AFTER_FINDINGS_MS }
}

export function planRequests(map: CoverageMap, answers: Answer[] = [], questions: OpenQuestion[] = []): Plan {
  const period = collectPeriod(map.period)
  const found = new Map<string, RequestItem>()
  const add = (host: string | null, source: string, spans: Span[], weight: CollectItem['weight'], only: string | undefined, aspect: string | undefined, question?: OpenQuestion) => {
    if (!spans.length) return
    const key = `${host == null ? '' : hostKey(host)}|${source}`
    let it = found.get(key)
    if (!it) found.set(key, (it = { host, source, spans: [], weight, ...(only ? { only } : {}), aspects: [], questions: [] }))
    // asked whole by one question and in part by another: whole
    else if (!only) delete it.only
    else if (it.only) it.only = [...new Set([...it.only.split(','), ...only.split(',')])].join(',')
    it.spans = joined([...it.spans, ...spans])
    if (RANK[weight] < RANK[it.weight]) it.weight = weight
    if (aspect && !it.aspects.includes(aspect)) it.aspects.push(aspect)
    if (question && !it.questions.some((q) => q.id === question.id)) it.questions.push({ id: question.id, ask: question.ask })
  }

  const subjects = new Map<string | null, { name: string | null; held: Map<string, Held>; aspects: AspectState[] }>()
  for (const h of map.hosts) subjects.set(h.host, { name: h.name, held: new Map(h.held.map((x) => [x.source, x])), aspects: h.aspects })
  if (map.tenant) subjects.set(null, { name: null, held: new Map(map.tenant.held.map((x) => [x.source, x])), aspects: map.tenant.aspects })

  for (const [key, { name, held, aspects }] of subjects)
    for (const s of aspects) {
      for (const w of wantsOf(s, (id) => held.has(id), aspects)) {
        if (w.kind === 'enable') {
          // no script turns auditing on; it can read whether it is on, once
          if (key != null && !latestSettings(answers, key) && s.missing.some((m) => m.source === w.source && !m.certain)) add(name, 'settings', [[null, null]], 'low', undefined, w.aspect.id)
          continue
        }
        const spans = spansOf(w.kind, period, held.get(w.source))
        const only = onlyOf(w)
        // judged on the period examined, not on the wider one a script is given
        if (settledBy(answers, key, w.source, spansOf(w.kind, map.period, held.get(w.source)), only)) continue
        add(name, w.source, spans, w.aspect.weight, only, w.aspect.id)
      }
    }

  for (const q of questions) {
    const key = q.scope === 'tenant' ? null : q.host == null ? undefined : hostKey(q.host)
    if (key === undefined) continue
    const subject = subjects.get(key)
    const asked = q.from != null && q.to != null ? { from: q.from, to: q.to } : period
    for (const source of q.sources) {
      const def = SOURCE.get(source)
      if (!def || def.scope !== q.scope) continue
      const held = subject?.held.get(source)
      // held over the time asked: the records are not in it, and a second copy would say the same
      const missesOperations = q.scope === 'tenant' && !!q.notRecorded && !!q.operations?.length
      const spans = spansOf(held && !missesOperations ? 'extend' : 'collect', asked, held)
      const only = held && missesOperations ? q.operations!.join(',') : undefined
      if (!spans.length || settledBy(answers, key, source, spans, only)) continue
      add(subject?.name ?? q.host, source, spans, 'high', only, q.aspect && ASPECT.has(q.aspect) ? q.aspect : undefined, q)
    }
  }

  const items: RequestItem[] = []
  const byHand: ByHand[] = []
  for (const it of found.values()) {
    const key = it.host == null ? null : hostKey(it.host)
    const known = it.host == null ? M365_ITEMS : WINDOWS_ITEMS
    const locked = answers.some((a) => a.host === key && a.items.some((i) => i.source === it.source && i.outcome === 'locked'))
    const why: ByHandWhy | null = !known.includes(it.source) ? 'other' : locked ? 'locked' : it.host != null && isAddress(it.host) ? 'address' : it.host != null && !safeHost(it.host) ? 'name' : null
    if (why) byHand.push({ ...it, why })
    else items.push(it)
  }
  const order = (a: RequestItem, b: RequestItem) =>
    b.questions.length - a.questions.length || RANK[a.weight] - RANK[b.weight] || (a.host ?? '').localeCompare(b.host ?? '') || b.aspects.length - a.aspects.length || a.source.localeCompare(b.source)
  return {
    items: items.sort(order),
    byHand: byHand.sort(order),
    webOnly: new Set(map.hosts.filter((h) => h.held.length > 0 && h.held.every((x) => x.source === 'web')).map((h) => h.host)),
  }
}
