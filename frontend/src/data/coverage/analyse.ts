/**
 * The evidence coverage map: from what the rows cover (scan.ts) and what each kind of evidence can
 * answer (registry.ts), what a case can and cannot establish for each host and account, said as
 * values the interface and the report turn into sentences (text.ts), and what to collect next.
 *
 * Nothing here is a finding. An absence is only stated from the evidence itself: a log that is not in
 * the case, a log that is there and holds none of the records its auditing would write, a record that
 * says the log was cleared, a silence while the same machine wrote to its other logs.
 */
import type { FileSequenceStats } from '../evidenceGaps'
import { covers, latestSettings, settledBy, type Answer, type Outcome, type Span } from '../requests/answers'
import { ASPECTS, SOURCE, SOURCES, sourceOf, type AspectDef, type Need, type Role, type Scope, type Words } from './registry'
import type { CoverageMark, CoverageScan, CoveredEvent, Run } from './scan'

export interface Period {
  from: number
  to: number
  /** set by the analyst, or from the first to the last finding that matters */
  by: 'analyst' | 'findings'
}

export interface CoverageInput {
  scan: CoverageScan
  mails: { count: number; first: number | null; last: number | null }
  /** the cloud operations of the registry, over the whole tenant */
  operations: { value: string; count: number; first: number | null; last: number | null }[]
  /** sign-ins the user took no part in */
  tokenSignins: { count: number; first: number | null; last: number | null }
  roles: Map<string, Set<Role>>
  sequences: FileSequenceStats[]
  /** the accounts the findings name */
  accounts: string[]
  tenantAudit: { id: number; ts: number; operation: string; target: string | null; by: string | null; off: boolean }[]
  period: Period | null
  now: number
  /** what the hosts and the tenant answered to the collection scripts, latest first (data/requests) */
  answers?: Answer[]
}

/** A kind of evidence a host or the tenant holds. */
export interface Held {
  source: string
  count: number
  first: number | null
  last: number | null
  /** when a snapshot was taken */
  observed: number | null
  runs: Run[]
}

export type MissingWhy = 'absent' | 'not-recorded' | 'boot-only' | 'suspicious-only' | 'no-commands' | 'interactive-only' | 'outside'
/** Why a kind of evidence that would answer does not. */
export interface Missing {
  source: string
  why: MissingWhy
  events?: number[]
  operations?: string[]
  /** these are written all the time on a running machine: none at all means that they were not recorded */
  certain?: boolean
  /** a collection script looked for it there, and this is why the case does not have it */
  asked?: { outcome: Outcome; at: number | null }
  /** whether its auditing was on when a collection script read the settings */
  audited?: { on: boolean; at: number | null }
}

export interface AspectState {
  aspect: string
  /** full: each occurrence was recorded; part: traces only; none: nothing; na: not asked of this host */
  level: 'full' | 'part' | 'none' | 'na'
  /** the kinds of evidence that answer */
  by: string[]
  first: number | null
  last: number | null
  missing: Missing[]
  /** the records start after the period does, or stop before it ends */
  late?: boolean
  early?: boolean
}

export interface HostCoverage {
  host: string
  name: string
  roles: Role[]
  held: Held[]
  /** logs the map does not know */
  other: number
  rows: number
  runs: Run[]
  aspects: AspectState[]
}
export interface AccountCoverage {
  account: string
  /** named by a finding */
  named: boolean
  rows: number
  first: number | null
  last: number | null
  /** by aspect: rows recorded for the account, 'quiet' when the tenant has the records and none is this account's, 'none' when the tenant has none */
  aspects: { aspect: string; level: 'full' | 'part' | 'quiet' | 'none'; count: number; first: number | null; last: number | null }[]
}

export interface Names {
  names: string[]
  total: number
}

/** why a log starts where it does; gone: the host was asked for older records and has none */
export type StartWhy = 'cleared' | 'overwritten' | 'gone'

export type LimitSay =
  | { kind: 'aspect'; aspect: string; level: 'none' | 'part'; where: Names | null; by: string[]; missing: Missing[] }
  | { kind: 'late'; aspects: string[]; from: number; items: { name: string | null; start: number; why?: StartWhy }[]; total: number }
  | { kind: 'early'; aspects: string[]; to: number; items: { name: string | null; end: number }[]; total: number }
  | { kind: 'cleared'; host: string; items: { log: string; ts: number; by: string | null }[]; total: number }
  | { kind: 'silent'; source: string; items: { name: string | null; from: number; to: number; more: number }[]; total: number }
  /** stopped: a shutdown or sleep is recorded just before; null when the System log that would say it is not there */
  | { kind: 'dark'; items: { name: string; from: number; to: number; stopped: boolean | null }[]; total: number }
  /** logs of so few records that nothing follows from what they lack */
  | { kind: 'thin'; source: string; where: Names }
  | { kind: 'more-hosts'; of: 'cleared' | 'audit-off' | 'audit-lost'; where: Names }
  | { kind: 'audit-off'; host: string; items: { subcategory: Words; ts: number; by: string | null }[]; total: number }
  | { kind: 'audit-lost'; host: string; ts: number; full: boolean; count: number }
  | { kind: 'tenant-audit-off'; operation: string; target: string | null; ts: number; by: string | null; until: number | null }
  | { kind: 'quiet-accounts'; aspect: string; where: Names }
  | { kind: 'reach'; items: { name: string | null; first: number; last: number; why?: StartWhy }[]; total: number }
  | { kind: 'no-host'; rows: number }
  | { kind: 'cut' }

export interface CoverageLimit {
  weight: 'high' | 'medium' | 'low'
  say: LimitSay
}

export interface CollectItem {
  /** collect: a source not in the case; extend: one that starts after the period; enable: auditing to turn on, since the past cannot be recovered */
  kind: 'collect' | 'extend' | 'enable'
  /** the source, or for enable the aspect it serves */
  source: string
  need?: Need
  where: Names | null
  aspects: string[]
  weight: 'high' | 'medium' | 'low'
  /** after this time the service no longer keeps the start of the period */
  before?: number
  /** the service keeps nothing older than this any more */
  since?: number
  /** … which is after the whole period */
  gone?: boolean
}

export interface CoverageMap {
  period: Period | null
  hosts: HostCoverage[]
  tenant: { held: Held[]; aspects: AspectState[]; accountsTotal: number } | null
  accounts: AccountCoverage[]
  limits: CoverageLimit[]
  collect: CollectItem[]
}

const HOUR = 3_600_000
const DAY = 24 * HOUR
/** records that start within this of the period's start cover it */
const EDGE_MS = HOUR
/** a log of a quiet host ends when its last record was written, not when it was collected */
const END_EDGE_MS = DAY
/** a gap in a log means something past this many times its usual time between two records … */
const RHYTHM = 12
/** … when it holds enough of them to have a usual time */
const RHYTHM_ROWS = 50
/** a log a running machine writes to all day, with fewer records than this, is an extract or was emptied */
const THIN_ROWS = 20
const NAMES = 6
const ITEMS = 8
const WEIGHT = { high: 0, medium: 1, low: 2 }

const min = (a: number | null, b: number | null) => (a == null ? b : b == null ? a : Math.min(a, b))
const max = (a: number | null, b: number | null) => (a == null ? b : b == null ? a : Math.max(a, b))
/** the time between two records of a log, over the period it covers */
const spacing = (h: { count: number; first: number | null; last: number | null }) => (h.first == null || h.last == null || h.count < 2 ? 0 : (h.last - h.first) / h.count)
const names = (all: string[]): Names => ({ names: all.slice(0, NAMES), total: all.length })
/** a host as the scan keys it: lower case, without its domain */
export const hostKey = (v: string) => {
  const h = v.toLowerCase()
  return /^[0-9.]+$/.test(h) ? h : h.split('.')[0]
}

function mergeUnion(lists: Run[][]): Run[] {
  const all = lists.flat().sort((a, b) => a[0] - b[0])
  const out: Run[] = []
  for (const r of all) {
    const last = out[out.length - 1]
    if (last && r[0] <= last[1]) {
      last[1] = Math.max(last[1], r[1])
      last[2] += r[2]
    } else out.push([...r])
  }
  return out
}

function collectHeld(
  rows: { source: string; category: string | null; count: number; first: number | null; last: number | null; observed: number | null; runs: Run[] }[],
  scope: Scope,
): { held: Held[]; other: number } {
  const held = new Map<string, Held>()
  let other = 0
  for (const r of rows) {
    const def = sourceOf(r.source, r.category)
    if (!def || def.scope !== scope) {
      other++
      continue
    }
    const h = held.get(def.id)
    if (!h) held.set(def.id, { source: def.id, count: r.count, first: r.first, last: r.last, observed: r.observed, runs: r.runs })
    else {
      h.count += r.count
      h.first = min(h.first, r.first)
      h.last = max(h.last, r.last)
      h.observed = max(h.observed, r.observed)
      h.runs = mergeUnion([h.runs, r.runs])
    }
  }
  return { held: SOURCES.filter((s) => held.has(s.id)).map((s) => held.get(s.id)!), other }
}

interface Reach {
  first: number | null
  last: number | null
  /** its auditing was turned off then */
  stopped?: boolean
}
type Met = { ok: Reach } | { missing: Missing }

/** Whether a host meets a need, and over which period; or what is missing. */
function hostNeed(need: Need, held: Map<string, Held>, events: Map<number, CoveredEvent>, off: AuditOff[]): Met {
  const h = held.get(need.source)
  if (!h) return { missing: { source: need.source, why: 'absent' } }
  if (!need.events) return { ok: { first: h.first, last: h.last } }
  const found = need.events.map((id) => events.get(id)).filter((e): e is CoveredEvent => !!e)
  const not = (why: MissingWhy, certain = false): Met => ({ missing: { source: need.source, why, events: need.events, ...(certain ? { certain } : {}) } })
  if (!found.length) return not('not-recorded', !!need.constant && h.first != null && h.last! - h.first >= HOUR)
  if (need.when === 'beyond' && !found.some((e) => e.beyond > 0)) return not('boot-only')
  if (need.when === 'verbose' && !found.some((e) => e.count > e.warnings)) return not('suspicious-only')
  if (need.when === 'commands') {
    if (!found.some((e) => e.beyond > 0)) return not('boot-only')
    // recorded for some and not for most: turned on part-way, or off again
    if (!found.some((e) => e.commands >= e.beyond / 2 && e.commands > 0)) return not('no-commands')
  }
  let first: number | null = null
  let last: number | null = null
  for (const e of found) {
    first = min(first, e.first)
    last = max(last, e.last)
  }
  // Auditing that was on all along covers the log's period, whatever the time between two records. Of
  // what a machine does not do all the time, the first record says nothing of when its auditing began.
  const count = found.reduce((n, e) => n + e.count, 0)
  const slack = need.constant ? Math.max(DAY, RHYTHM * spacing({ count, first, last }), RHYTHM * spacing(h)) : Infinity
  if (first != null && h.first != null && first - h.first < slack) first = h.first
  if (last != null && h.last != null && h.last - last < slack) last = h.last
  // … up to the moment it was turned off
  const stopped = need.source === 'security' ? off.find((o) => SUBCATEGORIES[o.guid].events.some((id) => need.events!.includes(id))) : undefined
  if (stopped && last != null && last > stopped.ts) return { ok: { first, last: stopped.ts, stopped: true } }
  return { ok: { first, last } }
}

/**
 * `slack`: how long after the period's start (and before its end) a source may begin (and stop) and
 * still cover it: a log of few records, or of a machine that was off, does not start late.
 */
function state(def: AspectDef, meets: (n: Need) => Met, period: Period | null, slack: (source: string) => { start: number; end: number }): AspectState {
  const out: AspectState = { aspect: def.id, level: 'none', by: [], first: null, last: null, missing: [] }
  let stopped = false
  const take = (n: Need, level: 'full' | 'part') => {
    const m = meets(n)
    if ('missing' in m) {
      if (level === 'full') out.missing.push(m.missing)
      return
    }
    const { first, last } = m.ok
    // its records all lie outside the period: it says nothing of it. A snapshot has no period.
    if (period && first != null && last != null && (first > period.to || last < period.from)) {
      if (level === 'full') out.missing.push({ source: n.source, why: 'outside', events: n.events, operations: n.operations })
      return
    }
    if (out.level === 'none') out.level = level
    if (out.level !== level) return
    if (!out.by.includes(n.source)) out.by.push(n.source)
    out.first = min(out.first, first)
    if (last != null && (out.last == null || last >= out.last)) stopped = !!m.ok.stopped
    out.last = max(out.last, last)
  }
  for (const n of def.full) take(n, 'full')
  if (out.level !== 'full') for (const n of def.part) take(n, 'part')
  if (out.level === 'full' && period) {
    const { start, end } = slack(out.by[0])
    if (out.first != null && out.first > period.from + start) out.late = true
    if (out.last != null && out.last < period.to - (stopped ? EDGE_MS : end)) out.early = true
  }
  return out
}

/** Whether a gap between two runs stands out from the usual time between two records. */
function unusual(runs: Run[], gap: number): boolean {
  const rows = runs.reduce((n, r) => n + r[2], 0)
  return rows >= RHYTHM_ROWS && gap >= (RHYTHM * (runs[runs.length - 1][1] - runs[0][0] - gap)) / rows
}

/**
 * The silences of a log that is written to all day, while the same machine (or tenant) went on
 * writing to its others: at least `hours` long and far past the log's own rhythm, with others active for
 * six hours or in three runs.
 */
export function silences(runs: Run[], others: Run[], hours: number): [number, number][] {
  const out: [number, number][] = []
  for (let i = 1; i < runs.length; i++) {
    const from = runs[i - 1][1]
    const to = runs[i][0]
    if (to - from < hours * HOUR || !unusual(runs, to - from)) continue
    const during = others.map(([a, z]) => [Math.max(a, from + HOUR), Math.min(z, to - HOUR)]).filter(([a, z]) => z >= a)
    const active = during.reduce((n, [a, z]) => n + (z - a), 0)
    if (during.length >= 3 || active >= 6 * HOUR) out.push([from, to])
  }
  return out
}

/** Whether a 4719 says success auditing was taken off a subcategory: %%8448 (%%8449 success added, %%8450 and %%8451 failure removed and added). */
const removed = (changes: string | undefined) => /8448|success removed/i.test(changes ?? '')
/** the audit subcategories that matter here, by the GUID a 4719 names (auditpol /list /subcategory:* /v), with the events each writes */
export const SUBCATEGORIES: Record<string, { name: Words; events: number[] }> = {
  '0CCE9215-69AE-11D9-BED3-505054503030': { name: { en: 'Logon', fr: 'Ouvrir la session' }, events: [4624, 4625] },
  '0CCE922B-69AE-11D9-BED3-505054503030': { name: { en: 'Process Creation', fr: 'Création du processus' }, events: [4688] },
  '0CCE9227-69AE-11D9-BED3-505054503030': { name: { en: 'Other Object Access Events', fr: 'Autres événements d’accès à l’objet' }, events: [4698, 4699, 4702] },
  '0CCE9242-69AE-11D9-BED3-505054503030': { name: { en: 'Kerberos Authentication Service', fr: 'Service d’authentification Kerberos' }, events: [4768, 4771] },
  '0CCE9240-69AE-11D9-BED3-505054503030': { name: { en: 'Kerberos Service Ticket Operations', fr: 'Opérations de ticket du service Kerberos' }, events: [4769, 4770] },
  '0CCE9211-69AE-11D9-BED3-505054503030': { name: { en: 'Security System Extension', fr: 'Extension système de sécurité' }, events: [4697] },
  '0CCE9235-69AE-11D9-BED3-505054503030': { name: { en: 'User Account Management', fr: 'Gestion des comptes d’utilisateur' }, events: [4720, 4722, 4723, 4724, 4725, 4726, 4738, 4740] },
  '0CCE9237-69AE-11D9-BED3-505054503030': { name: { en: 'Security Group Management', fr: 'Gestion des groupes de sécurité' }, events: [4728, 4732, 4735, 4756] },
  '0CCE922F-69AE-11D9-BED3-505054503030': { name: { en: 'Audit Policy Change', fr: 'Modification de la stratégie d’audit' }, events: [4719] },
}

/** a subcategory whose events are still written this long after it was turned off was not off for good */
const STILL_MS = 10 * 60_000
interface AuditOff {
  guid: string
  ts: number
  by: string | null
}
/**
 * The subcategories turned off for good, from the last 4719 of each: not one turned on again, nor one
 * whose events go on being written (a policy applied again without a record of it).
 */
function auditOff(marks: CoverageMark[], events: Map<number, CoveredEvent>): AuditOff[] {
  const last = new Map<string, CoverageMark>()
  for (const m of [...marks].sort((a, b) => a.ts - b.ts)) if (m.eventId === 4719 && m.subcategory) last.set(m.subcategory.replace(/[{}]/g, '').toUpperCase(), m)
  return [...last]
    .filter(([guid, m]) => SUBCATEGORIES[guid] && removed(m.changes) && !SUBCATEGORIES[guid].events.some((id) => (events.get(id)?.last ?? 0) > m.ts + STILL_MS))
    .map(([guid, m]) => ({ guid, ts: m.ts, by: m.subjectUser }))
    .sort((a, b) => a.ts - b.ts)
}

const isEventlog = (m: CoverageMark) => /eventlog/i.test(m.provider ?? '')

function hostMarks(host: { name: string }, marks: CoverageMark[], off: AuditOff[]): CoverageLimit[] {
  const out: CoverageLimit[] = []
  const cleared = marks
    .filter((m) => (m.eventId === 1102 && m.channel === 'Security') || (m.eventId === 104 && m.channel === 'System' && isEventlog(m)))
    .map((m) => ({ log: m.eventId === 1102 ? 'Security' : (m.cleared ?? '?'), ts: m.ts, by: m.subjectUser }))
    .sort((a, b) => a.ts - b.ts)
  if (cleared.length) out.push({ weight: 'high', say: { kind: 'cleared', host: host.name, items: cleared.slice(0, ITEMS), total: cleared.length } })

  if (off.length)
    out.push({
      weight: 'high',
      say: { kind: 'audit-off', host: host.name, items: off.slice(0, ITEMS).map((o) => ({ subcategory: SUBCATEGORIES[o.guid].name, ts: o.ts, by: o.by })), total: off.length },
    })

  const lost = marks.filter((m) => m.channel === 'Security' && (m.eventId === 1101 || m.eventId === 1104))
  if (lost.length) out.push({ weight: 'medium', say: { kind: 'audit-lost', host: host.name, ts: lost[0].ts, full: lost.some((m) => m.eventId === 1104), count: lost.length } })

  return out
}

/** The logs of the hosts that fell silent, and the hosts that wrote nothing at all, over the whole case. */
function hostGaps(hosts: HostCoverage[], marks: Map<string, CoverageMark[]>, period: Period | null): CoverageLimit[] {
  const silent = new Map<string, { name: string; from: number; to: number; more: number }[]>()
  const dark: { name: string; from: number; to: number; stopped: boolean | null }[] = []
  const inside = ([a, z]: [number, number]) => !period || (z > period.from && a < period.to)
  for (const host of hosts) {
    for (const h of host.held) {
      const hours = SOURCE.get(h.source)?.steadyHours
      if (!hours) continue
      const found = silences(h.runs, host.runs, hours).filter(inside)
      if (!found.length) continue
      const [from, to] = longest(found)
      silent.set(h.source, [...(silent.get(h.source) ?? []), { name: host.name, from, to, more: found.length - 1 }])
    }
    // nothing at all from the host inside the period
    if (!period) continue
    const off: [number, number][] = []
    for (let i = 1; i < host.runs.length; i++) {
      const gap: [number, number] = [host.runs[i - 1][1], host.runs[i][0]]
      if (gap[1] - gap[0] >= DAY && inside(gap) && unusual(host.runs, gap[1] - gap[0])) off.push(gap)
    }
    if (!off.length) continue
    const [from, to] = longest(off)
    const system = host.held.some((h) => h.source === 'system')
    const stops = (marks.get(host.host) ?? []).some((m) => m.channel === 'System' && [6006, 13, 42].includes(m.eventId) && Math.abs(m.ts - from) <= 10 * 60_000)
    dark.push({ name: host.name, from, to, stopped: stops || (system ? false : null) })
  }
  const byLength = <T extends { from: number; to: number }>(xs: T[]) => xs.sort((a, b) => b.to - b.from - (a.to - a.from)).slice(0, ITEMS)
  const out: CoverageLimit[] = [...silent].map(([source, items]) => ({
    weight: source === 'security' ? 'high' : 'medium',
    say: { kind: 'silent', source, total: items.length, items: byLength(items) },
  }))
  for (const def of SOURCES.filter((x) => x.steadyHours && x.scope === 'host')) {
    const thin = hosts.filter((h) => h.held.some((x) => x.source === def.id && x.count < THIN_ROWS)).map((h) => h.name)
    if (thin.length) out.push({ weight: 'medium', say: { kind: 'thin', source: def.id, where: names(thin) } })
  }
  // the machines that were switched off apart from those that say nothing of it
  for (const said of [false, null, true]) {
    const items = dark.filter((d) => d.stopped === said)
    if (items.length) out.push({ weight: said === false ? 'medium' : 'low', say: { kind: 'dark', total: items.length, items: byLength(items) } })
  }
  return out
}
const longest = (gaps: [number, number][]) => gaps.reduce((a, b) => (b[1] - b[0] > a[1] - a[0] ? b : a))

/** Why a host's Security, System or other log starts where it does, from its clear records and its record numbering. */
function startReason(input: CoverageInput, host: string, source: string, first: number): StartWhy | undefined {
  const channels = (SOURCE.get(source)?.channels ?? []).map((c) => c.toLowerCase())
  const near = (ts: number) => Math.abs(ts - first) <= 5 * 60_000
  if (input.scan.marks.some((m) => m.host === host && near(m.ts) && ((m.eventId === 1102 && source === 'security') || (m.eventId === 104 && channels.includes((m.cleared ?? '').toLowerCase())))))
    return 'cleared'
  const seq = input.sequences.filter((s) => s.channel && channels.includes(s.channel.toLowerCase()) && s.computer && hostKey(s.computer) === host && s.firstTs != null)
  const oldest = seq.reduce<FileSequenceStats | null>((a, s) => (!a || s.firstTs! < a.firstTs! ? s : a), null)
  if (oldest && near(oldest.firstTs!) && (oldest.first ?? 1) > 1) return 'overwritten'
  const from = input.period?.from
  const gone =
    from != null && from < first && (input.answers ?? []).some((a) => a.host === host && a.items.some((i) => i.source === source && i.outcome === 'empty' && covers(i.spans, [[from, first]])))
  return gone ? 'gone' : undefined
}

const day = (at: number | null) => (at == null ? '' : new Date(at).toISOString().slice(0, 10))
const signature = (s: AspectState) =>
  `${s.aspect}|${s.level}|${s.by.join(',')}|${s.missing.map((m) => `${m.source}:${m.why}:${m.asked ? m.asked.outcome + day(m.asked.at) : ''}:${m.audited ? m.audited.on + day(m.audited.at) : ''}`).join(',')}`

/** A kind of evidence that would answer a question the case leaves open, or auditing to turn on. */
export interface Want {
  kind: CollectItem['kind']
  source: string
  need?: Need
  aspect: AspectDef
}
/** What to collect or turn on for one question of a host or the tenant. `all`: its other questions. */
export function wantsOf(s: AspectState, held: (source: string) => boolean, all: AspectState[]): Want[] {
  const def = ASPECTS.find((a) => a.id === s.aspect)!
  const out: Want[] = []
  if (s.level === 'na') return out
  if (def.after && all.find((x) => x.aspect === def.after)?.level === 'none') return out
  if (s.level !== 'full') {
    for (const id of def.collect) if (!held(id)) out.push({ kind: 'collect', source: id, aspect: def })
    for (const m of s.missing) {
      const need = def.full.find((n) => n.source === m.source && n.enable)
      if (need && m.why !== 'absent' && m.why !== 'outside') out.push({ kind: 'enable', source: m.source, need, aspect: def })
      // the source is there without these records: the export left them out, or they are to be asked for
      if (def.scope === 'tenant' && (m.why === 'not-recorded' || m.why === 'interactive-only'))
        out.push({ kind: 'collect', source: m.source, need: def.full.find((n) => n.source === m.source), aspect: def })
    }
    for (const m of s.missing) if (m.why === 'outside') out.push({ kind: 'extend', source: m.source, aspect: def })
  } else if (s.late) out.push({ kind: 'extend', source: s.by[0], aspect: def })
  return out
}
/** What a request narrows a source to: these operations, or the sign-ins made with a token. */
export const onlyOf = (w: Want): string | undefined => (w.kind !== 'collect' || !w.need ? undefined : w.need.when === 'token' ? 'nonInteractiveUser' : w.need.operations?.join(','))

/** The parts of the period a source does not reach: all of it when the case does not hold it (null: no period, everything). */
export function spansOf(kind: Want['kind'], period: { from: number; to: number } | null, held: { first: number | null; last: number | null } | undefined): Span[] {
  if (!period) return [[null, null]]
  if (kind !== 'extend' || held?.first == null || held.last == null) return [[period.from, period.to]]
  const out: Span[] = []
  if (held.first > period.from + EDGE_MS) out.push([period.from, Math.min(held.first, period.to)])
  if (held.last < period.to - EDGE_MS) out.push([Math.max(held.last, period.from), period.to])
  return out
}

/** Whether the settings a script read say that what a need asks is recorded now. */
function auditedNow(need: Need, settings: ReturnType<typeof latestSettings>): { on: boolean; at: number | null } | undefined {
  if (!settings || !need.events) return undefined
  const said = (on: boolean | undefined) => (on == null ? undefined : { on, at: settings.at })
  if (need.when === 'verbose') return said(settings.scriptBlocks)
  if (need.source !== 'security') return undefined
  const guids = Object.keys(SUBCATEGORIES).filter((g) => SUBCATEGORIES[g].events.some((id) => need.events!.includes(id)))
  const audit = settings.audit
  // 1: success, 3: success and failure. A policy file leaves out what is not set.
  const on = audit && guids.length ? guids.some((g) => ((audit[g] ?? 0) & 1) === 1) : undefined
  return said(need.when === 'commands' ? (on == null || settings.commandLine == null ? undefined : on && settings.commandLine) : on)
}

/** What the answers of a host or the tenant add to each reason: looked for and not there, audited or not. */
function explain(states: AspectState[], answers: Answer[], host: string | null, period: Period | null, held: Map<string, Held>): void {
  if (!answers.length) return
  const settings = latestSettings(answers, host)
  for (const s of states) {
    const def = ASPECTS.find((a) => a.id === s.aspect)!
    for (const m of s.missing) {
      const need = def.full.find((n) => n.source === m.source)
      const only = m.why === 'interactive-only' ? 'nonInteractiveUser' : m.why === 'not-recorded' ? m.operations?.join(',') : undefined
      const kind = m.why === 'outside' ? 'extend' : 'collect'
      // a log the case holds without some of its records is not one the host lacks
      if (def.scope === 'tenant' || m.why === 'absent' || m.why === 'outside') {
        const a = settledBy(answers, host, m.source, spansOf(kind, period, held.get(m.source)), only)
        if (a && a.outcome !== 'collected') m.asked = { outcome: a.outcome, at: a.at }
      }
      if (need && def.scope === 'host' && m.why !== 'absent' && m.why !== 'outside') {
        const now = auditedNow(need, settings)
        if (now) m.audited = now
      }
    }
  }
}

export function analyseCoverage(input: CoverageInput): CoverageMap {
  const { scan, period, now } = input
  const answers = input.answers ?? []
  const limits: CoverageLimit[] = []
  const collect: CollectItem[] = []
  const add = (weight: CoverageLimit['weight'], say: LimitSay) => limits.push({ weight, say })

  // ---- hosts
  const offOf = new Map<string, AuditOff[]>()
  const hosts: HostCoverage[] = scan.hosts.map(({ host, name, runs }) => {
    const logs = scan.logs.filter((l) => l.host === host)
    const { held, other } = collectHeld(logs, 'host')
    const byId = new Map(held.map((h) => [h.source, h]))
    const events = new Map<string, Map<number, CoveredEvent>>()
    for (const e of scan.events) {
      if (e.host !== host) continue
      const id = sourceOf(e.source, null)?.id
      if (!id) continue
      const m = events.get(id) ?? new Map<number, CoveredEvent>()
      const was = m.get(e.eventId)
      m.set(
        e.eventId,
        was
          ? {
              ...was,
              count: was.count + e.count,
              commands: was.commands + e.commands,
              warnings: was.warnings + e.warnings,
              beyond: was.beyond + e.beyond,
              first: min(was.first, e.first),
              last: max(was.last, e.last),
            }
          : e,
      )
      events.set(id, m)
    }
    const off = auditOff(
      scan.marks.filter((m) => m.host === host),
      events.get('security') ?? new Map(),
    )
    offOf.set(host, off)
    // a log that starts when the machine's others do was not cut short, unless it says so itself
    const slack = (source: string) => {
      const h = byId.get(source)
      const usual = h ? RHYTHM * spacing(h) : 0
      const alone = h?.first != null && runs.length > 0 && runs[0][0] < h.first - EDGE_MS
      const why = h?.first == null ? undefined : startReason(input, host, source, h.first)
      const cut = !!why && why !== 'gone'
      // too few records to have a period: said of the log itself, once (hostGaps)
      if (h && h.count < THIN_ROWS && !cut) return { start: Infinity, end: Infinity }
      return { start: cut ? EDGE_MS : Math.max(alone ? EDGE_MS : DAY, usual), end: Math.max(END_EDGE_MS, usual) }
    }
    const roles = new Set(input.roles.get(host) ?? [])
    if (byId.has('web')) roles.add('web')
    if (events.get('security')?.has(4768)) roles.add('dc')
    const aspects = ASPECTS.filter((a) => a.scope === 'host').map((a): AspectState =>
      a.role && !roles.has(a.role)
        ? { aspect: a.id, level: 'na', by: [], first: null, last: null, missing: [] }
        : state(a, (n) => hostNeed(n, byId, events.get(n.source) ?? new Map(), off), period, slack),
    )
    explain(aspects, answers, host, period, byId)
    return { host, name, roles: [...roles], held, other, rows: logs.reduce((n, l) => n + l.count, 0), runs, aspects }
  })
  const marksOf = new Map<string, CoverageMark[]>()
  for (const m of scan.marks) if (m.host) marksOf.set(m.host, [...(marksOf.get(m.host) ?? []), m])
  // a policy pushed to a fleet says the same of every host: the first are spelled out, the others named
  const said = new Map<string, string[]>()
  for (const h of hosts)
    for (const l of hostMarks(h, marksOf.get(h.host) ?? [], offOf.get(h.host)!)) {
      const seen = said.get(l.say.kind) ?? []
      said.set(l.say.kind, [...seen, h.name])
      if (seen.length < ITEMS) limits.push(l)
    }
  for (const of of ['cleared', 'audit-off', 'audit-lost'] as const) {
    const more = (said.get(of) ?? []).slice(ITEMS)
    if (more.length) add(of === 'audit-lost' ? 'medium' : 'high', { kind: 'more-hosts', of, where: names(more) })
  }
  limits.push(...hostGaps(hosts, marksOf, period))

  // ---- the tenant: rows that name no computer and are no Windows event
  const cloud = collectHeld(
    scan.logs.filter((l) => l.host == null),
    'tenant',
  ).held
  const hasTenant = cloud.length > 0
  const mailbox: Held | null = input.mails.count ? { source: 'mailbox', ...input.mails, observed: null, runs: [] } : null
  const tenantHeld = new Map([...cloud, ...(mailbox ? [mailbox] : [])].map((h) => [h.source, h]))
  const operations = new Map(input.operations.map((o) => [o.value, o]))
  const tenantNeed = (n: Need): Met => {
    const h = tenantHeld.get(n.source)
    if (!h) return { missing: { source: n.source, why: 'absent' } }
    if (n.when === 'token') return input.tokenSignins.count ? { ok: input.tokenSignins } : { missing: { source: n.source, why: 'interactive-only' } }
    // an operation nobody did for a while is not one that stopped being recorded: the source's own period counts
    if (n.operations && !n.operations.some((o) => operations.get(o)?.count)) return { missing: { source: n.source, why: 'not-recorded', operations: n.operations } }
    return { ok: { first: h.first, last: h.last } }
  }
  // an export starts at the date it was asked for: a quiet start of a day is no gap
  const tenantSlack = (source: string) => {
    const h = tenantHeld.get(source)
    const usual = Math.max(DAY, h ? RHYTHM * spacing(h) : 0)
    return { start: usual, end: usual }
  }
  const tenantAspects = hasTenant ? ASPECTS.filter((a) => a.scope === 'tenant').map((a) => state(a, tenantNeed, period, tenantSlack)) : []
  explain(tenantAspects, answers, null, period, tenantHeld)

  // ---- what cannot be told, hosts with the same reasons together
  const judge = (states: { name: string | null; state: AspectState; all: AspectState[] }[]) => {
    const groups = new Map<string, { state: AspectState; names: string[]; tenant: boolean }>()
    const late = new Map<string, { name: string | null; state: AspectState }[]>()
    const early = new Map<string, { name: string | null; state: AspectState }[]>()
    for (const { name, state: s, all } of states) {
      const def = ASPECTS.find((a) => a.id === s.aspect)!
      if (def.after && all.find((x) => x.aspect === def.after)?.level !== 'full') continue
      if (s.level === 'none' || s.level === 'part') {
        const k = signature(s)
        const g = groups.get(k) ?? { state: s, names: [], tenant: name == null }
        if (name != null) g.names.push(name)
        groups.set(k, g)
      }
      if (s.late) late.set(s.aspect, [...(late.get(s.aspect) ?? []), { name, state: s }])
      if (s.early) early.set(s.aspect, [...(early.get(s.aspect) ?? []), { name, state: s }])
    }
    for (const g of groups.values()) {
      const def = ASPECTS.find((a) => a.id === g.state.aspect)!
      const weight = g.state.level === 'none' ? def.weight : def.weight === 'high' ? 'medium' : 'low'
      add(weight, { kind: 'aspect', aspect: def.id, level: g.state.level as 'none' | 'part', where: g.tenant ? null : names(g.names), by: g.state.by, missing: g.state.missing })
    }
    // what one log answers starts and stops with it: questions with the same hosts and times are one statement
    const together = (of: Map<string, { name: string | null; state: AspectState }[]>, at: 'first' | 'last') => {
      const same = new Map<string, { defs: AspectDef[]; list: { name: string | null; state: AspectState }[] }>()
      for (const [aspect, list] of of) {
        const key = list.map((x) => `${x.name}|${x.state[at]}`).join('\n')
        const g = same.get(key) ?? { defs: [], list }
        g.defs.push(ASPECTS.find((a) => a.id === aspect)!)
        same.set(key, g)
      }
      return [...same.values()].map((g) => ({ ...g, aspects: g.defs.map((d) => d.id), weight: g.defs.map((d) => d.weight).sort((a, b) => WEIGHT[a] - WEIGHT[b])[0] }))
    }
    for (const { aspects, weight, list } of together(late, 'first')) {
      const items = list.map(({ name, state: s }) => {
        const why = name == null ? undefined : startReason(input, hostKey(name), s.by[0], s.first!)
        return { name, start: s.first!, ...(why ? { why } : {}) }
      })
      add(weight, { kind: 'late', aspects, from: period!.from, items: items.sort((a, b) => b.start - a.start).slice(0, ITEMS), total: items.length })
    }
    for (const { aspects, weight, list } of together(early, 'last'))
      add(weight === 'high' ? 'medium' : 'low', { kind: 'early', aspects, to: period!.to, items: list.map(({ name, state: s }) => ({ name, end: s.last! })).slice(0, ITEMS), total: list.length })
  }
  judge(hosts.flatMap((h) => h.aspects.map((state) => ({ name: h.name, state, all: h.aspects }))))
  judge(tenantAspects.map((state) => ({ name: null, state, all: tenantAspects })))

  // ---- silences and switched-off auditing of the tenant
  const steady = cloud.filter((h) => h.source.startsWith('ual-'))
  const ual = mergeUnion(steady.map((h) => h.runs))
  const signins = tenantHeld.get('entra-signin')?.runs ?? []
  for (const [source, runs, others] of [
    ['ual-exchange', ual, signins],
    ['entra-signin', signins, ual],
  ] as const) {
    const found = silences(runs, others, 24).filter(([a, z]) => !period || (z > period.from && a < period.to))
    if (!found.length) continue
    const [from, to] = longest(found)
    add('high', { kind: 'silent', source, items: [{ name: null, from, to, more: found.length - 1 }], total: 1 })
  }
  const audits = [...input.tenantAudit].sort((a, b) => a.ts - b.ts)
  audits.forEach((a, i) => {
    if (!a.off) return
    const on = audits.slice(i + 1).find((b) => !b.off && b.operation === a.operation && b.target === a.target)
    add('high', { kind: 'tenant-audit-off', operation: a.operation, target: a.target, ts: a.ts, by: a.by, until: on?.ts ?? null })
  })

  // ---- accounts
  const focus = new Set(input.accounts.map((a) => a.toLowerCase()))
  const byAccount = new Map<string, CoverageScan['accounts']>()
  for (const a of scan.accounts) byAccount.set(a.account, [...(byAccount.get(a.account) ?? []), a])
  const accounts: AccountCoverage[] = [...byAccount].map(([account, rows]) => {
    const aspects = tenantAspects
      .filter((s) => s.aspect !== 'token-signins')
      .map((s) => {
        const def = ASPECTS.find((a) => a.id === s.aspect)!
        const mine = (needs: Need[]) => {
          const hit = rows.filter((r) => needs.some((n) => sourceOf(r.source, r.category)?.id === n.source && (!n.operations || (r.operation != null && n.operations.includes(r.operation)))))
          return { count: hit.reduce((n, r) => n + r.count, 0), first: hit.reduce<number | null>((x, r) => min(x, r.first), null), last: hit.reduce<number | null>((x, r) => max(x, r.last), null) }
        }
        const full = mine(def.full)
        if (full.count) return { aspect: s.aspect, level: 'full' as const, ...full }
        const part = mine(def.part)
        if (part.count) return { aspect: s.aspect, level: 'part' as const, ...part }
        return { aspect: s.aspect, level: s.level === 'full' ? ('quiet' as const) : ('none' as const), count: 0, first: null, last: null }
      })
    return {
      account,
      named: focus.has(account),
      rows: rows.reduce((n, r) => n + r.count, 0),
      first: rows.reduce<number | null>((x, r) => min(x, r.first), null),
      last: rows.reduce<number | null>((x, r) => max(x, r.last), null),
      aspects,
    }
  })
  accounts.sort((a, b) => Number(b.named) - Number(a.named) || b.rows - a.rows || (a.account < b.account ? -1 : 1))
  // an account of the findings the tenant's records of reading or signing in never name
  for (const aspect of ['signins', 'mail-read']) {
    const quiet = accounts.filter((a) => a.named && a.aspects.some((x) => x.aspect === aspect && x.level === 'quiet')).map((a) => a.account)
    if (quiet.length) add(aspect === 'mail-read' ? 'high' : 'medium', { kind: 'quiet-accounts', aspect, where: names(quiet) })
  }

  // ---- how far back the evidence goes, when there is no period to hold it against
  if (!period) {
    const reach = [
      ...hosts.map((h) => {
        const logs = h.held.filter((x) => SOURCE.get(x.source)?.steadyHours && x.first != null)
        const main = logs.find((x) => x.source === 'security') ?? logs[0]
        if (!main) return null
        const why = startReason(input, h.host, main.source, main.first!)
        return { name: h.name as string | null, first: main.first!, last: main.last!, ...(why ? { why } : {}) }
      }),
      ...(hasTenant
        ? [
            cloud.reduce<{ name: string | null; first: number; last: number } | null>(
              (a, h) => (h.first == null ? a : { name: null, first: Math.min(a?.first ?? h.first, h.first), last: Math.max(a?.last ?? h.last!, h.last!) }),
              null,
            ),
          ]
        : []),
    ].filter((x) => x != null)
    if (reach.length) add('low', { kind: 'reach', items: reach.slice(0, ITEMS), total: reach.length })
  }
  const loose = scan.logs.filter((l) => l.host == null && sourceOf(l.source, l.category)?.scope !== 'tenant' && (l.source || l.category)).reduce((n, l) => n + l.count, 0)
  if (loose) add('low', { kind: 'no-host', rows: loose })
  if (scan.truncated) add('low', { kind: 'cut' })

  // ---- what to collect next
  const items = new Map<string, CollectItem & { all: Set<string> }>()
  const want = (kind: CollectItem['kind'], source: string, def: AspectDef, name: string | null, need?: Need) => {
    const key = kind === 'enable' ? `enable:${need!.enable!.en}` : `${kind}:${source}`
    let it = items.get(key)
    if (!it) items.set(key, (it = { kind, source, ...(need ? { need } : {}), where: null, aspects: [], weight: def.weight, all: new Set() }))
    if (name != null) it.all.add(name)
    if (!it.aspects.includes(def.id)) it.aspects.push(def.id)
    if (WEIGHT[def.weight] < WEIGHT[it.weight]) it.weight = def.weight
  }
  const plan = (s: AspectState, held: Map<string, Held>, host: { key: string; name: string } | null, all: AspectState[]) => {
    for (const w of wantsOf(s, (id) => held.has(id), all)) {
      // asked already, and there is no more of it there; or turned on since
      if (w.kind === 'enable' ? s.missing.some((m) => m.source === w.source && m.audited?.on) : settledBy(answers, host?.key ?? null, w.source, spansOf(w.kind, period, held.get(w.source)), onlyOf(w)))
        continue
      want(w.kind, w.source, w.aspect, host?.name ?? null, w.kind === 'enable' ? w.need : undefined)
    }
  }
  for (const h of hosts) for (const s of h.aspects) plan(s, new Map(h.held.map((x) => [x.source, x])), { key: h.host, name: h.name }, h.aspects)
  for (const s of tenantAspects) plan(s, tenantHeld, null, tenantAspects)
  for (const { all, ...it } of items.values()) {
    const keeps = SOURCE.get(it.source)?.keepsDays
    if (it.kind !== 'enable' && keeps) {
      const oldest = now - keeps * DAY
      if (period && period.from > oldest) it.before = period.from + keeps * DAY
      else if (period) {
        it.since = oldest
        if (period.to < oldest) it.gone = true
      }
    }
    collect.push({ ...it, where: all.size ? names([...all].sort()) : null })
  }

  const order = (l: CoverageLimit) => ['cleared', 'tenant-audit-off', 'audit-off', 'silent'].indexOf(l.say.kind)
  limits.sort((a, b) => WEIGHT[a.weight] - WEIGHT[b.weight] || (order(b) >= 0 ? 1 : 0) - (order(a) >= 0 ? 1 : 0))
  // what expires first, then what answers the most; last what the service has deleted already
  collect.sort(
    (a, b) =>
      Number(a.kind === 'enable') - Number(b.kind === 'enable') ||
      Number(!!a.gone) - Number(!!b.gone) ||
      (a.before ?? Infinity) - (b.before ?? Infinity) ||
      WEIGHT[a.weight] - WEIGHT[b.weight] ||
      b.aspects.length - a.aspects.length ||
      (b.where?.total ?? 0) - (a.where?.total ?? 0),
  )
  return { period, hosts, tenant: hasTenant ? { held: [...tenantHeld.values()], aspects: tenantAspects, accountsTotal: scan.accountsTotal } : null, accounts, limits, collect }
}
