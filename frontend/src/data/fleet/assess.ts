/**
 * One host read against one check: was it exposed, is the fix in and active, what traces were found, what
 * the package cannot show, and what to do next.
 *
 * The rule every line here keeps: a verdict is drawn from evidence that was read. A role is absent only
 * when the list that would name it was read whole; an update is missing only when the list of updates was
 * read; "no trace" always carries what was looked at, and a test with nothing to look in is "not checked".
 * There is no verdict that calls a host clean.
 */
import type { EventRow } from '../../db/schema'
import { compileCond } from '../../rules/engine'
import type { HostCheck, Say, SourceKind, Test, Trace } from './checks'
import type { HostSource, HostUnits, Unit } from './hosts'

export type Verdict = 'traces' | 'exposed' | 'unknown' | 'confirm' | 'fixed' | 'not-concerned'
/** worst first: the order of the table */
export const VERDICTS: Verdict[] = ['traces', 'exposed', 'unknown', 'confirm', 'fixed', 'not-concerned']

/** A row behind a cell. */
export interface Cite {
  id: number
  ts: number | null
  text: string
  file: string
}

export interface Exposure {
  state: 'yes' | 'no' | 'unknown'
  reason: 'found' | 'absent' | 'not-read' | 'read-in-part'
  tests: { title: Say; cites: Cite[]; count: number }[]
}

/** The last start, as the package gives it: every reading its text allows, each with its margin. */
export interface Boot {
  /** the start is within [from, to] of one of these */
  ranges: { from: number; to: number }[]
  text: string
  cites: Cite[]
  /** settled by a start recorded in the event log */
  fromLog: boolean
}

export type FixState = 'active' | 'inactive' | 'order-unknown' | 'confirm' | 'missing' | 'no-fix' | 'unknown'
export interface FixResult {
  state: FixState
  reason: 'installed' | 'no-system' | 'no-update-list' | 'build-not-listed' | 'list-outdated' | 'collected-before' | 'not-listed' | 'none-exists'
  os: string | null
  build: number | null
  installed: string[]
  installedAt: number | null
  wanted: string[]
  confirm?: Say
  boot: Boot | null
  /** the last start against the day the fix came out */
  restarted: 'since' | 'before' | 'unknown'
  collected: number | null
  cites: Cite[]
}

export interface TraceResult {
  id: string
  title: Say
  explain?: Say
  severity: Trace['severity']
  state: 'found' | 'dismissed' | 'none' | 'not-checked'
  count: number
  cites: Cite[]
  note?: string
  /** what the test read, and the time it covers when it is a log */
  read: { kind: SourceKind; rows: number; from?: number; to?: number }[]
  needs: SourceKind[]
  /** why "none" does not cover everything since the fix came out */
  gaps: Gap[]
}
export type Gap =
  { kind: 'starts-late'; source: SourceKind; from: number } | { kind: 'partial'; source: SourceKind; reason: string } | { kind: 'snapshot'; source: SourceKind } | { kind: 'too-many'; source: null }

export type Step =
  | { kind: 'investigate' }
  | { kind: 'read-leads' }
  | { kind: 'install'; kb: string[] }
  | { kind: 'no-fix' }
  | { kind: 'restart'; kb: string[] }
  | { kind: 'confirm-order'; kb: string[] }
  | { kind: 'confirm-fix'; text: Say }
  | { kind: 'find-updates'; kb: string[] }
  | { kind: 'collect-again' }
  | { kind: 'find-role' }
  | { kind: 'collect'; source: SourceKind }

export interface HostResult {
  key: string
  name: string
  named: HostUnits['named']
  packages: string[]
  evidenceIds: number[]
  verdict: Verdict
  exposure: Exposure
  fix: FixResult
  traces: TraceResult[]
  blind: { id: string; title: Say; effect: Say; cites: Cite[]; count: number }[]
  /** evidence a test of this check needs and the package lacks */
  missing: SourceKind[]
  unread: { kind: SourceKind; file: string; reason: string }[]
  steps: Step[]
}

/** An update going in, somewhere between two times. */
export interface Install {
  kb: string
  from: number
  to: number
  /** Windows says the package reached its Installed state, which it does only once any restart it needs is done */
  applied: boolean
  row: EventRow
}

/** The rows a test matched on one host. */
export interface Hits {
  count: number
  rows: EventRow[]
  /** the rows to test passed what one read returns, so there may be more */
  capped?: boolean
}
export interface HostFacts {
  host: HostUnits
  /** process, service and system observations of each unit */
  snapshot: Map<string, EventRow[]>
  /** by test id, over the host's units */
  hits: Map<string, Hits>
  /** starts of Windows its logs record */
  boots: EventRow[]
  /** update installations its logs or exports record */
  installs: Install[]
  /** 4688 and 4663 records, which say that the audit policy that writes them is on */
  audited: Map<'process-audit' | 'object-audit', { rows: number; from: number | null; to: number | null }>
}

export const SNAPSHOT_TYPES = ['process', 'service', 'system']
const CITES = 50
const MINUTE = 60_000

export const cite = (r: EventRow): Cite => ({
  id: r.id!,
  ts: r.ts ?? null,
  text: String(r.summary || r.message || r.name || r.artifactType || 'record').slice(0, 300),
  file: String(r.sourceFile ?? ''),
})

/** The parent's name on each process of a list, from the list itself: an export gives only its number. */
export function nameParents(rows: EventRow[]): EventRow[] {
  const byPid = new Map<string, EventRow>()
  for (const r of rows) if (r.artifactType === 'process' && r.processId != null) byPid.set(String(r.processId), r)
  const start = (r: EventRow) => {
    const t = Date.parse(String(r.processStart ?? ''))
    return Number.isFinite(t) ? t : null
  }
  return rows.map((r) => {
    if (r.artifactType !== 'process' || r.parentProcessName || r.parentProcessId == null) return r
    const parent = byPid.get(String(r.parentProcessId))
    if (!parent || parent === r) return r
    // a number is used again: a parent that started after its child is another process
    const [a, b] = [start(parent), start(r)]
    if (a != null && b != null && a > b) return r
    return { ...r, parentProcessName: parent.image ?? parent.processName }
  })
}

const matches = (test: Test, rows: EventRow[]) => {
  const pred = compileCond(test.where)
  return rows.filter((r) => pred(r as Record<string, unknown>))
}

function sourcesOf(facts: HostFacts, kind: SourceKind): HostSource[] {
  if (kind === 'process-audit' || kind === 'object-audit') {
    const a = facts.audited.get(kind)
    if (!a?.rows) return []
    const log = sourcesOf(facts, 'security-log')
    // what the audit wrote is as old as the log it is in, not as its own first record
    const from = Math.min(...log.map((s) => s.from ?? Infinity), a.from ?? Infinity)
    const partial = log.find((s) => s.partial)?.partial
    return [
      { kind, files: log.flatMap((s) => s.files), rows: a.rows, ...(Number.isFinite(from) ? { from } : {}), ...(a.to != null ? { to: a.to } : {}), ...(partial ? { partial } : {}), evidenceIds: [] },
    ]
  }
  return facts.host.units.map((u) => u.sources.get(kind)).filter((s): s is HostSource => !!s)
}

function readExposure(check: HostCheck, facts: HostFacts): Exposure {
  const rows = [...facts.snapshot.values()].flat()
  const tests = check.present
    .map((t) => {
      // a test on an artefact that is not loaded whole was run by the store
      const hit = facts.hits.get(t.id)
      const found = hit?.rows ?? matches(t, rows)
      return { title: t.title, cites: found.slice(0, CITES).map(cite), count: hit?.count ?? found.length }
    })
    .filter((t) => t.count)
  if (tests.length) return { state: 'yes', reason: 'found', tests }
  const list = check.absentWhenRead ? sourcesOf(facts, check.absentWhenRead) : []
  if (!list.length || !list.some((s) => s.rows > 0)) return { state: 'unknown', reason: 'not-read', tests: [] }
  // the newest package decides, and only a list read to its end shows that something is not in it
  if (list.some((s) => s.partial)) return { state: 'unknown', reason: 'read-in-part', tests: [] }
  return { state: 'no', reason: 'absent', tests: [] }
}

const texts = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : [])

function readBoot(system: EventRow | undefined, facts: HostFacts, collected: number | null): Boot | null {
  const data = (system?.data ?? {}) as Record<string, unknown>
  const margin = Number(data.BootTimeToleranceMinutes ?? 0) * MINUTE
  let ranges = texts(data.BootTimeReadings)
    .map((s) => Date.parse(s))
    .filter(Number.isFinite)
    .map((t) => ({ from: t - margin, to: t + margin }))
  // Windows cannot have started after the package was made
  if (collected != null && ranges.length > 1) {
    const possible = ranges.filter((r) => r.from <= collected + 24 * 60 * MINUTE)
    if (possible.length) ranges = possible
  }
  const starts = [...facts.boots].filter((r) => r.ts != null).sort((a, b) => b.ts! - a.ts!)
  // a start in the event log is in UTC: it settles the reading it agrees with
  const agreed = starts.find((s) => ranges.some((r) => s.ts! >= r.from - 10 * MINUTE && s.ts! <= r.to + 10 * MINUTE))
  const text = data.BootTime ? String(data.BootTime) : ''
  if (agreed) return { ranges: [{ from: agreed.ts!, to: agreed.ts! }], text, cites: [cite(agreed), ...(system ? [cite(system)] : [])], fromLog: true }
  if (ranges.length) return { ranges, text, cites: system ? [cite(system)] : [], fromLog: false }
  // the log alone gives a start no older than the last one: a later one may not be in it
  if (starts.length) return { ranges: [{ from: starts[0].ts!, to: collected != null ? Math.max(collected, starts[0].ts!) : Infinity }], text, cites: [cite(starts[0])], fromLog: true }
  return null
}

/** The newest package that has the system's own description. */
export function systemRow(facts: HostFacts): { row: EventRow; unit: Unit } | null {
  let best: { row: EventRow; unit: Unit } | null = null
  for (const unit of facts.host.units)
    for (const row of facts.snapshot.get(unit.key) ?? []) {
      if (row.artifactType !== 'system' || !row.data || !('UpdatesListed' in row.data)) continue
      if (!best || (unit.collected ?? 0) > (best.unit.collected ?? 0)) best = { row, unit }
    }
  return best
}

function readFix(check: HostCheck, facts: HostFacts): FixResult {
  const system = systemRow(facts)
  const data = (system?.row.data ?? {}) as Record<string, unknown>
  const collected = system ? system.unit.collected : Math.max(-Infinity, ...facts.host.units.map((u) => u.collected ?? -Infinity))
  const known = collected != null && Number.isFinite(collected) ? collected : null
  const boot = readBoot(system?.row, facts, known)
  const build = Number.isInteger(data.OSBuild) ? (data.OSBuild as number) : null
  const since = boot && boot.ranges.every((r) => r.from >= check.released)
  const before = boot && boot.ranges.every((r) => r.to < check.released)
  const base: Omit<FixResult, 'state' | 'reason'> = {
    os: data.OSName ? String(data.OSName) : null,
    build,
    installed: [],
    installedAt: null,
    wanted: [],
    boot,
    restarted: since ? 'since' : before ? 'before' : 'unknown',
    collected: known,
    cites: system ? [cite(system.row)] : [],
  }
  if (!system || build == null) return { ...base, state: 'unknown', reason: 'no-system' }
  if (check.noFixBuilds.includes(build)) return { ...base, state: 'no-fix', reason: 'none-exists' }
  const fixes = check.updates.filter((u) => u.builds.includes(build))
  if (!fixes.length) return { ...base, state: 'unknown', reason: 'build-not-listed' }
  const wanted = [...new Set([...fixes.filter((f) => !f.confirm), ...fixes.filter((f) => f.confirm)].flatMap((f) => f.kb))]
  if (data.UpdatesListed !== true) return { ...base, wanted, state: 'unknown', reason: 'no-update-list' }
  const have = new Set(texts(data.Updates).map((k) => k.toUpperCase()))
  const settles = fixes.filter((f) => !f.confirm && f.kb.some((k) => have.has(k)))
  const partly = fixes.filter((f) => f.confirm && f.kb.some((k) => have.has(k)))
  const installed = [...settles, ...partly].flatMap((f) => f.kb.filter((k) => have.has(k)))
  if (!installed.length) {
    // the package may be older than the fix, or so recent that a later update carries it under another number
    if (known != null && known < check.released) return { ...base, wanted, state: 'unknown', reason: 'collected-before' }
    // without a dated record in it, the package is no newer than its import
    if (check.knownUntil != null && (known ?? system.unit.added) >= check.knownUntil) return { ...base, wanted, state: 'unknown', reason: 'list-outdated' }
    return { ...base, wanted, state: 'missing', reason: 'not-listed' }
  }
  const dates = facts.installs.filter((i) => installed.includes(i.kb)).sort((a, b) => b.to - a.to)
  const date = dates[0]
  const installedAt = date?.from ?? null
  const full = { ...base, wanted, installed, installedAt, reason: 'installed' as const, cites: [...base.cites, ...dates.slice(0, 3).map((d) => cite(d.row))] }
  if (settles.length && dates.some((d) => d.applied)) return { ...full, state: 'active' }
  // Windows started before the fix existed: whatever is installed is not running yet
  if (check.restart && before) return { ...full, state: 'inactive' }
  if (check.restart && date && boot && boot.ranges.every((r) => r.to < date.from)) return { ...full, state: 'inactive' }
  if (!settles.length) return { ...full, state: 'confirm', confirm: partly[0].confirm }
  if (!check.restart || (date && boot && boot.ranges.every((r) => r.from > date.to))) return { ...full, state: 'active' }
  return { ...full, state: 'order-unknown' }
}

function readTrace(check: HostCheck, trace: Trace, facts: HostFacts, dismissed: Record<string, string>): TraceResult {
  const hit = facts.hits.get(trace.id) ?? { count: 0, rows: [] }
  const snapshots = trace.needs.some((k) => k === 'process-audit' || k === 'edr' || k === 'sysmon') ? sourcesOf(facts, 'process') : []
  const read = trace.needs.flatMap((k) => sourcesOf(facts, k))
  const base = {
    id: trace.id,
    title: trace.title,
    ...(trace.explain ? { explain: trace.explain } : {}),
    severity: trace.severity,
    count: hit.count,
    cites: hit.rows.slice(0, CITES).map(cite),
    needs: trace.needs,
    read: [...read, ...snapshots].map((s) => ({ kind: s.kind, rows: s.rows, ...(s.from != null ? { from: s.from } : {}), ...(s.to != null ? { to: s.to } : {}) })),
  }
  const gaps: Gap[] = []
  if (hit.capped) gaps.push({ kind: 'too-many', source: null })
  for (const s of read) if (s.partial) gaps.push({ kind: 'partial', source: s.kind, reason: s.partial })
  if (hit.count) {
    const note = dismissed[trace.id]
    return { ...base, gaps, state: note != null ? 'dismissed' : 'found', ...(note ? { note } : {}) }
  }
  if (!read.length) return { ...base, gaps, state: 'not-checked' }
  // several logs may cover for each other: the earliest start is the one that counts
  const timed = read.filter((s) => s.from != null)
  if (timed.length) {
    const first = timed.reduce((a, b) => (b.from! < a.from! ? b : a))
    if (first.from! > check.released + 60 * MINUTE) gaps.push({ kind: 'starts-late', source: first.kind, from: first.from! })
  }
  return { ...base, gaps, state: 'none' }
}

/** One host against one check. `dismissed` holds the traces the analyst read and set aside, with the reason given. */
export function assessHost(check: HostCheck, facts: HostFacts, dismissed: Record<string, string> = {}): HostResult {
  const exposure = readExposure(check, facts)
  const fix = readFix(check, facts)
  const traces = check.traces.map((t) => readTrace(check, t, facts, dismissed))
  const blind = check.blind
    .map((b) => ({ id: b.id, title: b.title, effect: b.effect, count: facts.hits.get(b.id)?.count ?? 0, cites: (facts.hits.get(b.id)?.rows ?? []).slice(0, CITES).map(cite) }))
    .filter((b) => b.count)
  const strong = traces.some((t) => t.state === 'found' && t.severity === 'strong')
  const leads = traces.some((t) => t.state === 'found' && t.severity === 'lead')
  const needed = [...new Set(traces.filter((t) => t.state === 'not-checked').flatMap((t) => t.needs))]
  const missing = needed.filter((k) => !sourcesOf(facts, k).length)

  let verdict: Verdict
  if (strong) verdict = 'traces'
  else if (exposure.state === 'no') verdict = 'not-concerned'
  else if (fix.state === 'active') verdict = 'fixed'
  // without the role known, a missing update is not an exposure, and it is not the absence of one
  else if (exposure.state === 'unknown') verdict = 'unknown'
  else if (fix.state === 'missing' || fix.state === 'inactive' || fix.state === 'no-fix') verdict = 'exposed'
  else if (fix.state === 'confirm' || fix.state === 'order-unknown') verdict = 'confirm'
  else verdict = 'unknown'

  const steps: Step[] = []
  if (strong) steps.push({ kind: 'investigate' })
  if (exposure.state !== 'no') {
    if (exposure.state === 'unknown' && fix.state !== 'active') steps.push({ kind: 'find-role' })
    const settling = check.updates.filter((u) => fix.build != null && u.builds.includes(fix.build) && !u.confirm).flatMap((u) => u.kb)
    const kb = settling.length ? settling : fix.wanted
    if (fix.state === 'missing') steps.push({ kind: 'install', kb })
    else if (fix.state === 'no-fix') steps.push({ kind: 'no-fix' })
    else if (fix.state === 'inactive') steps.push({ kind: 'restart', kb: fix.installed })
    else if (fix.state === 'confirm') steps.push({ kind: 'confirm-fix', text: fix.confirm! })
    else if (fix.state === 'order-unknown') steps.push({ kind: 'confirm-order', kb: fix.installed })
    else if (fix.reason === 'collected-before') steps.push({ kind: 'collect-again' })
    else if (fix.state === 'unknown') steps.push({ kind: 'find-updates', kb: fix.wanted })
    if (leads) steps.push({ kind: 'read-leads' })
    for (const source of check.collect) if (!sourcesOf(facts, source).length) steps.push({ kind: 'collect', source })
  } else if (leads) steps.push({ kind: 'read-leads' })

  return {
    key: facts.host.key,
    name: facts.host.name,
    named: facts.host.named,
    packages: facts.host.units.map((u) => u.name),
    evidenceIds: [...new Set(facts.host.units.map((u) => u.evidenceId))],
    verdict,
    exposure,
    fix,
    traces,
    blind,
    missing,
    unread: facts.host.units.flatMap((u) => u.unread),
    steps,
  }
}

export const sortResults = (rows: HostResult[]) => [...rows].sort((a, b) => VERDICTS.indexOf(a.verdict) - VERDICTS.indexOf(b.verdict) || a.name.localeCompare(b.name))
