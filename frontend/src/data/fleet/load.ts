/** Reads what the host checks need from the case, through the store interface, so browser and server cases read the same. */
import { getDb, type EventRow } from '../../db/schema'
import { compileCond, ruleEventIds, type RuleCond } from '../../rules/engine'
import type { Condition, Filter, Op } from '../../rules/filter'
import type { ScanCount, ScanTest } from '../queries'
import type { DataSource } from '../source'
import { assessHost, nameParents, sortResults, SNAPSHOT_TYPES, type Hits, type HostFacts, type HostResult, type Install } from './assess'
import type { HostCheck, Test } from './checks'
import { groupHosts, packagePrefix, readUnits, unitKey, type HostUnits } from './hosts'

/** what one search returns at most (HARD_CAP of both stores) */
const PAGE = 20_000
const KEPT = 50
const HOUR = 3_600_000
/** how long before the fix a strong trace is looked for: a flaw may be used before it is fixed */
const BEFORE_FIX = 30 * 24 * HOUR

/** The part of a condition a search can apply; the whole of it is tested on what comes back. */
export function prefilter(where: RuleCond): Condition[] {
  const out: Condition[] = []
  for (const [key, value] of Object.entries(where)) {
    if (/^(any_of|all_of)(_\d+)?$|^not$/.test(key)) continue
    const [field, op] = key.split('|')
    out.push({ field, op: op === 'contains' && Array.isArray(value) ? 'contains_any' : ((op ?? (Array.isArray(value) ? 'in' : 'eq')) as Op), value })
  }
  const ids = ruleEventIds(where)
  if (ids && !out.some((c) => c.field === 'eventId')) out.push({ field: 'eventId', op: 'in', value: ids })
  return out
}

/** more searches than this for one test cost more than reading its rows and testing them here */
const MAX_BRANCHES = 16

/**
 * A condition as alternatives without any_of, one search each: a search takes only conditions that all
 * hold, and an any_of left out of it would read every process creation of the case to test it here.
 */
export function branches(where: RuleCond): RuleCond[] {
  let out: RuleCond[] = [{}]
  for (const [key, value] of Object.entries(where)) {
    const alts = /^any_of(_\d+)?$/.test(key) && Array.isArray(value) ? (value as RuleCond[]) : null
    if (
      alts &&
      out.length * alts.length <= MAX_BRANCHES &&
      alts.every((a) => a && typeof a === 'object' && Object.keys(a).every((k) => !/^(any_of|all_of)(_\d+)?$|^not$/.test(k) && !out.some((o) => k in o)))
    )
      out = out.flatMap((o) => alts.map((a) => ({ ...o, ...a })))
    else out = out.map((o) => ({ ...o, [key]: value }))
  }
  return out
}

/** Every row a filter matches in these evidence items: a search that returns its limit is split by evidence until each part fits. */
async function readAll(source: DataSource, conditions: Condition[], evidenceIds: number[], from: number | null, signal?: AbortSignal): Promise<{ rows: EventRow[]; capped: Set<number> }> {
  const filter: Filter = { conditions: [...conditions, { field: 'evidenceId', op: 'in', value: evidenceIds }], ...(from != null ? { timeRange: { from } } : {}) }
  // whole rows: a test may read a field the server leaves out of its lists, and would then find nothing
  const r = await source.searchEvents(filter, PAGE, signal, true)
  if (!r.truncated) return { rows: r.rows, capped: new Set() }
  if (evidenceIds.length === 1) return { rows: r.rows, capped: new Set(evidenceIds) }
  const half = evidenceIds.length >> 1
  const a = await readAll(source, conditions, evidenceIds.slice(0, half), from, signal)
  const b = await readAll(source, conditions, evidenceIds.slice(half), from, signal)
  return { rows: a.rows.concat(b.rows), capped: new Set([...a.capped, ...b.capped]) }
}

interface Wanted {
  where: RuleCond
  /** leaves out dated rows older than this */
  from?: number | null
}
interface Found {
  rows: EventRow[]
  capped: Set<number>
}
const keyOf = (w: Wanted) => `${w.from ?? ''} ${JSON.stringify(w.where)}`

/** as many as the workers that read a browser case (queryClient.ts) */
const LANES = 3

/**
 * One pass over a browser case, its evidence shared between the workers. Reading the rows out of the
 * browser's database is nearly all of the time a test takes, so every test there is goes in one pass.
 */
async function scan(source: DataSource, tests: ScanTest[], ids: number[], signal?: AbortSignal): Promise<{ rows: EventRow[]; counts: ScanCount[]; capped: Set<number> }[]> {
  const size = Math.ceil(ids.length / LANES)
  // in the order they were added, which is the order of their rows
  const sorted = [...ids].sort((a, b) => a - b)
  const lanes = Array.from({ length: LANES }, (_, i) => sorted.slice(i * size, (i + 1) * size)).filter((l) => l.length)
  const parts = await Promise.all(lanes.map((lane) => source.scanEvents!(tests, lane, PAGE, signal)))
  return tests.map((_, i) => ({ rows: parts.flatMap((p) => p[i].rows), counts: parts.flatMap((p) => p[i].counts), capped: new Set(parts.flatMap((p) => p[i].capped)) }))
}

/** The rows of one condition from a store that answers searches: one for each alternative, tested whole here. */
async function searchFor(source: DataSource, { where, from }: Wanted, ids: number[], signal?: AbortSignal): Promise<Found> {
  const pred = compileCond(where)
  const rows = new Map<number, EventRow>()
  const capped = new Set<number>()
  for (const part of branches(where)) {
    // a time range leaves undated rows out, so only a condition on event ids is searched with one
    const r = await readAll(source, prefilter(part), ids, ruleEventIds(part) != null ? (from ?? null) : null, signal)
    for (const x of r.rows) if ((x.ts == null || from == null || x.ts >= from) && pred(x as Record<string, unknown>)) rows.set(x.id!, x)
    for (const e of r.capped) capped.add(e)
  }
  return { rows: [...rows.values()], capped }
}

/** How many of the rows a plain condition matches each file holds, and when they begin and end. */
async function countIn(source: DataSource, where: RuleCond, ids: number[], signal?: AbortSignal): Promise<ScanCount[]> {
  // one question for each evidence item: a file of the same path is in every package
  const each = await Promise.all(
    ids.map(async (e) => {
      const conditions: Condition[] = [...prefilter(where), { field: 'evidenceId', op: 'in', value: [e] }]
      const { groups } = await source.aggregateEvents({ conditions }, 'sourceFile', 5000, signal)
      return groups.map((g) => ({ evidenceId: e, sourceFile: g.value === '(empty)' ? '' : g.value, count: g.count, first: g.first, last: g.last }))
    }),
  )
  return each.flat()
}

/** What every condition matches, and the counts asked for, each asked once however many checks share it. */
async function readTests(source: DataSource, wanted: Wanted[], counted: RuleCond[], ids: number[], signal?: AbortSignal): Promise<{ found: Map<string, Found>; counts: ScanCount[][] }> {
  const tests = [...new Map(wanted.map((w) => [keyOf(w), w])).values()]
  if (!ids.length || (!tests.length && !counted.length)) return { found: new Map(tests.map((t) => [keyOf(t), { rows: [], capped: new Set() }])), counts: counted.map(() => []) }
  if (source.scanEvents) {
    const r = await scan(source, [...tests, ...counted.map((where) => ({ where, count: true }))], ids, signal)
    return { found: new Map(tests.map((t, i) => [keyOf(t), r[i]])), counts: r.slice(tests.length).map((x) => x.counts) }
  }
  const [rows, counts] = await Promise.all([Promise.all(tests.map((t) => searchFor(source, t, ids, signal))), Promise.all(counted.map((where) => countIn(source, where, ids, signal)))])
  return { found: new Map(tests.map((t, i) => [keyOf(t), rows[i]])), counts }
}

/** What a check asks of the store: strong traces from some time before the fix, leads from the day it came out. */
const questions = (check: HostCheck): { test: Test; ask: Wanted }[] => [
  ...check.present.filter((t) => !snapshotOnly(t)).map((test) => ({ test, ask: { where: test.where, from: 0 } })),
  ...check.traces.map((test) => ({ test, ask: { where: test.where, from: test.severity === 'strong' ? check.released - BEFORE_FIX : check.released } })),
  ...check.blind.map((test) => ({ test, ask: { where: test.where, from: 0 } })),
]

export interface FleetData {
  hosts: HostUnits[]
  facts: Map<string, HostFacts>
  /** what each question of a check matched, kept so that changing check reads nothing again */
  found: Map<string, Found>
}

const KB = /\bKB\d{6,8}\b/gi

/** What every check reads of a case: its hosts, their lists, their starts and their update installations; and what the given checks ask. */
export async function loadFleet(caseId: number, source: DataSource, checks: HostCheck[] = [], signal?: AbortSignal): Promise<FleetData> {
  const evidence = await getDb().evidence.where('caseId').equals(caseId).toArray()
  const units = readUnits(evidence)
  const ids = [...new Set(units.map((u) => u.evidenceId))]
  const facts = new Map<string, HostFacts>()
  if (!ids.length) return { hosts: [], facts, found: new Map() }
  const known = new Set(units.map((u) => u.key))
  const unitOf = (r: EventRow): string => {
    const key = unitKey(r.evidenceId, packagePrefix(String(r.sourceFile ?? '')))
    return known.has(key) ? key : unitKey(r.evidenceId, '')
  }
  const lists: Wanted[] = [
    { where: { artifactType: SNAPSHOT_TYPES } },
    // Security 4608, the event log service's 6005 and Kernel-General 12: Windows started
    { where: { eventId: [4608, 6005, 12] } },
    // Windows Update 19 (installed) and Servicing 2 (a package reached the Installed state)
    { where: { eventId: [2, 19], 'provider|contains': ['WindowsUpdateClient', 'Microsoft-Windows-Servicing'] } },
    { where: { 'data.HotFixID|exists': true } },
  ]
  const { found, counts } = await readTests(source, [...lists, ...checks.flatMap((c) => questions(c).map((q) => q.ask))], [{ eventId: 4688 }, { eventId: 4663 }, { artifactType: 'iis' }], ids, signal)
  const [snapshot, boots, installs, exported] = lists.map((l) => found.get(keyOf(l))!)
  for (const l of lists) found.delete(keyOf(l))
  const byUnit = new Map<string, EventRow[]>()
  const push = (m: Map<string, EventRow[]>, r: EventRow) => m.set(unitOf(r), [...(m.get(unitOf(r)) ?? []), r])
  const grouped = new Map<string, EventRow[]>()
  for (const r of snapshot.rows) {
    const key = unitOf(r)
    const list = grouped.get(key)
    if (list) list.push(r)
    else grouped.set(key, [r])
  }
  for (const [key, rows] of grouped) byUnit.set(key, nameParents(rows))
  // a snapshot read in part says so wherever it is used
  for (const u of units)
    if (snapshot.capped.has(u.evidenceId))
      for (const k of ['process', 'service', 'system'] as const) {
        const s = u.sources.get(k)
        if (s) s.partial ??= 'more rows than one read returns'
      }
  const systemNames = new Map<string, string>()
  const rowNames = new Map<string, string>()
  for (const [key, rows] of byUnit)
    for (const r of rows) {
      if (r.artifactType === 'system' && r.data?.UpdatesListed !== undefined && r.data.HostName) systemNames.set(key, String(r.data.HostName))
      else if (r.computer && !rowNames.has(key)) rowNames.set(key, r.computer)
    }
  const bootsBy = new Map<string, EventRow[]>()
  for (const r of boots.rows) if (r.eventId !== 12 || /Kernel-General/i.test(r.provider ?? '')) push(bootsBy, r)
  const installsBy = new Map<string, Install[]>()
  const addInstall = (row: EventRow, kb: string, from: number, to: number, applied: boolean) =>
    installsBy.set(unitOf(row), [...(installsBy.get(unitOf(row)) ?? []), { kb: kb.toUpperCase(), from, to, applied, row }])
  for (const r of installs.rows) {
    if (r.ts == null) continue
    const servicing = r.eventId === 2
    const text = JSON.stringify(r.data ?? {}) + String(r.message ?? '')
    if (servicing && !/"Installed"|Installed state/i.test(text)) continue
    for (const kb of new Set(text.match(KB) ?? [])) addInstall(r, kb, r.ts, r.ts, servicing)
  }
  for (const r of exported.rows) {
    const day = Date.parse(String(r.data?.InstalledOn ?? ''))
    // a day without its zone: it began and ended at some hour of that day somewhere on Earth
    if (Number.isFinite(day) && /^KB\d+$/i.test(String(r.data?.HotFixID))) addInstall(r, String(r.data!.HotFixID), day - 14 * HOUR, day + 36 * HOUR, false)
  }

  // the inventory gives no dates for a web server log, and one that starts late must say so
  const unitByKey = new Map(units.map((u) => [u.key, u]))
  for (const g of counts[2]) {
    const key = unitKey(g.evidenceId, packagePrefix(g.sourceFile))
    const u = unitByKey.get(known.has(key) ? key : unitKey(g.evidenceId, ''))
    const s = u?.sources.get('iis-log')
    if (!u || !s || g.first == null || g.last == null) continue
    s.from = Math.min(s.from ?? g.first, g.first)
    s.to = Math.max(s.to ?? g.last, g.last)
    u.collected = Math.max(u.collected ?? g.last, g.last)
  }

  const hosts = groupHosts(units, systemNames, rowNames)
  for (const host of hosts) {
    const all = <T>(m: Map<string, T[]>) => host.units.flatMap((u) => m.get(u.key) ?? [])
    facts.set(host.key, { host, snapshot: new Map(host.units.map((u) => [u.key, byUnit.get(u.key) ?? []])), hits: new Map(), boots: all(bootsBy), installs: all(installsBy), audited: new Map() })
  }
  const hostOfUnit = new Map(hosts.flatMap((h) => h.units.map((u) => [u.key, h.key] as const)))
  const withLog = new Set(units.filter((u) => u.sources.has('security-log')).map((u) => u.evidenceId))
  for (const [i, kind] of (['process-audit', 'object-audit'] as const).entries()) {
    for (const g of counts[i]) {
      if (!withLog.has(g.evidenceId)) continue
      const key = unitKey(g.evidenceId, packagePrefix(g.sourceFile))
      const f = facts.get(hostOfUnit.get(known.has(key) ? key : unitKey(g.evidenceId, '')) ?? '')
      if (!f) continue
      const was = f.audited.get(kind)
      f.audited.set(kind, {
        rows: (was?.rows ?? 0) + g.count,
        from: was?.from != null && g.first != null ? Math.min(was.from, g.first) : (g.first ?? was?.from ?? null),
        to: was?.to != null && g.last != null ? Math.max(was.to, g.last) : (g.last ?? was?.to ?? null),
      })
    }
  }
  return { hosts, facts, found }
}

/** Runs a check's tests over the case and reads every host against it. */
export async function runCheck(check: HostCheck, fleet: FleetData, source: DataSource, dismissed: Record<string, Record<string, string>> = {}, signal?: AbortSignal): Promise<HostResult[]> {
  const ids = [...new Set(fleet.hosts.flatMap((h) => h.units.map((u) => u.evidenceId)))]
  const hostOf = new Map(fleet.hosts.flatMap((h) => h.units.map((u) => [u.key, h.key] as const)))
  const perHost = new Map<string, Map<string, Hits>>(fleet.hosts.map((h) => [h.key, new Map()]))
  const evidenceHosts = new Map<number, string[]>()
  for (const h of fleet.hosts) for (const u of h.units) evidenceHosts.set(u.evidenceId, [...(evidenceHosts.get(u.evidenceId) ?? []), h.key])

  const add = (test: Test, hostKey: string | undefined, r: EventRow) => {
    const hits = hostKey ? perHost.get(hostKey) : undefined
    if (!hits) return
    const h = hits.get(test.id) ?? { count: 0, rows: [] }
    h.count++
    if (h.rows.length < KEPT) h.rows.push(r)
    hits.set(test.id, h)
  }
  const asked = questions(check)
  // a check added since the case was read
  const unread = asked.map((q) => q.ask).filter((a) => !fleet.found.has(keyOf(a)))
  if (unread.length) for (const [key, f] of (await readTests(source, unread, [], ids, signal)).found) fleet.found.set(key, f)
  for (const { test, ask } of asked) {
    const { rows, capped } = fleet.found.get(keyOf(ask))!
    // the lists of a package are loaded already, and there each process has its parent's name
    const pred = compileCond(test.where)
    const inLists = new Set<number>()
    for (const [host, f] of fleet.facts)
      for (const r of [...f.snapshot.values()].flat())
        if (pred(r as Record<string, unknown>)) {
          inLists.add(r.id!)
          add(test, host, r)
        }
    for (const r of rows) {
      if (inLists.has(r.id!)) continue
      const key = unitKey(r.evidenceId, packagePrefix(String(r.sourceFile ?? '')))
      add(test, hostOf.get(key) ?? hostOf.get(unitKey(r.evidenceId, '')), r)
    }
    for (const e of capped)
      for (const host of evidenceHosts.get(e) ?? []) {
        const hits = perHost.get(host)!
        hits.set(test.id, { ...(hits.get(test.id) ?? { count: 0, rows: [] }), capped: true })
      }
  }
  return sortResults(fleet.hosts.map((h) => assessHost(check, { ...fleet.facts.get(h.key)!, hits: perHost.get(h.key)! }, dismissed[h.key] ?? {})))
}

/** A test on the observations every host has loaded already. */
const snapshotOnly = (t: Test) => typeof t.where.artifactType === 'string' && SNAPSHOT_TYPES.includes(t.where.artifactType)
