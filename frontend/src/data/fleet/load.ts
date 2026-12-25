/** Reads what the host checks need from the case, through the store interface, so browser and server cases read the same. */
import { getDb, type EventRow } from '../../db/schema'
import { compileCond, ruleEventIds, type RuleCond } from '../../rules/engine'
import type { Condition, Filter, Op } from '../../rules/filter'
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

export interface FleetData {
  hosts: HostUnits[]
  facts: Map<string, HostFacts>
}

const KB = /\bKB\d{6,8}\b/gi

/** What every check reads of a case: its hosts, their snapshots, their starts and their update installations. */
export async function loadFleet(caseId: number, source: DataSource, signal?: AbortSignal): Promise<FleetData> {
  const evidence = await getDb().evidence.where('caseId').equals(caseId).toArray()
  const units = readUnits(evidence)
  const ids = [...new Set(units.map((u) => u.evidenceId))]
  const facts = new Map<string, HostFacts>()
  if (!ids.length) return { hosts: [], facts }
  const known = new Set(units.map((u) => u.key))
  const unitOf = (r: EventRow): string => {
    const key = unitKey(r.evidenceId, packagePrefix(String(r.sourceFile ?? '')))
    return known.has(key) ? key : unitKey(r.evidenceId, '')
  }
  const [snapshot, boots, installs, exported] = await Promise.all([
    readAll(source, [{ field: 'artifactType', op: 'in', value: SNAPSHOT_TYPES }], ids, null, signal),
    // Security 4608, the event log service's 6005 and Kernel-General 12: Windows started
    readAll(source, [{ field: 'eventId', op: 'in', value: [4608, 6005, 12] }], ids, null, signal),
    // Windows Update 19 (installed) and Servicing 2 (a package reached the Installed state)
    readAll(
      source,
      [
        { field: 'eventId', op: 'in', value: [2, 19] },
        { field: 'provider', op: 'contains_any', value: ['WindowsUpdateClient', 'Microsoft-Windows-Servicing'] },
      ],
      ids,
      null,
      signal,
    ),
    readAll(source, [{ field: 'data.HotFixID', op: 'exists' }], ids, null, signal),
  ])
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

  const hosts = groupHosts(units, systemNames, rowNames)
  for (const host of hosts) {
    const all = <T>(m: Map<string, T[]>) => host.units.flatMap((u) => m.get(u.key) ?? [])
    facts.set(host.key, { host, snapshot: new Map(host.units.map((u) => [u.key, byUnit.get(u.key) ?? []])), hits: new Map(), boots: all(bootsBy), installs: all(installsBy), audited: new Map() })
  }
  const hostOfUnit = new Map(hosts.flatMap((h) => h.units.map((u) => [u.key, h.key] as const)))
  for (const [kind, id] of [
    ['process-audit', 4688],
    ['object-audit', 4663],
  ] as const) {
    // counted per file, one search for each evidence item: a file of the same path is in every package
    const withLog = ids.filter((e) => units.some((u) => u.evidenceId === e && u.sources.has('security-log')))
    for (const e of withLog) {
      const a = await source.aggregateEvents(
        {
          conditions: [
            { field: 'eventId', op: 'in', value: [id] },
            { field: 'evidenceId', op: 'in', value: [e] },
          ],
        },
        'sourceFile',
        5000,
        signal,
      )
      for (const g of a.groups) {
        const key = unitKey(e, packagePrefix(g.value === '(empty)' ? '' : g.value))
        const f = facts.get(hostOfUnit.get(known.has(key) ? key : unitKey(e, '')) ?? '')
        if (!f) continue
        const was = f.audited.get(kind)
        f.audited.set(kind, {
          rows: (was?.rows ?? 0) + g.count,
          from: was?.from != null && g.first != null ? Math.min(was.from, g.first) : (g.first ?? was?.from ?? null),
          to: was?.to != null && g.last != null ? Math.max(was.to, g.last) : (g.last ?? was?.to ?? null),
        })
      }
    }
  }
  return { hosts, facts }
}

/** Runs a check's tests over the case and reads every host against it. */
export async function runCheck(check: HostCheck, fleet: FleetData, source: DataSource, dismissed: Record<string, Record<string, string>> = {}, signal?: AbortSignal): Promise<HostResult[]> {
  const ids = [...new Set(fleet.hosts.flatMap((h) => h.units.map((u) => u.evidenceId)))]
  const hostOf = new Map(fleet.hosts.flatMap((h) => h.units.map((u) => [u.key, h.key] as const)))
  const perHost = new Map<string, Map<string, Hits>>(fleet.hosts.map((h) => [h.key, new Map()]))
  const evidenceHosts = new Map<number, string[]>()
  for (const h of fleet.hosts) for (const u of h.units) evidenceHosts.set(u.evidenceId, [...(evidenceHosts.get(u.evidenceId) ?? []), h.key])

  const run = async (test: Test, from: number) => {
    const seen = new Set<number>()
    const pred = compileCond(test.where)
    const add = (hostKey: string | undefined, r: EventRow) => {
      const hits = hostKey ? perHost.get(hostKey) : undefined
      if (!hits || seen.has(r.id!)) return
      seen.add(r.id!)
      const h = hits.get(test.id) ?? { count: 0, rows: [] }
      h.count++
      if (h.rows.length < KEPT) h.rows.push(r)
      hits.set(test.id, h)
    }
    for (const part of branches(test.where)) {
      const type = part.artifactType
      if (typeof type === 'string' && SNAPSHOT_TYPES.includes(type)) {
        // already loaded, with each process's parent named
        for (const [host, f] of fleet.facts) for (const rows of f.snapshot.values()) for (const r of rows) if (r.artifactType === type && pred(r as Record<string, unknown>)) add(host, r)
        continue
      }
      const dated = ruleEventIds(part) != null
      const { rows, capped } = await readAll(source, prefilter(part), ids, dated ? from : null, signal)
      for (const r of rows) {
        if (r.ts != null && r.ts < from) continue
        if (!pred(r as Record<string, unknown>)) continue
        const key = unitKey(r.evidenceId, packagePrefix(String(r.sourceFile ?? '')))
        add(hostOf.get(key) ?? hostOf.get(unitKey(r.evidenceId, '')), r)
      }
      for (const e of capped)
        for (const host of evidenceHosts.get(e) ?? []) {
          const hits = perHost.get(host)!
          hits.set(test.id, { ...(hits.get(test.id) ?? { count: 0, rows: [] }), capped: true })
        }
    }
  }
  for (const test of check.present) if (!snapshotOnly(test)) await run(test, 0)
  for (const test of check.traces) await run(test, test.severity === 'strong' ? check.released - BEFORE_FIX : check.released)
  for (const test of check.blind) await run(test, 0)
  return sortResults(fleet.hosts.map((h) => assessHost(check, { ...fleet.facts.get(h.key)!, hits: perHost.get(h.key)! }, dismissed[h.key] ?? {})))
}

/** A test on the observations every host has loaded already. */
const snapshotOnly = (t: Test) => typeof t.where.artifactType === 'string' && SNAPSHOT_TYPES.includes(t.where.artifactType)
