/**
 * What a browser case's rows cover: the same reading as backend/services/store/coverage.py, over
 * IndexedDB, in one pass. Both are held to tests/fixtures/parity/coverage.json.
 */
import type { EventRow } from '../../db/schema'
import { compileFilter, getPath, type Filter, type SettingsLike } from '../../rules/filter'
import { eachEvent, groupKey, stackHost, type AggGroup } from '../queries'

export type Run = [start: number, end: number, rows: number]

/** One log of one host, or one cloud source (host null). */
export interface CoveredLog {
  host: string | null
  source: string
  /** what the rows are, when their event id does not say it (snapshots, web logs, cloud records) */
  category: string | null
  count: number
  undated: number
  first: number | null
  last: number | null
  /** when a snapshot was taken */
  observed: number | null
  runs: Run[]
}
export interface CoveredEvent {
  host: string | null
  source: string
  eventId: number
  count: number
  first: number | null
  last: number | null
  /** rows with a command line */
  commands: number
  /** rows of warning level: PowerShell writes the script blocks it finds suspicious so, whether or not logging is on */
  warnings: number
  /** rows whose program is not one Windows records while it starts, whatever the audit policy */
  beyond: number
}
/** A record about the logs themselves: cleared, full, audit policy changed, machine started or stopped. */
export interface CoverageMark {
  id: number
  host: string | null
  channel: string
  eventId: number
  provider: string | null
  ts: number
  subjectUser: string | null
  /** the log a System 104 says was cleared */
  cleared?: string
  /** a 4719's subcategory, and what was added to or removed from its auditing */
  subcategory?: string
  changes?: string
}
export interface CoveredAccount {
  account: string
  source: string
  category: string | null
  operation: string | null
  count: number
  first: number | null
  last: number | null
}
export interface CoverageScan {
  logs: CoveredLog[]
  /** each host's activity over all of its logs */
  hosts: { host: string; name: string; runs: Run[] }[]
  events: CoveredEvent[]
  marks: CoverageMark[]
  accounts: CoveredAccount[]
  accountsTotal: number
  truncated: boolean
}
export interface CoverageRequest {
  sources: string[]
  audited: string[]
  operations: string[]
  accounts: string[]
}

/** What else the map asks of the events: counts by one field, and a few rows themselves. */
export interface CoverageAsks {
  counts: Record<string, { filter: Filter; field: string; limit: number }>
  rows: { filter: Filter; limit: number }
}
export interface CoverageFacts {
  scan: CoverageScan
  counts: Record<string, AggGroup[]>
  rows: EventRow[]
}

const HOUR_MS = 3_600_000
export const RUN_GAP_MS = 6 * HOUR_MS
const MAX_RUNS = 200
const MAX_LOGS = 20_000
const MAX_ACCOUNTS = 200
const MAX_MARKS = 5_000
export const MDE_SOURCE = 'Defender for Endpoint timeline'
const MARKS = new Map([
  [1102, 0],
  [104, 0],
  [1101, 0],
  [1104, 0],
  [4719, 1],
  [1100, 2],
  [6005, 2],
  [6006, 2],
  [6008, 2],
  [12, 2],
  [13, 2],
  [41, 2],
  [42, 2],
  [107, 2],
])
const BOOT_PROCESSES = new Set(['registry', 'smss.exe', 'autochk.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'lsaiso.exe', 'setupcl.exe'])

/** The runs with only the longest silences between them kept (the earliest first among equals). */
export function mergeRuns(runs: Run[], limit = MAX_RUNS): Run[] {
  if (runs.length <= limit) return runs
  const gap = (i: number) => runs[i][0] - runs[i - 1][1]
  const keep = new Set(
    Array.from({ length: runs.length - 1 }, (_, i) => i + 1)
      .sort((a, b) => gap(b) - gap(a) || a - b)
      .slice(0, limit - 1),
  )
  const out: Run[] = []
  runs.forEach((r, i) => {
    if (i === 0 || keep.has(i)) out.push([...r])
    else {
      const last = out[out.length - 1]
      last[1] = r[1]
      last[2] += r[2]
    }
  })
  return out
}

/** Hours with rows, each with its first and last time and its number of rows, turned into runs. */
class Hours {
  private hours = new Map<number, Run>()
  add(ts: number) {
    const k = Math.floor(ts / HOUR_MS)
    const h = this.hours.get(k)
    if (!h) this.hours.set(k, [ts, ts, 1])
    else {
      if (ts < h[0]) h[0] = ts
      if (ts > h[1]) h[1] = ts
      h[2]++
    }
  }
  runs(): Run[] {
    const out: Run[] = []
    for (const [, [a, z, n]] of [...this.hours].sort((x, y) => x[0] - y[0])) {
      const last = out[out.length - 1]
      if (last && a - last[1] < RUN_GAP_MS) {
        last[1] = z
        last[2] += n
      } else out.push([a, z, n])
    }
    return mergeRuns(out)
  }
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
/** named hosts in order, then what names none */
const cmpHost = (a: string | null, b: string | null) => (a === b ? 0 : a == null ? 1 : b == null ? -1 : cmp(a, b))
/** nothing first, then in order */
const cmpBlank = (a: string | null, b: string | null) => (a === b ? 0 : a == null ? -1 : b == null ? 1 : cmp(a, b))
const text = (v: unknown): string => (v == null ? '' : String(v))

function span(g: { first: number | null; last: number | null }, ts: number | null) {
  if (ts == null) return
  g.first = g.first == null ? ts : Math.min(g.first, ts)
  g.last = g.last == null ? ts : Math.max(g.last, ts)
}

/** The coverage of a browser case and what else the map asks, from one reading of its events. */
export async function coverageFacts(caseId: number, req: CoverageRequest, asks: CoverageAsks, settings?: SettingsLike): Promise<CoverageFacts> {
  const counts = Object.entries(asks.counts).map(([id, a]) => ({ id, ...a, pred: compileFilter(a.filter, { source: 'events', settings }), map: new Map<string, AggGroup>() }))
  const wanted = compileFilter(asks.rows.filter, { source: 'events', settings })
  const rows: EventRow[] = []
  const scan = await scanCoverage(caseId, req, (r) => {
    const row = r as Record<string, unknown>
    for (const c of counts) {
      if (!c.pred(row)) continue
      const value = groupKey(getPath(row, c.field))
      let g = c.map.get(value)
      if (!g) c.map.set(value, (g = { value, count: 0, first: null, last: null }))
      g.count++
      span(g, r.ts ?? null)
    }
    if (rows.length < asks.rows.limit && wanted(row)) rows.push(r)
  })
  return { scan, counts: Object.fromEntries(counts.map((c) => [c.id, [...c.map.values()].sort((a, b) => b.count - a.count).slice(0, c.limit)])), rows }
}

export async function scanCoverage(caseId: number, req: CoverageRequest, also?: (r: EventRow) => void): Promise<CoverageScan> {
  const wanted = new Set(req.sources)
  const audited = new Set(req.audited)
  const operations = new Set(req.operations)
  const logs = new Map<string, CoveredLog & { hours?: Hours }>()
  const hosts = new Map<string, { name: string; hours: Hours }>()
  const events = new Map<string, CoveredEvent>()
  const accounts = new Map<string, { total: number; groups: Map<string, CoveredAccount> }>()
  const marks: CoverageMark[] = []

  await eachEvent(caseId, {}, undefined, (r: EventRow) => {
    also?.(r)
    const host = stackHost(r.computer)
    const channel = text(r.channel)
    const mde = text(r.provider).endsWith('via Defender for Endpoint')
    const source = mde ? MDE_SOURCE : channel
    const ts = r.ts ?? null
    const category = r.eventId == null && channel !== MDE_SOURCE ? text(r.category) || null : null

    const key = `${host ?? '\u0001'}\u0000${source}\u0000${category ?? '\u0001'}`
    let g = logs.get(key)
    if (!g) {
      g = { host, source, category, count: 0, undated: 0, first: null, last: null, observed: null, runs: [] }
      if (host == null || wanted.has(source)) g.hours = new Hours()
      logs.set(key, g)
    }
    g.count++
    if (ts == null) g.undated++
    span(g, ts)
    if (r.observedAt != null) g.observed = Math.max(g.observed ?? r.observedAt, r.observedAt)
    if (ts != null) g.hours?.add(ts)
    if (host != null) {
      const name = String(r.computer)
      let all = hosts.get(host)
      if (!all) hosts.set(host, (all = { name, hours: new Hours() }))
      else if (name < all.name) all.name = name
      if (ts != null) all.hours.add(ts)
    }

    if (r.eventId != null && audited.has(channel)) {
      const k = `${host ?? '\u0001'}\u0000${source}\u0000${r.eventId}`
      let e = events.get(k)
      if (!e) events.set(k, (e = { host, source, eventId: r.eventId, count: 0, first: null, last: null, commands: 0, warnings: 0, beyond: 0 }))
      const beyond = !BOOT_PROCESSES.has(text(r.processName).split(/[\\/]/).pop()!.toLowerCase())
      e.count++
      // the period leaves out what Windows records whatever the policy: the processes of its own start, and the
      // script blocks PowerShell finds suspicious
      if ((r.eventId !== 4688 || beyond) && (r.eventId !== 4104 || r.level !== 3)) span(e, ts)
      if (r.commandLine) e.commands++
      if (r.level === 3) e.warnings++
      if (beyond) e.beyond++
    }

    if (r.eventId != null && MARKS.has(r.eventId) && (channel === 'Security' || channel === 'System') && ts != null && !mde) {
      const m: CoverageMark = { id: r.id!, host, channel, eventId: r.eventId, provider: r.provider ?? null, ts, subjectUser: r.subjectUser ?? null }
      const data = r.data && typeof r.data === 'object' ? r.data : {}
      if (r.eventId === 104 && data.Channel) m.cleared = String(data.Channel)
      if (r.eventId === 4719) {
        m.subcategory = text(data.SubcategoryGuid)
        m.changes = text(data.AuditPolicyChanges)
      }
      marks.push(m)
    }

    if (r.eventId == null && !text(r.computer) && (r.recordKind ?? 'event') !== 'observation') {
      const account = (text(r.upn) || text(r.subjectUser)).toLowerCase()
      if (!account) return
      let a = accounts.get(account)
      if (!a) accounts.set(account, (a = { total: 0, groups: new Map() }))
      a.total++
      const op = text(r.operation)
      const operation = operations.has(op) ? op : null
      const k = `${source}\u0000${category ?? '\u0001'}\u0000${operation ?? '\u0001'}`
      let x = a.groups.get(k)
      if (!x) a.groups.set(k, (x = { account, source, category, operation, count: 0, first: null, last: null }))
      x.count++
      span(x, ts)
    }
  })

  const rows = [...logs.values()].sort((a, b) => cmpHost(a.host, b.host) || cmp(a.source, b.source) || cmpBlank(a.category, b.category))
  marks.sort((a, b) => MARKS.get(a.eventId)! - MARKS.get(b.eventId)! || a.ts - b.ts || a.id - b.id)
  const top = new Set(
    [...accounts]
      .sort((a, b) => b[1].total - a[1].total || cmp(a[0], b[0]))
      .slice(0, MAX_ACCOUNTS)
      .map(([k]) => k),
  )
  for (const a of req.accounts.slice(0, MAX_ACCOUNTS)) if (accounts.has(a.toLowerCase())) top.add(a.toLowerCase())
  return {
    logs: rows.slice(0, MAX_LOGS).map(({ hours, ...g }) => ({ ...g, runs: hours?.runs() ?? [] })),
    hosts: [...hosts].sort((a, b) => cmp(a[0], b[0])).map(([host, h]) => ({ host, name: h.name, runs: h.hours.runs() })),
    events: [...events.values()].sort((a, b) => cmpHost(a.host, b.host) || cmp(a.source, b.source) || a.eventId - b.eventId),
    marks: marks.slice(0, MAX_MARKS),
    accounts: [...top]
      .sort(cmp)
      .flatMap((k) => [...accounts.get(k)!.groups.values()].sort((a, b) => cmp(a.source, b.source) || cmpBlank(a.category, b.category) || cmpBlank(a.operation, b.operation))),
    accountsTotal: accounts.size,
    truncated: rows.length > MAX_LOGS || marks.length > MAX_MARKS,
  }
}
