/**
 * Which hosts a case holds packages of, and what each package holds. Read from the member inventory the
 * import leaves on the evidence, so a file that is absent, failed or was cut short is known as such: the
 * difference between "nothing seen" and "nothing to look in" is made here.
 */
import type { Evidence } from '../../db/schema'
import { hostKey } from '../stories'
import { coverageMembers, noteLeavesOut } from '../packageCoverage'
import type { FileSequenceStats } from '../evidenceGaps'
import type { SourceKind } from './checks'

/** One kind of evidence of one host, and how much of it was read. */
export interface HostSource {
  kind: SourceKind
  files: string[]
  rows: number
  /** the time a log covers, for the sources that have one */
  from?: number
  to?: number
  /** why part of it was not read, when that is the case */
  partial?: string
  evidenceIds: number[]
}

/** One package: an evidence item, or one of several packages inside it. */
export interface Unit {
  key: string
  evidenceId: number
  /** the part of the member paths before the package's own folders ('' when the evidence is the package) */
  prefix: string
  name: string
  sources: Map<SourceKind, HostSource>
  /** computers named by the event logs, the most records first */
  computers: string[]
  /** members that could not be read, of the kinds a check may need */
  unread: { kind: SourceKind; file: string; reason: string }[]
  /** the newest record in it, or its stated collection time: it was collected then or later */
  collected: number | null
  /** when it was added to the case, which is no earlier than its collection */
  added: number
}

const FOLDER_KIND: Record<string, SourceKind> = {
  processes: 'process',
  services: 'service',
  scheduledtasks: 'task',
  networkconnections: 'connection',
  usersandgroups: 'account',
  autoruns: 'autorun',
  installedprograms: 'program',
  tempdirectories: 'temp-files',
  wdsupportlogs: 'defender',
  systeminformation: 'system',
  securityeventlog: 'security-log',
}
/** folders of a package that hold nothing a check reads, listed so that the package's root is found */
const OTHER_FOLDERS = new Set(['prefetchfiles', 'smbsession', 'smbsessions', 'windowsservermessageblocksmbsessions', 'registry', 'forensicscollectionsummary', 'collectionsummaryreport', 'iislogs'])
const ARTIFACT_KIND: Record<string, SourceKind> = {
  process: 'process',
  service: 'service',
  task: 'task',
  connection: 'connection',
  account: 'account',
  autorun: 'autorun',
  program: 'program',
  file: 'temp-files',
  defender: 'defender',
  system: 'system',
  iis: 'iis-log',
}
const CHANNEL_KIND: Record<string, SourceKind> = { security: 'security-log', system: 'system-log', 'microsoft-windows-sysmon/operational': 'sysmon' }

const plain = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '')
const ARCHIVE = /\.(zip|7z|tar|tgz|tar\.gz|tar\.bz2|tar\.xz)$/i

/** The path split at folders and at the archives inside archives. */
const segments = (path: string) => path.replace(/\\/g, '/').split('/').filter(Boolean)

/** A member path's package prefix: what stands before the first folder a package is made of, or up to the last archive. */
export function packagePrefix(path: string): string {
  const parts = segments(path)
  let archive = 0
  for (let i = 0; i < parts.length; i++) {
    const p = plain(parts[i].replace(/!$/, '').replace(/\.[^.]+$/, ''))
    if (FOLDER_KIND[p] || OTHER_FOLDERS.has(p)) return parts.slice(0, i).join('/')
    if (parts[i].endsWith('!') && ARCHIVE.test(parts[i].slice(0, -1))) archive = i + 1
  }
  return parts.slice(0, archive).join('/')
}

function kindOf(member: Record<string, unknown>, path: string): SourceKind | null {
  const own = ARTIFACT_KIND[String(member.artifactType ?? '')]
  if (own) return own
  if (String(member.format ?? '').startsWith('mde-timeline')) return 'edr'
  for (const p of segments(path)) {
    const k = FOLDER_KIND[plain(p.replace(/!$/, '').replace(/\.[^.]+$/, ''))]
    if (k) return k
  }
  return null
}

const sequences = (v: unknown): FileSequenceStats[] => (Array.isArray(v) ? (v.filter((s) => s && typeof s === 'object') as FileSequenceStats[]) : [])
const time = (v: unknown): number | null => {
  const t = typeof v === 'number' ? v : typeof v === 'string' ? Date.parse(v) : NaN
  return Number.isFinite(t) ? t : null
}

export const unitKey = (evidenceId: number, prefix: string) => `${evidenceId}\u0000${prefix}`

function addSource(unit: Unit, kind: SourceKind, file: string, rows: number, partial?: string, from?: number | null, to?: number | null) {
  const s = unit.sources.get(kind) ?? { kind, files: [], rows: 0, evidenceIds: [unit.evidenceId] }
  s.files.push(file)
  s.rows += rows
  if (partial) s.partial = partial
  if (from != null) s.from = Math.min(s.from ?? from, from)
  if (to != null) s.to = Math.max(s.to ?? to, to)
  unit.sources.set(kind, s)
  if (to != null) unit.collected = Math.max(unit.collected ?? to, to)
}

/** Every package of the case, with what it holds. */
export function readUnits(evidence: Evidence[]): Unit[] {
  const units = new Map<string, Unit>()
  for (const e of evidence) {
    if (e.id == null || e.kind === 'mail') continue
    const unitOf = (path: string): Unit => {
      const prefix = packagePrefix(path)
      const key = unitKey(e.id!, prefix)
      let u = units.get(key)
      if (!u) {
        const last = segments(prefix).at(-1)?.replace(/!$/, '')
        u = { key, evidenceId: e.id!, prefix, name: last ? `${e.name} › ${last}` : e.name, sources: new Map(), computers: [], unread: [], collected: null, added: e.addedAt }
        units.set(key, u)
      }
      return u
    }
    const logs = (list: FileSequenceStats[], partial?: string) => {
      for (const s of list) {
        const kind = CHANNEL_KIND[String(s.channel ?? '').toLowerCase()]
        const u = unitOf(s.file ?? e.name)
        // a log forwarded from many machines names none of them as the host it came from
        if (/^forwardedevents$/i.test(s.channel ?? '') || (s.computers ?? 1) > 3) continue
        for (const c of s.computerNames?.length ? s.computerNames : s.computer ? [s.computer] : []) if (!u.computers.includes(c)) u.computers.push(c)
        if (s.lastTs != null) u.collected = Math.max(u.collected ?? s.lastTs, s.lastTs)
        if (kind) addSource(u, kind, s.file ?? e.name, s.count ?? 0, partial, s.firstTs, s.lastTs)
      }
    }
    logs(sequences(e.stats?.sequences))
    if (e.format?.startsWith('mde-timeline')) {
      const range = e.stats as { firstTs?: unknown; lastTs?: unknown } | undefined
      addSource(unitOf(''), 'edr', e.name, e.count, undefined, time(range?.firstTs), time(range?.lastTs))
    }
    // an import that stopped is not a package read whole, whatever its members say
    const stopped = e.status !== 'done' ? `its import did not finish (${e.status})` : undefined
    for (const m of coverageMembers(e.stats)) {
      const path = String(m.name ?? '')
      const status = String(m.status)
      const rows = Number(m.count ?? 0)
      if (m.format === 'cab' || m.format === 'archive' || status === 'metadata') continue
      const seqs = sequences(m.sequences)
      // a Defender log is reduced to the lines that name something, which are the ones a check reads
      const note = String(m.note ?? '')
        .split('; ')
        .filter((c) => !/lines read, [\d,]+ kept/.test(c))
        .join('; ')
      const cut = stopped ?? (status === 'error' ? String(m.reason ?? 'not read to the end') : noteLeavesOut(note) ? note : undefined)
      if (seqs.length) {
        // a member's log names its file by the path inside its own archive: the member's path says the whole of it
        logs(
          seqs.map((s) => ({ ...s, file: path })),
          cut,
        )
        continue
      }
      const kind = kindOf(m, path)
      const u = unitOf(path)
      if (!kind) continue
      if (rows > 0 && kind !== 'security-log') addSource(u, kind, path, rows, cut)
      else if (status === 'error' || status === 'skipped') u.unread.push({ kind, file: path, reason: String(m.reason ?? status) })
      else if (status === 'parsed' && (kind === 'temp-files' || kind === 'defender')) addSource(u, kind, path, 0, cut)
    }
    const context = e.stats?.context as { collectedAt?: unknown; host?: unknown } | undefined
    const stated = time(context?.collectedAt)
    const root = units.get(unitKey(e.id, ''))
    // the collection's manifest names its host, where no log's own summary does (a web log, an XML export)
    if (root && !root.computers.length && typeof context?.host === 'string' && context.host) root.computers.push(context.host)
    if (root && stated != null) root.collected = Math.max(root.collected ?? stated, stated)
  }
  return [...units.values()].filter((u) => u.sources.size || u.unread.length)
}

export interface HostUnits {
  key: string
  name: string
  /** where the name comes from: a name read from the archive's file name is a guess, and said to be one */
  named: 'system' | 'log' | 'rows' | 'file'
  units: Unit[]
}

/** The name a package's file has, without what the portal and the browser add to it. */
export function nameFromFile(name: string): string {
  const base = segments(name.split(' › ').at(-1) ?? name).at(-1) ?? name
  return base
    .replace(ARCHIVE, '')
    .replace(/\(\d{1,4}\)$/, '')
    .trimEnd()
    .replace(/[_-]?(investigation[_-]?package|mde[_-]?package|forensics?[_-]?collection).*$/i, '')
}

/**
 * The packages by host. Two hosts of the same short name in different domains stay apart; a package that
 * gives only the short name then joins neither, because nothing says which it is.
 */
export function groupHosts(units: Unit[], systemNames: Map<string, string>, rowNames: Map<string, string>): HostUnits[] {
  const named = units.map((unit) => {
    const system = systemNames.get(unit.key)
    if (system) return { unit, name: system, named: 'system' as const, full: unit.computers.find((c) => c.includes('.') && hostKey(c) === hostKey(system)) ?? system }
    if (unit.computers.length) return { unit, name: unit.computers[0], named: 'log' as const, full: unit.computers[0] }
    const row = rowNames.get(unit.key)
    if (row) return { unit, name: row, named: 'rows' as const, full: row }
    const file = nameFromFile(unit.name)
    return { unit, name: file, named: 'file' as const, full: file }
  })
  const domains = new Map<string, Set<string>>()
  for (const n of named) {
    const full = n.full.toLowerCase()
    if (n.named !== 'file' && full.includes('.')) domains.set(hostKey(full), (domains.get(hostKey(full)) ?? new Set()).add(full))
  }
  const out = new Map<string, HostUnits>()
  const add = (key: string, name: string, how: HostUnits['named'], unit: Unit) => {
    const host = out.get(key) ?? { key, name, named: how, units: [] }
    host.units.push(unit)
    out.set(key, host)
  }
  for (const n of named) {
    if (n.named === 'file') continue
    const short = hostKey(n.full) || n.full.toLowerCase()
    const apart = (domains.get(short)?.size ?? 0) > 1
    add(apart ? n.full.toLowerCase() : short, apart ? n.full : n.name.split('.')[0].toUpperCase(), n.named, n.unit)
  }
  // A file name is a guess. It adds to a host that evidence names, and never joins two packages that name
  // none: "package.zip" and "package (1).zip" are more likely two hosts than one.
  for (const n of named) {
    if (n.named !== 'file') continue
    const known = hostKey(n.full)
    if (known && out.has(known) && out.get(known)!.named !== 'file') {
      out.get(known)!.units.push(n.unit)
      continue
    }
    let key = n.unit.name.toLowerCase()
    for (let i = 2; out.has(key); i++) key = `${n.unit.name.toLowerCase()} ${i}`
    add(key, n.name || n.unit.name, 'file', n.unit)
  }
  return [...out.values()].sort((a, b) => a.name.localeCompare(b.name))
}
