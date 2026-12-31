/**
 * Host checks as data. A check says, for one vulnerability, which hosts are exposed, which updates fix
 * it, what an attack leaves behind and what a package cannot show; assess.ts reads any of them the same
 * way. Those REMN ships are the YAML files in checks/, and an analyst adds one from the Hosts page by
 * pasting the same YAML (docs/fleet.md), so a new vulnerability needs no code.
 */
import yaml from 'js-yaml'
import { getDb } from '../../db/schema'
import { compileCond, type RuleCond } from '../../rules/engine'
import { safeHref } from '../../util/safe'

/** Text the report prints: one string for every language, or one per language. */
export type Say = string | { en: string; fr?: string }
export type Lang = 'en' | 'fr'
export const say = (s: Say | undefined, lang: Lang = 'en'): string => (s == null ? '' : typeof s === 'string' ? s : ((lang === 'fr' ? s.fr : undefined) ?? s.en))

/** What a package may hold, as a check names it. Whether a host has it is read in hosts.ts. */
export const SOURCES = [
  'system',
  'process',
  'service',
  'task',
  'connection',
  'account',
  'autorun',
  'program',
  'temp-files',
  'defender',
  'security-log',
  'system-log',
  'process-audit',
  'object-audit',
  'sysmon',
  'edr',
  'iis-log',
] as const
export type SourceKind = (typeof SOURCES)[number]

export interface Test {
  id: string
  title: Say
  where: RuleCond
}
export interface Trace extends Test {
  /** strong: a match is a trace of compromise; lead: a match is something to read, and proves nothing alone */
  severity: 'strong' | 'lead'
  /** any one of these has to be in the package for the test to say "none seen" */
  needs: SourceKind[]
  explain?: Say
}
export interface Blind extends Test {
  effect: Say
}
export interface Fix {
  kb: string[]
  /** Windows build numbers it applies to (20348 is Windows Server 2022) */
  builds: number[]
  /** why this update alone does not settle it; it then counts as "to confirm" */
  confirm?: Say
}
export interface HostCheck {
  id: string
  title: string
  cves: string[]
  /** the day the fix came out, at midnight UTC: no host had it before */
  released: number
  /** after this day later updates may carry the fix under numbers the check does not list */
  knownUntil: number | null
  references: string[]
  role: Say
  note?: Say
  present: Test[]
  absentWhenRead: SourceKind | null
  restart: boolean
  updates: Fix[]
  noFixBuilds: number[]
  traces: Trace[]
  blind: Blind[]
  collect: SourceKind[]
  ifCompromised?: Say
}

type Raw = Record<string, unknown>
const isObj = (v: unknown): v is Raw => !!v && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Date)
const list = (v: unknown): unknown[] => (v == null ? [] : Array.isArray(v) ? v : [v])

function day(v: unknown): number | null {
  if (v instanceof Date) return v.getTime()
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return null
  const t = Date.parse(`${v}T00:00:00Z`)
  return Number.isFinite(t) ? t : null
}

/** A check from its YAML document, or every reason it is not one. `others` resolves same_as and traces_same_as. */
export function readCheck(doc: unknown, others: Map<string, HostCheck> = new Map()): { check: HostCheck | null; errors: string[] } {
  const errors: string[] = []
  if (!isObj(doc)) return { check: null, errors: ['a check is a YAML mapping'] }
  const id = typeof doc.id === 'string' ? doc.id : ''
  const at = (what: string) => errors.push(`${id || 'check'}: ${what}`)
  if (!/^[a-z0-9][a-z0-9-]{2,80}$/.test(id)) at('id must be lower-case letters, digits and hyphens')
  if (typeof doc.title !== 'string' || !doc.title.trim()) at('title is missing')
  const text = (v: unknown, where: string, required = true): Say => {
    if (typeof v === 'string' && v.trim()) return v
    if (isObj(v) && typeof v.en === 'string' && v.en.trim() && (v.fr === undefined || typeof v.fr === 'string')) return { en: v.en, ...(v.fr ? { fr: v.fr as string } : {}) }
    if (required || v != null) at(`${where} must be a text, or a text per language with "en"`)
    return ''
  }
  const kinds = (v: unknown, where: string): SourceKind[] =>
    list(v).filter((k): k is SourceKind => {
      const ok = SOURCES.includes(k as SourceKind)
      if (!ok) at(`${where} names "${String(k)}", which is none of ${SOURCES.join(', ')}`)
      return ok
    })
  const seen = new Set<string>()
  const test = (v: unknown, where: string): Test => {
    const t = isObj(v) ? v : {}
    const tid = typeof t.id === 'string' && t.id ? t.id : ''
    if (!tid) at(`${where}: a test has no id`)
    else if (seen.has(tid)) at(`${where}: the id "${tid}" is used twice`)
    seen.add(tid)
    // an empty condition matches every row, which would call every host exposed or compromised
    if (!isObj(t.where) || !Object.keys(t.where).length) at(`${where} ${tid}: where is missing`)
    else
      try {
        compileCond(t.where)
      } catch (e) {
        at(`${where} ${tid}: ${(e as Error).message}`)
      }
    return { id: tid, title: text(t.title, `${where} ${tid}: title`), where: (isObj(t.where) ? t.where : {}) as RuleCond }
  }
  const from = (ref: unknown, where: string): HostCheck | null => {
    if (ref == null) return null
    const found = others.get(String(ref))
    if (!found) at(`${where} names "${String(ref)}", which is not a known check`)
    return found ?? null
  }

  const released = day(doc.released)
  if (released == null) at('released must be a date, YYYY-MM-DD')
  const knownUntil = doc.updates_known_until == null ? null : day(doc.updates_known_until)
  if (doc.updates_known_until != null && knownUntil == null) at('updates_known_until must be a date, YYYY-MM-DD')

  const exposure = isObj(doc.exposure) ? doc.exposure : {}
  if (!isObj(doc.exposure)) at('exposure is missing')
  const base = from(exposure.same_as, 'exposure.same_as')
  const present = exposure.present != null ? list(exposure.present).map((t) => test(t, 'exposure')) : (base?.present ?? [])
  if (!present.length && exposure.same_as == null) at('exposure.present needs at least one test')
  const absent = exposure.absent_when_read != null ? (kinds(exposure.absent_when_read, 'exposure.absent_when_read')[0] ?? null) : (base?.absentWhenRead ?? null)

  const fix = isObj(doc.fix) ? doc.fix : {}
  if (!isObj(doc.fix)) at('fix is missing')
  const numbers = (v: unknown, where: string) =>
    list(v).filter((n): n is number => {
      const ok = Number.isInteger(n)
      if (!ok) at(`${where} must be Windows build numbers`)
      return ok
    })
  const updates = list(fix.updates).map((u, i): Fix => {
    const f = isObj(u) ? u : {}
    const kb = list(f.kb).map((k) => String(k).toUpperCase())
    if (!kb.length || kb.some((k) => !/^KB\d{6,8}$/.test(k))) at(`fix.updates ${i + 1}: kb must be update numbers such as KB5000001`)
    const builds = numbers(f.builds, `fix.updates ${i + 1}: builds`)
    if (!builds.length) at(`fix.updates ${i + 1}: builds is missing`)
    return { kb, builds, ...(f.confirm != null ? { confirm: text(f.confirm, `fix.updates ${i + 1}: confirm`) } : {}) }
  })
  if (!updates.length) at('fix.updates needs at least one update')

  const shared = from(doc.traces_same_as, 'traces_same_as')
  const traces: Trace[] = [
    ...(shared?.traces ?? []),
    ...list(doc.traces).map((v): Trace => {
      const t = test(v, 'traces')
      const r = isObj(v) ? v : {}
      if (r.severity !== 'strong' && r.severity !== 'lead') at(`traces ${t.id}: severity must be strong or lead`)
      const needs = kinds(r.needs, `traces ${t.id}: needs`)
      // without it the page could not tell "nothing seen" from "nothing to look in"
      if (!needs.length) at(`traces ${t.id}: needs must name the evidence the test reads`)
      return { ...t, severity: r.severity === 'strong' ? 'strong' : 'lead', needs, ...(r.explain != null ? { explain: text(r.explain, `traces ${t.id}: explain`) } : {}) }
    }),
  ]
  const blind: Blind[] = [...(shared?.blind ?? []), ...list(doc.blind).map((v): Blind => ({ ...test(v, 'blind'), effect: text(isObj(v) ? v.effect : null, 'blind: effect') }))]
  const compromised = doc.if_compromised ?? shared?.ifCompromised
  const note = exposure.note
  const check: HostCheck = {
    id,
    title: String(doc.title ?? ''),
    cves: list(doc.cves).map(String),
    released: released ?? 0,
    knownUntil,
    references: list(doc.references)
      .map(String)
      .filter((u) => safeHref(u)),
    role: exposure.role != null || !base ? text(exposure.role, 'exposure.role') : base.role,
    ...(note != null ? { note: text(note, 'exposure.note') } : {}),
    present,
    absentWhenRead: absent,
    restart: fix.restart !== false,
    updates,
    noFixBuilds: numbers(fix.no_fix_builds, 'fix.no_fix_builds'),
    traces,
    blind,
    collect: kinds(doc.collect, 'collect'),
    ...(compromised != null ? { ifCompromised: text(compromised, 'if_compromised') } : {}),
  }
  return errors.length ? { check: null, errors } : { check, errors }
}

/** Every check in a YAML text of one or more documents. One may build on a check known already or written in the same text. */
export function parseChecks(text: string, known: HostCheck[] = []): { checks: HostCheck[]; errors: string[] } {
  let docs: unknown[]
  try {
    docs = yaml.loadAll(text).filter((d) => d != null)
  } catch (e) {
    return { checks: [], errors: [(e as Error).message] }
  }
  if (!docs.length) return { checks: [], errors: ['no check in this text'] }
  const others = new Map(known.map((c) => [c.id, c]))
  // a document that builds on another is read after it, whatever the order they come in
  const refs = (d: unknown) => (isObj(d) ? [isObj(d.exposure) ? d.exposure.same_as : null, d.traces_same_as].filter((r) => r != null).length : 0)
  const checks: HostCheck[] = []
  const errors: string[] = []
  for (const doc of [...docs].sort((a, b) => refs(a) - refs(b))) {
    const r = readCheck(doc, others)
    errors.push(...r.errors)
    if (!r.check) continue
    if (checks.some((c) => c.id === r.check!.id)) errors.push(`${r.check.id}: two checks have this id`)
    checks.push(r.check)
    others.set(r.check.id, r.check)
  }
  return { checks, errors }
}

const FILES = import.meta.glob('./checks/*.yaml', { query: '?raw', import: 'default', eager: true }) as Record<string, string>

let bundled: { checks: HostCheck[]; errors: string[] } | null = null
/** The checks REMN ships, newest fix first. */
export function bundledChecks(): { checks: HostCheck[]; errors: string[] } {
  if (!bundled) {
    const r = parseChecks(Object.values(FILES).join('\n---\n'))
    bundled = { errors: r.errors, checks: r.checks.sort((a, b) => b.released - a.released || a.id.localeCompare(b.id)) }
  }
  return bundled
}

/** kv key of the checks the analyst added in this browser: one text per check, used in every case */
const CUSTOM_KEY = 'hostChecks'

export async function loadChecks(): Promise<{ checks: HostCheck[]; custom: Record<string, string>; errors: string[] }> {
  const own = (await getDb().kv.get(CUSTOM_KEY))?.value as Record<string, string> | undefined
  const custom = isObj(own) ? (own as Record<string, string>) : {}
  const base = bundledChecks()
  const checks = [...base.checks]
  const errors = [...base.errors]
  for (const text of Object.values(custom)) {
    const r = parseChecks(String(text), checks)
    errors.push(...r.errors)
    checks.unshift(...r.checks)
  }
  return { checks, custom, errors }
}

/** Keep the checks of a text. One of REMN's own cannot be replaced: a changed copy takes an id of its own. */
export async function addCustomChecks(text: string): Promise<{ added: string[]; errors: string[] }> {
  const { checks, custom } = await loadChecks()
  const shipped = new Set(bundledChecks().checks.map((c) => c.id))
  const r = parseChecks(text, checks)
  const errors = [...r.errors, ...r.checks.filter((c) => shipped.has(c.id)).map((c) => `${c.id}: REMN ships a check with this id, give yours another`)]
  if (errors.length) return { added: [], errors }
  const next = { ...custom }
  const ids = new Set(r.checks.map((c) => c.id))
  for (const [key, t] of Object.entries(next)) if (parseChecks(t, checks).checks.some((c) => ids.has(c.id))) delete next[key]
  next[r.checks.map((c) => c.id).join('+')] = text
  await getDb().kv.put({ key: CUSTOM_KEY, value: next })
  return { added: [...ids], errors: [] }
}

export async function removeCustomCheck(id: string): Promise<void> {
  const { custom } = await loadChecks()
  const next = Object.fromEntries(Object.entries(custom).filter(([key]) => !key.split('+').includes(id)))
  await getDb().kv.put({ key: CUSTOM_KEY, value: next })
}
