/**
 * A case beside what is remembered of earlier ones. A match is a set of traces found in both, and how
 * surely they point to one attacker: what strangers share never makes a link, however much of it
 * there is, and one trace alone never makes a strong one.
 */
import { ATTACKER_LAST_KEY, getDb, type Case } from '../../db/schema'
import { assess, type Reach, type Reading, type Seen } from './traits'
import { evidenceDigest, loadMemory, loadShared, traitKey, type Link, type Remembered, type Trait, type TraitKind } from './store'

export type Strength = 'strong' | 'possible' | 'weak'

export interface Hit {
  kind: TraitKind
  value: string
  /** what it counts for in this match, after its age and the analyst's word on it */
  counts: Reach
  why: string
  network?: string
  /** `finding`: a finding of this case rests on it. `records`: the case holds it and no finding cites it */
  where: 'finding' | 'records'
  refs: string[]
  seen?: number
  first: number | null
  last: number | null
  before: { first: number | null; last: number | null }
}

export interface Match {
  record: Remembered
  /** the earlier case's name, for the analyst on this machine only; null once it was deleted */
  caseName: string | null
  strength: Strength
  /** what the strength rests on, in a sentence */
  basis: string
  /** the traces that count, then those that do not */
  hits: Hit[]
  /** techniques both show, which count for nothing */
  techniques: { shared: string[]; here: number }
  sameEvidence: number
  sameOrganisation: boolean
  link: Link | null
}

export interface Comparison {
  matches: Match[]
  /** the records compared: every one but this case's own */
  compared: number
  /** false when the server did not answer: addresses and domains were not weighed, so none counts */
  assessed: boolean
}

const DAY = 86_400_000
/** past these, an address or a name may have changed hands */
const ADDRESS_DAYS = 90
const DOMAIN_DAYS = 365

const FAMILY: Record<TraitKind, 'network' | 'files' | 'client' | 'method' | null> = {
  ip: 'network',
  domain: 'network',
  hash: 'files',
  file: 'files',
  app: 'client',
  agent: 'client',
  service: 'method',
  task: 'method',
  command: 'method',
  mailrule: 'method',
  technique: null,
  access: null,
}
const FAMILY_LABEL = { network: 'its network', files: 'its files', client: 'its client application', method: 'its way of working' }

/** Days between two periods; 0 when they meet, null when one has no date. */
function apart(a: { first: number | null; last: number | null }, b: { first: number | null; last: number | null }): number | null {
  if (a.first == null || a.last == null || b.first == null || b.last == null) return null
  return Math.max(0, Math.floor((Math.max(a.first, b.first) - Math.min(a.last, b.last)) / DAY))
}

/** What a set of traces comes to. Two traces of one family (a file and its name) are one sign, not two. */
export function strengthOf(hits: Pick<Hit, 'kind' | 'counts'>[]): { strength: Strength; basis: string } {
  const best = new Map<keyof typeof FAMILY_LABEL, 'own' | 'limited'>()
  for (const h of hits) {
    const family = FAMILY[h.kind]
    if (!family || (h.counts !== 'own' && h.counts !== 'limited')) continue
    if (h.counts === 'own' || !best.has(family)) best.set(family, h.counts)
  }
  const families = [...best.keys()].map((f) => FAMILY_LABEL[f])
  const own = [...best.values()].includes('own')
  if (families.length > 1 && own) return { strength: 'strong', basis: `traces of different kinds point the same way: ${families.join(' and ')}` }
  if (families.length > 1) return { strength: 'possible', basis: `${families.join(' and ')} agree, and none of the traces is one attacker's alone` }
  if (own) return { strength: 'possible', basis: `one kind of trace, ${families[0]}: a kit or a server can be sold or shared` }
  if (families.length) return { strength: 'weak', basis: `one trace, ${families[0]}, which chance could explain` }
  return { strength: 'weak', basis: 'only services and habits many attackers share' }
}

/** The values a browser case holds, as `recall` reads them in a server case's store. */
export async function recallLocal(caseId: number, values: { kind: TraitKind; value: string }[]): Promise<Seen[]> {
  const db = getDb()
  const found = new Map<string, Seen>()
  const add = (kind: TraitKind, value: string, i: { count: number; firstSeen: number | null; lastSeen: number | null }) => {
    const s = found.get(`${kind}|${value}`) ?? { kind, value, count: 0, first: null, last: null }
    s.count += i.count
    if (i.firstSeen != null) s.first = s.first == null ? i.firstSeen : Math.min(s.first, i.firstSeen)
    if (i.lastSeen != null) s.last = s.last == null ? i.lastSeen : Math.max(s.last, i.lastSeen)
    found.set(`${kind}|${value}`, s)
  }
  const exact = values.filter((v) => v.kind === 'ip' || v.kind === 'hash')
  for (const i of await db.iocs
    .where('[caseId+kind+value]')
    .anyOf(exact.map((v) => [caseId, v.kind, v.value]))
    .toArray())
    add(i.kind as TraitKind, i.value, i)
  const domains = new Set(values.filter((v) => v.kind === 'domain').map((v) => v.value))
  if (!domains.size) return [...found.values()]
  const under = (host: string) => {
    const labels = host.split('.')
    for (let n = 0; n < labels.length; n++) if (domains.has(labels.slice(n).join('.'))) return labels.slice(n).join('.')
    return null
  }
  // a mail's link gives its domain apart; an event's stays in the link
  for (const kind of ['domain', 'url'] as const) {
    const before = new Set(found.keys())
    await db.iocs
      .where('[caseId+kind]')
      .equals([caseId, kind])
      .each((i) => {
        const host = kind === 'url' ? (/^[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@]*@)?([^/?#:]+)/i.exec(i.value)?.[1] ?? '').toLowerCase() : i.value
        const key = under(host)
        if (key && (kind === 'domain' || !before.has(`domain|${key}`))) add('domain', key, i)
      })
  }
  return [...found.values()]
}

const months = (days: number) => (days < 60 ? `${days} days` : `${Math.round(days / 30)} months`)

/** The case's organisation, to tell an earlier case of the same client. Read from both cases, never kept. */
const organisation = (k: Case) => new Set(k.settings.internalDomains.map((d) => d.toLowerCase().replace(/^[@*.]+/, '')).filter(Boolean))

/** Compare a case with the memory. `own` is the record this subject is remembered as. */
export async function compare(kase: Case, reading: Pick<Reading, 'traits'>, own: string | null): Promise<Comparison> {
  const db = getDb()
  const caseId = kase.id!
  const records = (await loadMemory()).filter((r) => r.caseId !== caseId && r.id !== own)
  const shared = await loadShared()
  const here = new Map(reading.traits.map((t) => [traitKey(t), t]))
  const infra = [...new Map(records.flatMap((r) => r.traits.filter((t) => ['ip', 'domain', 'hash', 'app', 'agent'].includes(t.kind)).map((t) => [traitKey(t), t] as const))).values()]
  let assessed = true
  let worth = new Map<string, { reach: Reach; why: string; network?: string }>()
  let seen: Seen[] = []
  if (infra.length) {
    const server = kase.storage === 'server' ? kase.serverKey : undefined
    try {
      const r = await assess(infra, server)
      worth = new Map(r.values.map((v) => [`${v.kind}|${v.value}`, v]))
      seen = r.seen
    } catch (e) {
      // a server case cannot be searched without its server; what the page has read still compares
      if (server) throw e
      assessed = false
    }
    if (!server) seen = await recallLocal(caseId, infra)
  }
  const held = new Map(seen.map((s) => [`${s.kind}|${s.value}`, s]))

  const files = (await db.evidence.where('caseId').equals(caseId).toArray()).map((e) => e.sha256Client || e.sha256Server || '').filter(Boolean)
  const cases = new Map((await db.cases.toArray()).map((c) => [c.id!, c]))
  const org = organisation(kase)
  const matches: Match[] = []
  for (const record of records) {
    const hits: Hit[] = []
    for (const t of record.traits) {
      if (t.kind === 'technique') continue
      const k = traitKey(t)
      const mine = here.get(k)
      const found = held.get(k)
      if (!mine && !found) continue
      const base = worth.get(k) ?? (mine && FAMILY[t.kind] !== 'network' ? mine : null) ?? { reach: 'shared' as Reach, why: 'not weighed: the server did not answer' }
      const span = { first: least(mine?.first, found?.first), last: most(mine?.last, found?.last) }
      const [counts, why] = weigh(t, base, span, shared.has(k))
      hits.push({
        kind: t.kind,
        value: t.value,
        counts,
        why,
        network: base.network,
        where: mine ? 'finding' : 'records',
        refs: mine?.refs ?? [],
        seen: found?.count,
        ...span,
        before: { first: t.first, last: t.last },
      })
    }
    const past = record.traits.filter((t) => t.kind === 'technique')
    const techniques = { shared: past.map((t) => t.value).filter((v) => here.has(`technique|${v}`)), here: reading.traits.filter((t) => t.kind === 'technique').length }
    const mark = record.links[caseId] ?? null
    // techniques alone are no match: every intrusion would be one
    if (!hits.length && !mark) continue
    const rank: Reach[] = ['own', 'limited', 'shared', 'out']
    hits.sort((a, b) => rank.indexOf(a.counts) - rank.indexOf(b.counts) || a.kind.localeCompare(b.kind))
    const digests = await Promise.all(files.map((f) => evidenceDigest(record.id, f)))
    const earlier = record.caseId != null ? cases.get(record.caseId) : undefined
    matches.push({
      record,
      caseName: earlier?.name ?? null,
      ...strengthOf(hits),
      hits,
      techniques,
      sameEvidence: new Set(digests.filter((d) => record.evidence.includes(d))).size,
      sameOrganisation: !!earlier && [...organisation(earlier)].some((d) => org.has(d)),
      link: mark,
    })
  }
  const order: Strength[] = ['strong', 'possible', 'weak']
  matches.sort((a, b) => Number(a.link === 'different') - Number(b.link === 'different') || order.indexOf(a.strength) - order.indexOf(b.strength) || b.hits.length - a.hits.length)
  return { matches, compared: records.length, assessed }
}

const least = (a?: number | null, b?: number | null) => (a == null ? (b ?? null) : b == null ? a : Math.min(a, b))
const most = (a?: number | null, b?: number | null) => (a == null ? (b ?? null) : b == null ? a : Math.max(a, b))

function weigh(t: Trait, base: { reach: Reach; why: string }, now: { first: number | null; last: number | null }, saidShared: boolean): [Reach, string] {
  if (saidShared) return ['shared', 'you said strangers share it']
  if (base.reach !== 'own' && base.reach !== 'limited') return ['shared', base.why]
  const days = apart(t, now)
  if (t.kind === 'ip' && (days == null || days > ADDRESS_DAYS))
    return ['shared', days == null ? 'an address with no date: it may have changed hands' : `seen ${months(days)} apart: the address may have changed hands`]
  if (t.kind === 'domain' && base.reach === 'own' && (days == null || days > DOMAIN_DAYS))
    return ['limited', days == null ? 'a name with no date: it may have changed hands' : `seen ${months(days)} apart: the name may have been registered again`]
  return [base.reach, base.why]
}

/** What the last comparison came to, for the list of panels: kept apart from the case, which can be exported. */
export interface LastComparison {
  at: number
  strong: number
  possible: number
  undecided: number
  compared: number
  memory: string
}

/** Changes when the memory does. */
export const memoryStamp = (records: Remembered[], caseId: number) =>
  records
    .filter((r) => r.caseId !== caseId)
    .map((r) => `${r.id}:${r.savedAt}:${r.traits.length}`)
    .sort()
    .join(' ')

export async function loadLast(caseId: number, subject: string): Promise<LastComparison | null> {
  const all = (await getDb().kv.get(ATTACKER_LAST_KEY(caseId)))?.value as Record<string, LastComparison> | undefined
  return all?.[subject] ?? null
}

export async function saveLast(caseId: number, subject: string, c: Comparison): Promise<void> {
  const db = getDb()
  const live = c.matches.filter((m) => m.link !== 'different')
  const n = (s: Strength) => live.filter((m) => m.strength === s).length
  const memory = memoryStamp(await loadMemory(), caseId)
  await db.transaction('rw', db.kv, async () => {
    const all = { ...(((await db.kv.get(ATTACKER_LAST_KEY(caseId)))?.value as Record<string, LastComparison> | undefined) ?? {}) }
    all[subject] = { at: Date.now(), strong: n('strong'), possible: n('possible'), undecided: live.filter((m) => m.strength !== 'weak' && !m.link).length, compared: c.compared, memory }
    await db.kv.put({ key: ATTACKER_LAST_KEY(caseId), value: all })
  })
}
