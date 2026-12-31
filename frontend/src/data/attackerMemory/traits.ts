/**
 * What a case, or one of its stories, shows of its attacker: the infrastructure and methods of the
 * records its findings cite. Each trait says how it is known, whether it can be remembered, and why
 * not when it cannot. A value that names the client, its people or its machines is never offered.
 */
import { apiPost } from '../../api/client'
import type { Case, EventRow, Finding, MailRow } from '../../db/schema'
import { getDb } from '../../db/schema'
import type { StoryView } from '../storyDecisions'
import { addressIn, loadAttackerInput, type AttackerInput } from '../exposure/attacker'
import { sessionSources } from '../exposure/fromSessions'
import { tableRows, type RowLoader } from '../findingAnchors'
import { loadSessions, SESSION_RULE, type M365Session } from '../sessions'
import { getSource, type DataSource } from '../source'
import { refRow } from '../stories'
import { commandShape, fileMethod, mailRuleMethod, namedMethod, type Method } from './methods'
import { clientNames } from './names'
import { traitKey, type Trait, type TraitKind } from './store'

/** own, limited, shared: how much it says beside the same trace in another case. out: not to be remembered. */
export type Reach = 'own' | 'limited' | 'shared' | 'out'

export interface Candidate extends Trait {
  reach: Reach
  why: string
  network?: string
  /** the analyst said the record is the attacker's; false: only REMN's findings say so */
  confirmed: boolean
  /** remembered unless the analyst takes it off */
  chosen: boolean
  /** what it was read from, for the page: `event:12` */
  refs: string[]
  /** a caution the analyst reads before remembering it */
  note?: string
}

export interface Reading {
  traits: Candidate[]
  /** what was left out because it names the client: how many, by kind. The values themselves are not listed */
  named: Partial<Record<TraitKind, number>>
  /** the records read, and those the limit left out */
  rows: number
  cut: number
  /** false when the server did not answer: nothing of the network can be remembered then */
  assessed: boolean
}

const ROW_CAP = 4_000
const REFS_KEPT = 20

type Raw = { kind: TraitKind; value: string; ts: number | null; ref: string; confirmed: boolean; doubt?: string; method?: Method }
type Assessed = { kind: TraitKind; value: string; key: string; reach: Reach; why: string; network?: string }
export interface Seen {
  kind: TraitKind
  value: string
  count: number
  first: number | null
  last: number | null
}

/** How infrastructure reads as a link (services/analysis/infrastructure.py), in requests the server takes. */
export async function assess(values: { kind: TraitKind; value: string }[], storeKey?: string): Promise<{ values: Assessed[]; seen: Seen[] }> {
  const out: { values: Assessed[]; seen: Seen[] } = { values: [], seen: [] }
  for (let i = 0; i < values.length; i += 5_000) {
    const slice = values.slice(i, i + 5_000).map(({ kind, value }) => ({ kind, value }))
    const r = await apiPost<typeof out>('/api/infrastructure/assess', { values: slice, ...(storeKey ? { storeKey } : {}) })
    out.values.push(...r.values)
    out.seen.push(...r.seen)
  }
  return out
}

const str = (v: unknown) => (typeof v === 'string' ? v.trim() : '')
const GUID = /[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/gi
const LINK = /\bhttps?:\/\/(?:[^\s/?#"'@]*@)?([^\s/?#"'<>|\\)]+)/gi

/** The strongest digest a record gives of its file. */
function fileHash(row: EventRow): string {
  const listed = new Map(
    str(row.hashes)
      .split(',')
      .map((p) => p.split('=').map((x) => x.trim()) as [string, string])
      .filter((p) => p.length === 2)
      .map(([k, v]) => [k.toUpperCase(), v]),
  )
  return listed.get('SHA256') || str(row.sha256) || listed.get('SHA1') || str(row.sha1) || listed.get('MD5') || str(row.md5)
}

function* fromEvent(row: EventRow): Generator<[TraitKind, string, string?, Method?]> {
  const d = (row.data ?? {}) as Record<string, unknown>
  const web = row.artifactType === 'iis' || row.artifactType === 'web-access'
  // the other addresses and names of a request are the client's own server
  for (const ip of web ? [row.ipAddress] : [row.ipAddress, row.sourceIp, row.destinationIp]) if (str(ip)) yield ['ip', str(ip)]
  if (!web) {
    for (const host of [row.query, row.destinationHostname, /^https?:\/\//i.test(str(row.url)) ? row.url : '']) if (str(host)) yield ['domain', str(host)]
    for (const text of [row.commandLine, row.scriptBlockText, row.serviceFile])
      for (const m of str(text).slice(0, 100_000).matchAll(LINK)) {
        const host = m[1].replace(/:\d+$/, '')
        yield [/^[\d.]+$/.test(host) ? 'ip' : 'domain', host]
      }
  }
  // a hash is of the program the record names: Windows' own says nothing of an attacker
  const program = str(row.image) || str(row.processName) || str(row.path)
  const file = fileMethod(program)
  if (fileHash(row) && (!program || file?.reach === 'limited')) yield ['hash', fileHash(row)]
  for (const p of [program, str(row.targetFilename)]) {
    const m = fileMethod(p)
    if (m) yield ['file', m.value, undefined, m]
  }
  const id = Number(row.eventId)
  const service = id === 7045 || id === 4697 ? namedMethod(row.serviceName) : null
  if (service) yield ['service', service.value, undefined, service]
  const task = [4698, 4702, 106, 140].includes(id) ? namedMethod(row.taskName) : null
  if (task) yield ['task', task.value, undefined, task]
  const shape = commandShape(row.commandLine)
  if (shape) yield ['command', shape.value, undefined, shape]
  const agent = str(d.userAgent) || str(d.UserAgent)
  if (agent) yield ['agent', agent]
  const rule = /inboxrule/i.test(str(row.operation)) ? mailRuleMethod(d.Name) : null
  if (rule) yield ['mailrule', rule.value, undefined, rule]
}

const SENDER = "a sender's domain is often a hacked partner's"
const LINKED = 'a link of the message that no check flagged: it may be a real site'
const PICTURE = /^(?:png|jpe?g|gif|bmp|svg|webp|ico|tiff?)$/i

function* fromMail(row: MailRow): Generator<[TraitKind, string, string?]> {
  if (row.fromDomain) yield ['domain', row.fromDomain, SENDER]
  for (const r of row.replyTo ?? []) if (r.domain && r.domain !== row.fromDomain) yield ['domain', r.domain]
  for (const u of row.urls ?? []) {
    const host = u.host || u.domain
    if (host) yield [/^[\d.]+$/.test(host) ? 'ip' : 'domain', host, u.flags?.length ? undefined : LINKED]
  }
  for (const a of row.attachments ?? []) if (a.sha256 && !a.inline && !PICTURE.test(a.realExt || a.ext || '')) yield ['hash', a.sha256, a.risk >= 40 ? undefined : 'an attachment no check flagged']
  if (row.originIp) yield ['ip', row.originIp, "a mail relay's address"]
}

/** A server case's rows with every field: its lists leave out hashes, scripts and a record's own data. */
const fullRows =
  (source: DataSource): RowLoader =>
  async (table, ids) => {
    const filter = { conditions: [{ field: 'id', op: 'in' as const, value: ids }] }
    const res = table === 'mails' ? await source.searchMails(filter, ids.length) : await source.searchEvents(filter, ids.length, undefined, true)
    return new Map((res.rows as unknown as Record<string, unknown>[]).map((r) => [Number(r.id), r]))
  }

interface Cited {
  source: 'events' | 'mails'
  id: number
  confirmed: boolean
}

/** The records that show the attacker: what flagged them, and whether the analyst said so. */
export function citedRows(story: StoryView | null, stories: StoryView[], findings: Finding[]): Cited[] {
  const byKey = new Map(findings.map((f) => [f.key, f]))
  const out = new Map<string, Cited>()
  const add = (source: 'events' | 'mails', id: number, confirmed: boolean) => {
    const key = `${source}:${id}`
    const had = out.get(key)
    if (had) had.confirmed ||= confirmed
    else out.set(key, { source, id, confirmed })
  }
  const live = (f: Finding | undefined) => !!f && f.status !== 'false_positive'
  const fromStory = (v: StoryView) => {
    if (v.call?.verdict === 'benign' || v.call?.verdict === 'false_positive') return
    for (const step of v.story.steps) {
      const call = v.steps.get(step.id)?.verdict
      const flags = step.findings.map((f) => (f.key ? byKey.get(f.key) : undefined)).filter(live)
      if (call === 'disputed' || (!flags.length && call !== 'confirmed')) continue
      const sure = call === 'confirmed' || v.call?.verdict === 'confirmed' || flags.some((f) => f!.status === 'escalated')
      for (const ref of step.refs) {
        const r = refRow(ref)
        if (r) add(r.source, r.id, sure)
      }
    }
  }
  if (story) fromStory(story)
  else {
    for (const v of stories) if (v.call?.verdict === 'confirmed') fromStory(v)
    for (const f of findings)
      if (f.status === 'escalated' || (f.status !== 'false_positive' && ['high', 'critical'].includes(f.severityOverride ?? f.severity)))
        for (const id of f.refs) add(f.source, id, f.status === 'escalated')
  }
  // the confirmed ones first: a limit cuts what is only proposed
  return [...out.values()].sort((a, b) => Number(b.confirmed) - Number(a.confirmed))
}

const SURE_TECHNIQUES = /^T\d{4}(?:\.\d{3})?$/

/** Read what the subject shows of its attacker. */
export async function readTraits(kase: Case, story: StoryView | null, stories: StoryView[]): Promise<Reading> {
  const db = getDb()
  const caseId = kase.id!
  const findings = await db.findings.where('caseId').equals(caseId).toArray()
  const cited = citedRows(story, stories, findings)
  const read = cited.slice(0, ROW_CAP)
  const load = kase.storage === 'server' ? fullRows(getSource(kase)) : tableRows({ events: db.events, mails: db.mails } as never)
  const raws: Raw[] = []
  const apps = new Set<string>()
  const consents: { guids: string[]; raw: Omit<Raw, 'kind' | 'value'> }[] = []
  let rows = 0
  for (const source of ['events', 'mails'] as const) {
    const of = read.filter((c) => c.source === source)
    for (let i = 0; i < of.length; i += 500) {
      const slice = of.slice(i, i + 500)
      const got = await load(
        source,
        slice.map((c) => c.id),
      )
      for (const c of slice) {
        const row = got.get(c.id) as (EventRow & MailRow) | undefined
        if (!row) continue
        rows++
        const base = { ts: (source === 'mails' ? row.date : row.ts) ?? null, ref: `${source === 'mails' ? 'mail' : 'event'}:${c.id}`, confirmed: c.confirmed }
        for (const [kind, value, doubt, method] of source === 'mails' ? (fromMail(row) as Generator<[TraitKind, string, string?, Method?]>) : fromEvent(row))
          raws.push({ ...base, kind, value, doubt, method })
        if (source !== 'events') continue
        const d = (row.data ?? {}) as Record<string, unknown>
        for (const k of ['appId', 'AppId', 'ApplicationId', 'ClientAppId', 'ClientApplicationId', 'AppAccessContext.ClientAppId'])
          for (const g of str(d[k]).match(GUID) ?? []) apps.add(g.toLowerCase())
        if (/^consent to application/i.test(str(row.operation))) consents.push({ guids: [d.Target, d.ObjectId, row.objectName].flatMap((v) => str(v).match(GUID) ?? []), raw: base })
      }
    }
  }
  // a consent names the application and objects of the client's own directory side by side: only an id
  // that some record signs in with is an application's
  for (const c of consents) for (const g of c.guids) if (apps.has(g.toLowerCase())) raws.push({ ...c.raw, kind: 'app', value: g })

  const input = await loadAttackerInput(caseId)
  const { sessions = [], quiet = [] } = (await loadSessions(caseId)) ?? {}
  const inScope = (s: M365Session) => s.verdict === 'attacker' && (!story || story.story.findings.some((k) => k.startsWith(`${SESSION_RULE}|${s.id}`)))
  const techniques = new Map<string, boolean>()
  for (const s of sessionSources(sessions.filter(inScope), [...sessions, ...quiet])) {
    const { start, end, since, until, how } = s.session
    const base = { ref: `event:${s.session.rowIds[0]}`, confirmed: s.sessions.some((x) => input.sessions.includes(x)) || s.addresses.some((ip) => addressIn(ip, input.addresses)) }
    for (const ip of s.addresses) for (const ts of [since ?? start, until ?? end]) raws.push({ ...base, kind: 'ip', value: ip, ts })
    for (const p of s.session.places) if (p.role !== 'owner' && p.userAgent) raws.push({ ...base, kind: 'agent', value: p.userAgent, ts: p.first })
    if (how) raws.push({ ...base, kind: 'access', value: how, ts: start, method: { value: how, reach: 'shared', why: 'many intruders take sessions this way' } })
  }
  // what the analyst named on the Mailbox exposure page
  for (const ip of input.addresses) if (!ip.includes('/') && (!story || story.story.ips.includes(ip))) raws.push({ kind: 'ip', value: ip, ts: story?.story.start ?? null, ref: '', confirmed: true })
  if (!story) for (const app of input.apps) raws.push({ kind: 'app', value: app, ts: null, ref: '', confirmed: true })
  const inStory = story ? new Set(story.story.findings) : null
  for (const f of findings)
    if (f.status !== 'false_positive' && (inStory ? inStory.has(f.key) : f.status === 'escalated' || ['high', 'critical'].includes(f.severityOverride ?? f.severity)))
      for (const t of f.attack) if (SURE_TECHNIQUES.test(t)) techniques.set(t, (techniques.get(t) ?? false) || f.status === 'escalated' || story?.call?.verdict === 'confirmed')
  for (const [t, confirmed] of techniques)
    raws.push({ kind: 'technique', value: t, ts: story?.story.start ?? null, ref: '', confirmed, method: { value: t, reach: 'shared', why: 'most intrusions share techniques' } })

  return { ...(await judge(kase, raws, input)), rows, cut: cited.length - read.length }
}

/** Give each raw value the key it is compared by and what it is worth, and leave out what names the client. */
async function judge(kase: Case, raws: Raw[], input: AttackerInput): Promise<Pick<Reading, 'traits' | 'named' | 'assessed'>> {
  const net = raws.filter((r) => !r.method)
  const distinct = [...new Map(net.map((r) => [`${r.kind}|${r.value}`, { kind: r.kind, value: r.value }])).values()]
  let known = new Map<string, Assessed>()
  let assessed = true
  try {
    known = new Map((distinct.length ? await assess(distinct) : { values: [] }).values.map((a) => [`${a.kind}|${a.value}`, a]))
  } catch {
    assessed = false
  }
  const own = [...kase.settings.internalIps, ...input.ownerAddresses]
  const names = await clientNames(
    kase,
    distinct.filter((d) => d.kind === 'domain').map((d) => d.value),
  )
  const by = new Map<string, Candidate & { doubted: boolean }>()
  const named: Partial<Record<TraitKind, Set<string>>> = {}
  for (const r of raws) {
    const a: Assessed | undefined = r.method ? { kind: r.kind, value: r.value, key: r.method.value, reach: r.method.reach, why: r.method.why } : known.get(`${r.kind}|${r.value}`)
    if (!a || a.reach === 'out' || !a.key) continue
    if (r.kind === 'ip' && addressIn(a.key, own)) continue
    if (!['ip', 'hash', 'app', 'technique', 'access'].includes(r.kind) && names(a.key)) {
      ;(named[r.kind] ??= new Set()).add(a.key)
      continue
    }
    const k = traitKey({ kind: r.kind, value: a.key })
    let c = by.get(k)
    if (!c)
      by.set(k, (c = { kind: r.kind, value: a.key, first: r.ts, last: r.ts, reach: a.reach, why: a.why, network: a.network, confirmed: false, chosen: false, refs: [], doubted: true, note: r.doubt }))
    if (r.ts != null) {
      c.first = c.first == null ? r.ts : Math.min(c.first, r.ts)
      c.last = c.last == null ? r.ts : Math.max(c.last, r.ts)
    }
    c.confirmed ||= r.confirmed
    // one record that shows it without a doubt is enough
    if (!r.doubt) {
      c.doubted = false
      c.note = undefined
    }
    if (r.ref && c.refs.length < REFS_KEPT && !c.refs.includes(r.ref)) c.refs.push(r.ref)
  }
  const traits = [...by.values()].map(({ doubted, ...c }): Candidate => ({ ...c, chosen: c.confirmed && !doubted && (c.reach !== 'shared' || c.kind === 'technique' || c.kind === 'access') }))
  const order: Reach[] = ['own', 'limited', 'shared', 'out']
  traits.sort((a, b) => Number(b.confirmed) - Number(a.confirmed) || order.indexOf(a.reach) - order.indexOf(b.reach) || a.kind.localeCompare(b.kind) || a.value.localeCompare(b.value))
  return { traits, assessed, named: Object.fromEntries(Object.entries(named).map(([k, v]) => [k, v.size])) }
}
