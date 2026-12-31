/**
 * What a signed report file holds of a case: the report as it prints, each thing it claims, and the
 * records each claim rests on as the case holds them, so a reader can check one against the other
 * (docs/verifiable-report.md). It reads the case and changes nothing in it.
 */
import { headlessReport } from '../../views/report/headless'
import { ruleReadFields, type Rule } from '../../rules/engine'
import type { SettingsLike } from '../../rules/filter'
import type { Case, Evidence, Finding } from '../../db/schema'
import { caseNames, CHECKED_ROWS, namedValues, readRows, rowText } from '../claims'
import { holdsFiles, packageCoverageIssues } from '../packageCoverage'
import { loadAnswers, resolveCitation } from '../questions/answers'
import { recordRef } from '../recordKeys'
import { buildReportHtml, computeVerdict, conclusionParts, evidenceIssue, type ReportData } from '../reportHtml'
import { reportText } from '../reportText'
import { effectiveSeverity, type ReportSettings } from '../review'
import { loadRules, settingsForRules } from '../rules'
import { getSource, type DataSource } from '../source'
import type { SigningKey } from './key'
import { FORMAT, VERSION, writeFile, type FindingClaim, type JudgementClaim, type Payload, type QuotedFile, type QuotedRecord, type SequenceClaim, type SignedClaim, type TextClaim } from './format'
import { sign } from './signature'

type Row = Record<string, unknown>
type Source = 'events' | 'mails'

export interface BuildOptions {
  /** quote the bodies of the messages that a rule read; left out, the claim says it was not checked against them */
  bodies: boolean
  /** settings of the report for this file only (its language, its severity floor) */
  change?: Partial<ReportSettings>
  /** the pictures of the chains, which only a page can draw */
  graphs?: (data: ReportData) => ReportData['graphs']
  onProgress?: (text: string) => void
}

/** The parts of a row that are REMN's own bookkeeping, or said by the record's place. */
const INTERNAL = new Set(['id', 'caseId', 'evidenceId', 'recordKind', 'parserVersion', 'packageId', 'sourceFile', 'sourceSha256', 'sourceIndex', 'memberIndex', 'mailId', 'reputation'])
/** What a message says of itself; the rest of a mail row is REMN's assessment, quoted when a rule reads it. */
const MAIL_FIELDS = ['subject', 'date', 'dateIso', 'fromName', 'fromAddr', 'replyTo', 'returnPath', 'to', 'cc', 'bcc', 'messageId', 'originIp', 'folder']
const BODY_FIELDS = ['bodyText', 'bodyHtml', 'headersText', 'visibleText', 'attachmentText']
/** steps of one story or chain that are quoted */
const MAX_STEPS = 200

/** The rows the claims need, each read whole once. */
class Quotes {
  readonly files: QuotedFile[] = []
  readonly records: QuotedRecord[] = []
  private readonly rows = new Map<string, Row | null>()
  private readonly numbers = new Map<string, number>()
  private readonly fileOf = new Map<string, number>()

  constructor(
    private readonly source: DataSource,
    private readonly evidence: Map<number, Evidence>,
    private readonly bodies: boolean,
    /** the fields the rules read, by the row they are read from */
    private readonly read: Map<string, Set<string>>,
  ) {}

  async load(source: Source, ids: number[], onProgress: (n: number) => void): Promise<void> {
    const wanted = [...new Set(ids)].filter((id) => Number.isInteger(id) && !this.rows.has(`${source}:${id}`))
    let next = 0
    // a few at a time: a server case is one request a row
    await Promise.all(
      Array.from({ length: 8 }, async () => {
        while (next < wanted.length) {
          const id = wanted[next++]
          if (next % 50 === 0) onProgress(next)
          if (source === 'events') this.rows.set(`events:${id}`, ((await this.source.getEvent(id)) as Row | null) ?? null)
          else {
            const m = await this.source.getMail(id)
            this.rows.set(`mails:${id}`, m ? { ...m.row, ...(m.body ?? {}) } : null)
          }
        }
      }),
    )
  }

  /** The number of a row in the file, quoting it the first time; 0 when the case no longer holds it. */
  ref(source: Source, id: number): number {
    const key = `${source}:${id}`
    const row = this.rows.get(key)
    if (!row) return 0
    let n = this.numbers.get(key)
    if (!n) {
      n = this.records.push(this.quote(source, row, this.read.get(key)))
      this.numbers.set(key, n)
    }
    return n
  }

  private quote(source: Source, row: Row, read = new Set<string>()): QuotedRecord {
    const evidence = this.evidence.get(Number(row.evidenceId))
    const fields: Row = {}
    const withheld: string[] = []
    for (const [k, v] of Object.entries(row)) {
      if (v == null || v === '' || INTERNAL.has(k)) continue
      if (BODY_FIELDS.includes(k)) {
        if (!read.has(k)) continue
        if (this.bodies) fields[k] = v
        else withheld.push(k)
      } else if (k === 'raw' ? read.has(k) : source === 'events' || MAIL_FIELDS.includes(k) || read.has(k)) fields[k] = v
    }
    if (source === 'mails' && Array.isArray(row.attachments) && row.attachments.length && !fields.attachments)
      fields.attachments = (row.attachments as Row[]).map(({ name, size, sha256 }) => ({ name, size, sha256 }))
    return { source, file: this.file(row, evidence), at: recordRef(row, source, evidence).at, fields, ...(withheld.length && { withheld }) }
  }

  private file(row: Row, evidence?: Evidence): number {
    const name = evidence?.name ?? '?'
    const sha256 = evidence?.sha256Client ?? evidence?.sha256Server ?? null
    const member = typeof row.sourceFile === 'string' && row.sourceFile && row.sourceFile !== name ? row.sourceFile : undefined
    const memberSha256 = typeof row.sourceSha256 === 'string' && row.sourceSha256 !== sha256 ? row.sourceSha256 : undefined
    const key = JSON.stringify([name, sha256, member, memberSha256])
    let at = this.fileOf.get(key)
    if (at === undefined) {
      at = this.files.push({ name, sha256, ...(member && { member }), ...(memberSha256 && { memberSha256 }) }) - 1
      this.fileOf.set(key, at)
    }
    return at
  }
}

/** Only the settings these rules name: a list of a client's administrators no rule here read is not in the file. */
function settingsRead(all: SettingsLike, rules: Rule[]): SettingsLike {
  const text = JSON.stringify(rules)
  const camel = (k: string) => k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase())
  return Object.fromEntries(Object.entries(all).filter(([k]) => k === 'businessHours' || k === 'weekendDays' || text.includes(k) || text.includes(camel(k)))) as SettingsLike
}

/** For each value, the first row that holds it. */
function holders(values: string[], rows: Map<number, Row>): number[] {
  const texts = [...rows].map(([id, r]) => [id, rowText(r)] as const)
  return [...new Set(values.flatMap((v) => texts.find(([, t]) => t.includes(v))?.[0] ?? []))]
}

type Ids = Record<Source, number[]>
const none = (): Ids => ({ events: [], mails: [] })
const rowOf = (ref: string): { source: Source; id: number } | null => {
  const m = /^(event|mail):(\d+)$/.exec(ref)
  return m ? { source: m[1] === 'event' ? 'events' : 'mails', id: Number(m[2]) } : null
}

/** A claim whose records are still named by their row in the case. */
type Draft = { claim: SignedClaim; cites: { source: Source; id: number }[] }

export async function buildPayload(kase: Case, key: Pick<SigningKey, 'signer' | 'fingerprint'>, options: BuildOptions): Promise<Payload> {
  const say = options.onProgress ?? (() => undefined)
  say('assembling the report')
  const now = Date.now()
  const data = await headlessReport(kase, options.change, now)
  if (options.graphs) data.graphs = options.graphs(data)
  const words = reportText(data.settings.language)
  const source = getSource(kase)
  const evidence = new Map(data.evidence.map((e) => [e.id!, e]))
  const loaded = new Map((await loadRules(kase.id!)).filter((r) => !r.error).map((r) => [r.rule.id, r.rule]))
  const names = caseNames(data.findings)

  const drafts: Draft[] = []
  const add = (
    prefix: string,
    claim: Omit<FindingClaim, 'id' | 'refs' | 'cited'> | Omit<TextClaim, 'id' | 'refs' | 'cited'> | Omit<JudgementClaim, 'id' | 'refs' | 'cited'> | Omit<SequenceClaim, 'id' | 'refs' | 'cited'>,
    cites: Draft['cites'],
    cited = cites.length,
  ) => {
    const id = `${prefix}${drafts.filter((d) => d.claim.id.startsWith(prefix)).length + 1}`
    drafts.push({ claim: { ...claim, id, refs: [], cited } as SignedClaim, cites })
    return id
  }

  say('reading the claims')
  const claimOf = new Map<Finding, string>()
  const read = new Map<string, Set<string>>()
  const rules: Record<string, Rule> = {}
  for (const f of data.findings) {
    const cites = f.refs.slice(0, CHECKED_ROWS).map((id) => ({ source: f.source, id }))
    const rule = loaded.get(f.ruleId)
    if (rule) {
      rules[f.ruleId] = rule
      for (const c of cites) {
        const at = `${c.source}:${c.id}`
        const fields = read.get(at) ?? new Set<string>()
        for (const x of ruleReadFields(rule)) fields.add(x.split('.')[0])
        read.set(at, fields)
      }
    }
    // a value the finding names is quoted from the record it was read in
    for (const c of cites) for (const k of Object.keys(f.entities ?? {})) read.set(`${c.source}:${c.id}`, (read.get(`${c.source}:${c.id}`) ?? new Set()).add(k.split('.')[0]))
    const { title, description, status, ruleId, ts, entities } = f
    claimOf.set(f, add('F', { kind: 'finding', title, description, severity: effectiveSeverity(f), status, ruleId, source: f.source, ts, entities: entities ?? {} }, cites, f.refs.length))
  }
  const byKey = new Map(data.findings.map((f) => [f.key, claimOf.get(f)!]))
  const claimsOf = (findings: Finding[]) => findings.flatMap((f) => byKey.get(f.key) ?? [])

  // what a story and a chain say happened, step by step
  const storyClaim = new Map<string, string>()
  for (const { story, key: k } of data.stories ?? []) {
    const steps = story.steps.slice(0, MAX_STEPS)
    const cites = steps.map((s) => rowOf(s.id) ?? { source: s.source, id: -1 })
    storyClaim.set(
      k,
      add(
        'S',
        { kind: 'sequence', about: 'story', title: story.title, steps: steps.map((s) => ({ title: s.title, ts: s.ts, host: s.host ?? undefined, ip: s.ip ?? undefined, ref: 0 })) },
        cites,
        story.steps.length,
      ),
    )
  }
  const chainClaim = new Map<string, string>()
  const chainTitle = (c: ReportData['chains'][number]) => c.identityLabel || c.summary || c.id
  for (const c of data.settings.includeChains === false ? [] : data.chains) {
    const steps = c.steps.slice(0, MAX_STEPS)
    const cites = steps.map((s) => ({ source: s.source, id: s.id ?? s.refs?.[0] ?? -1 }))
    chainClaim.set(
      c.id,
      add(
        'S',
        { kind: 'sequence', about: 'chain', title: chainTitle(c), steps: steps.map((s) => ({ title: s.title, ts: s.ts, host: s.computer ?? undefined, ip: s.ipAddress ?? undefined, ref: 0 })) },
        cites,
        c.steps.length,
      ),
    )
  }

  // what was written about them
  const rowsFor = async (ids: Ids, values: string[]): Promise<Draft['cites']> => {
    if (!values.length) return []
    const [events, mails] = [await readRows(source, 'events', ids.events), await readRows(source, 'mails', ids.mails)]
    const inEvents = holders(values, events)
    const left = values.filter((v) => !inEvents.some((id) => rowText(events.get(id)!).includes(v)))
    return [...inEvents.map((id) => ({ source: 'events' as const, id })), ...holders(left, mails).map((id) => ({ source: 'mails' as const, id }))]
  }
  for (const c of data.chains) {
    const r = data.reviews[c.id]
    if (!r?.narrative?.trim()) continue
    const ids = none()
    if (c.seed) ids[c.seed.source ?? 'mails'].push(c.seed.id)
    for (const s of c.steps) ids[s.source].push(...(s.id != null ? [s.id] : []), ...(s.refs ?? []).slice(0, CHECKED_ROWS))
    add('T', { kind: 'text', about: { kind: 'chain', title: chainTitle(c) }, text: r.narrative }, await rowsFor(ids, namedValues(r.narrative, names)))
  }
  for (const i of data.incidents) {
    const text = i.lead.notes?.trim()
    if (!text) continue
    const ids = none()
    for (const f of i.findings) ids[f.source].push(...f.refs.slice(0, CHECKED_ROWS))
    add('T', { kind: 'text', about: { kind: 'incident', title: i.title }, text, by: i.lead.notesBy }, await rowsFor(ids, namedValues(text, names)))
  }
  for (const st of data.stories ?? []) {
    if (!st.note?.trim()) continue
    const ids = none()
    for (const ref of st.story.steps.flatMap((s) => s.refs)) {
      const r = rowOf(ref)
      if (r && ids[r.source].length < 2000) ids[r.source].push(r.id)
    }
    add('T', { kind: 'text', about: { kind: 'story', title: st.story.title }, text: st.note }, await rowsFor(ids, namedValues(st.note, names)))
  }
  if (data.summary.trim()) {
    // the summary cites no record of its own: each value it names is looked for in the whole case
    const cites: Draft['cites'] = []
    for (const v of namedValues(data.summary).slice(0, 40)) {
      const [event] = (await source.searchEvents({ text: v }, 1)).rows
      const [mail] = event ? [] : (await source.searchMails({ text: v }, 1)).rows
      if (event?.id != null) cites.push({ source: 'events', id: event.id })
      else if (mail?.id != null) cites.push({ source: 'mails', id: mail.id })
    }
    add('T', { kind: 'text', about: { kind: 'summary' }, text: data.summary, by: data.summaryBy }, cites)
  }
  const answers = await loadAnswers(kase.id!)
  const asked = new Map((data.questions?.scenarios ?? []).flatMap((s) => s.facets.flatMap((f) => f.questions)).map((q) => [q.id, q]))
  for (const q of asked.values()) {
    if (q.status !== 'answered' || !q.text.trim()) continue
    const cites: Draft['cites'] = []
    for (const c of answers.get(q.id)?.citations ?? []) {
      const { id } = await resolveCitation(c, source, data.evidence, data.findings)
      if (c.source !== 'findings') cites.push({ source: c.source, id: id ?? -1 })
      else {
        const f = data.findings.find((x) => x.id === id)
        if (f) cites.push(...f.refs.slice(0, CHECKED_ROWS).map((r) => ({ source: f.source, id: r })))
      }
    }
    add('T', { kind: 'text', about: { kind: 'answer', title: q.name }, text: q.text }, cites)
  }
  if (data.settings.includeTimeline)
    for (const n of data.timeline) {
      const link = n.link
      const f = link?.source === 'findings' ? data.findings.find((x) => x.id === Number(link.id)) : undefined
      const cites =
        link && (link.source === 'events' || link.source === 'mails') ? [{ source: link.source, id: Number(link.id) }] : (f?.refs ?? []).slice(0, CHECKED_ROWS).map((id) => ({ source: f!.source, id }))
      add('T', { kind: 'text', about: { kind: 'timeline', ts: n.ts }, text: n.text }, cites)
    }

  // what a person decided, which no check settles
  const verdict = computeVerdict(data, words)
  add('J', { kind: 'judgement', title: words.cover.bottomLine, decision: verdict.label, text: verdict.detail, claims: [] }, [])
  const conclusion = conclusionParts(data.settings.client, words)
  for (const [title, text] of [
    [words.client.initialAccess, conclusion.initialAccess],
    [words.client.rootCause, conclusion.rootCause],
  ])
    if (text) add('J', { kind: 'judgement', title, decision: conclusion.confidence, text, by: 'analyst', claims: [] }, [])
  for (const c of data.chains) {
    const r = data.reviews[c.id]
    if (r?.verdict)
      add(
        'J',
        {
          kind: 'judgement',
          title: chainTitle(c),
          decision: words.chainVerdict[r.verdict] ?? r.verdict,
          by: r.by,
          claims: [...(chainClaim.get(c.id) ? [chainClaim.get(c.id)!] : []), ...claimsOf(data.membersOf.get(c.id) ?? [])],
        },
        [],
      )
  }
  for (const st of data.stories ?? []) {
    const call = st.decisions?.call
    if (call)
      add(
        'J',
        {
          kind: 'judgement',
          title: st.story.title,
          decision: words.storyVerdict[call.verdict] ?? call.verdict,
          text: call.reason || undefined,
          claims: [storyClaim.get(st.key)!, ...new Set(st.story.findings.flatMap((k) => byKey.get(k) ?? []))],
        },
        [],
      )
  }
  for (const i of data.incidents)
    if (i.status !== 'new') add('J', { kind: 'judgement', title: i.title, decision: words.status[i.status] ?? i.status, text: i.lead.aiReason, by: i.lead.decidedBy, claims: claimsOf(i.findings) }, [])

  const cited = none()
  for (const d of drafts) for (const c of d.cites) cited[c.source].push(c.id)
  const quotes = new Quotes(source, evidence, options.bodies, read)
  for (const s of ['events', 'mails'] as const) await quotes.load(s, cited[s], (n) => say(`reading the records cited: ${n}`))
  const claims = drafts.map(({ claim, cites }): SignedClaim => {
    const refs = cites.map((c) => quotes.ref(c.source, c.id))
    return claim.kind === 'sequence' ? { ...claim, refs, steps: claim.steps.map((s, i) => ({ ...s, ref: refs[i] })) } : { ...claim, refs }
  })
  return {
    format: FORMAT,
    version: VERSION,
    createdAt: new Date(now).toISOString(),
    tool: { name: 'REMN', build: __REMN_BUILD__ },
    signer: { name: key.signer, keyFingerprint: key.fingerprint },
    case: { name: kase.name, ...(kase.analyst && { analyst: kase.analyst }) },
    language: data.settings.language,
    report: { status: data.issue?.status ?? 'draft', html: buildReportHtml(data) },
    evidence: data.evidence.map((e) => ({
      name: e.name,
      size: e.size,
      kind: e.kind,
      sha256: e.sha256Client ?? e.sha256Server ?? null,
      complete: e.status === 'done' && !(holdsFiles(e) ? packageCoverageIssues(e, words).length : evidenceIssue(e, words)),
    })),
    files: quotes.files,
    records: quotes.records,
    rules,
    settings: settingsRead(settingsForRules(kase), Object.values(rules)),
    claims,
  }
}

export interface SignedFile {
  html: string
  payload: Payload
}

export async function buildSignedReport(kase: Case, key: SigningKey, checker: string, options: BuildOptions): Promise<SignedFile> {
  const payload = await buildPayload(kase, key, options)
  options.onProgress?.('signing')
  const bytes = new TextEncoder().encode(JSON.stringify(payload))
  const html = await writeFile({ payload: bytes, signature: await sign(key.privateKey, bytes), publicKey: key.publicKey }, checker, payload.case.name, payload.language)
  return { html, payload }
}
