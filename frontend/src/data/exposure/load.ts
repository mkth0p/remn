/**
 * The case read for buildExposure: the audit records of mailbox access, what the attacker did
 * elsewhere, the message trace of the addresses mail was forwarded to, and the messages themselves.
 * Everything goes through the DataSource, so a browser case and a server case read the same.
 */
import { getDb, type Case, type EventRow, type MailRow } from '../../db/schema'
import type { Condition, Filter } from '../../rules/filter'
import { loadEvidenceGaps } from '../evidenceGaps'
import { holdsFiles } from '../packageCoverage'
import { getSource, type DataSource } from '../source'
import { folderLeaf, idKey, OPERATIONS, readAccess, type Access } from './accesses'
import { actorOf, addressIn, type AttackerInput } from './attacker'
import { buildExposure, forwardPeriods, type Exposure, type MailRef, type TraceRef } from './exposure'

/** rows asked for at a time (a server store sends each with its data), and the most this reads of one kind */
const PAGE = 5_000
export const MAX_RECORDS = 400_000
export const MAX_MESSAGES = 60_000
const IDS_PER_QUERY = 1_000

export interface LoadedExposure extends Exposure {
  /** the mail evidence of the case, with its name, to choose from */
  mailFiles: { id: number; name: string; count: number }[]
}

/** Every event a filter matches, oldest first, a page at a time; true when the limit stopped it. */
async function allEvents(source: DataSource, conditions: Condition[], max: number, signal?: AbortSignal, logic: Filter['logic'] = 'and', full = true): Promise<{ rows: EventRow[]; cut: boolean }> {
  const rows: EventRow[] = []
  const seen = new Set<number>()
  let from: number | null = null
  for (;;) {
    const filter: Filter = { conditions, logic, sort: { field: 'ts', dir: 'asc' }, ...(from != null ? { timeRange: { from } } : {}) }
    const page = await source.searchEvents(filter, PAGE, signal, full)
    let fresh = 0
    let last: number | null = null
    for (const r of page.rows) {
      if (r.ts != null) last = last == null ? r.ts : Math.max(last, r.ts)
      if (r.id == null || seen.has(r.id)) continue
      seen.add(r.id)
      rows.push(r)
      fresh++
    }
    if (!page.truncated) return { rows, cut: false }
    // a page that ends where it began holds one instant with more rows than a page
    if (!fresh || last == null || rows.length >= max) return { rows, cut: true }
    from = last
  }
}

const ref = (m: MailRow): MailRef => ({
  id: m.id!,
  evidenceId: m.evidenceId,
  messageId: m.messageId || null,
  subject: m.subject,
  from: m.fromAddr,
  date: m.date,
  folder: m.folder,
  attachments: (m.attachments ?? []).filter((a) => !a.inline).map((a) => a.name),
})

async function mailsWhere(source: DataSource, conditions: Condition[], max: number, signal?: AbortSignal): Promise<{ rows: MailRef[]; cut: boolean }> {
  const rows: MailRef[] = []
  const seen = new Set<number>()
  let from: number | null = null
  for (;;) {
    const page = await source.searchMails({ conditions, sort: { field: 'date', dir: 'asc' }, ...(from != null ? { timeRange: { from } } : {}) }, 5_000, signal)
    let fresh = 0
    let last: number | null = null
    for (const m of page.rows) {
      if (m.date != null) last = last == null ? m.date : Math.max(last, m.date)
      if (m.id == null || seen.has(m.id)) continue
      seen.add(m.id)
      rows.push(ref(m))
      fresh++
    }
    if (!page.truncated) return { rows, cut: false }
    if (!fresh || last == null || rows.length >= max) return { rows, cut: true }
    from = last
  }
}

/** The mailbox audit records of the case, as accesses. */
export async function loadAccesses(source: DataSource, signal?: AbortSignal): Promise<{ accesses: Access[]; cut: boolean }> {
  const { rows, cut } = await allEvents(source, [{ field: 'operation', op: 'in', value: OPERATIONS }], MAX_RECORDS, signal)
  return { accesses: rows.map(readAccess).filter((a): a is Access => a != null), cut }
}

/** The attacker's first and last act on each account, from every log that names an address or a session of theirs. */
async function loadActivity(source: DataSource, input: AttackerInput, signal?: AbortSignal): Promise<Map<string, { first: number; last: number }>> {
  const out = new Map<string, { first: number; last: number }>()
  const nets = input.addresses.filter((a) => a.includes('/'))
  const addresses = input.addresses.filter((a) => !a.includes('/'))
  if (nets.length) {
    const seen = await source.aggregateEvents({ conditions: [{ field: 'ipAddress', op: 'exists' }] }, 'ipAddress', PAGE, signal)
    addresses.push(...seen.groups.map((g) => g.value).filter((v) => addressIn(v, nets)))
  }
  const conditions: Condition[] = []
  if (addresses.length) conditions.push({ field: 'ipAddress', op: 'in', value: addresses })
  if (input.sessions.length) for (const field of ['data.SessionId', 'data.AppAccessContext.AADSessionId', 'data.sessionId']) conditions.push({ field, op: 'in', value: input.sessions })
  if (!conditions.length) return out
  const { rows } = await allEvents(source, conditions, 100_000, signal, 'or')
  for (const r of rows) {
    // a refused sign-in reached nothing; a message trace row's address is a mail server's
    if (r.ts == null || r.level === 3 || /fail/i.test(String(r.operation ?? '')) || r.operation === 'MessageTrace') continue
    const who = String(r.upn ?? r.user ?? r.subjectUser ?? '').toLowerCase()
    if (!who.includes('@')) continue
    const d = (r.data ?? {}) as Record<string, unknown>
    const sessions = [d.SessionId, d['AppAccessContext.AADSessionId'], d.sessionId].filter(Boolean).map(String)
    if (actorOf({ ts: r.ts, ip: r.ipAddress ?? null, sessions, app: null }, input) !== 'attacker') continue
    const a = out.get(who)
    out.set(who, a ? { first: Math.min(a.first, r.ts), last: Math.max(a.last, r.ts) } : { first: r.ts, last: r.ts })
  }
  return out
}

/** The share of a file's messages that name a mailbox as sender or recipient, from which the file is taken for that mailbox. */
const OWN_SHARE = 0.3

/** Which mail evidence is each mailbox's own: the analyst's choice, else the file most of whose messages name it. */
async function mailEvidenceOf(source: DataSource, mailboxes: string[], files: { id: number }[], input: AttackerInput, signal?: AbortSignal): Promise<Map<string, number[]>> {
  const out = new Map<string, number[]>()
  const share = new Map<number, { mailbox: string; share: number }>()
  const chosen = input.mailboxEvidence ?? []
  const open = mailboxes.filter((m) => !chosen.some((c) => c.mailbox === m))
  for (const f of open.length ? files : []) {
    const own: Condition = { field: 'evidenceId', op: 'eq', value: f.id }
    const total = await source.countMails({ conditions: [own] }, signal)
    if (!total) continue
    for (const mailbox of open) {
      let named = 0
      for (const field of ['to.addr', 'cc.addr', 'fromAddr']) named += await source.countMails({ conditions: [own, { field, op: 'eq', value: mailbox }] }, signal)
      const s = named / total
      if (s >= OWN_SHARE && s > (share.get(f.id)?.share ?? 0)) share.set(f.id, { mailbox, share: s })
    }
  }
  for (const [id, s] of share) out.set(s.mailbox, [...(out.get(s.mailbox) ?? []), id])
  for (const c of chosen) if (mailboxes.includes(c.mailbox) && files.some((f) => f.id === c.evidenceId)) out.set(c.mailbox, [...(out.get(c.mailbox) ?? []), c.evidenceId])
  return out
}

/** The exposure of the case's mailboxes for an attacker input. */
export async function loadExposure(kase: Case, input: AttackerInput, signal?: AbortSignal, source: DataSource = getSource(kase)): Promise<LoadedExposure> {
  const evidence = await getDb().evidence.where('caseId').equals(kase.id!).toArray()
  const rowsCut: { what: 'records' | 'messages'; kept: number }[] = []
  const { accesses, cut } = await loadAccesses(source, signal)
  if (cut) rowsCut.push({ what: 'records', kept: accesses.length })
  const activity = await loadActivity(source, input, signal)
  const mine = accesses.filter((a) => actorOf(a, input) === 'attacker')
  const forwards = forwardPeriods(accesses, input)
  const mailboxes = [...new Set([...mine.map((a) => a.mailbox), ...activity.keys()])].filter(Boolean)

  // the trace rows of messages sent on to the attacker's addresses
  const to = [...new Set(forwards.flatMap((f) => f.to))]
  const traces: TraceRef[] = []
  if (to.length) {
    const found = await allEvents(
      source,
      [
        { field: 'operation', op: 'eq', value: 'MessageTrace' },
        { field: 'targetUser', op: 'in', value: to },
      ],
      MAX_MESSAGES,
      signal,
    )
    if (found.cut) rowsCut.push({ what: 'messages', kept: found.rows.length })
    for (const r of found.rows) {
      const d = (r.data ?? {}) as Record<string, unknown>
      const id = String(d.InternetMessageId ?? '')
      if (id)
        traces.push({
          rowId: r.id!,
          ts: r.ts,
          messageId: id,
          subject: String(r.objectName ?? ''),
          sender: String(r.subjectUser ?? ''),
          recipient: String(r.targetUser ?? ''),
          delivered: r.level !== 3,
        })
    }
  }

  // the messages the records name
  const ids = [...new Set([...mine.flatMap((a) => (a.kind === 'read' || a.kind === 'sent' || a.kind === 'handled' ? a.ids : [])), ...traces.map((t) => t.messageId)].map(idKey))]
  const mails = new Map<string, MailRef[]>()
  const files = evidence.filter((e) => e.id != null && (e.kind === 'mail' || holdsFiles(e)))
  const total = files.length ? await source.countMails({}, signal) : 0
  if (total)
    for (let i = 0; i < ids.length; i += IDS_PER_QUERY) {
      const found = await mailsWhere(source, [{ field: 'messageId', op: 'in', value: ids.slice(i, i + IDS_PER_QUERY) }], MAX_MESSAGES, signal)
      for (const m of found.rows) mails.set(idKey(m.messageId ?? ''), [...(mails.get(idKey(m.messageId ?? '')) ?? []), m])
    }

  // synchronised folders and forwarding periods, read in the mailbox's own files
  const mailEvidence = total ? await mailEvidenceOf(source, mailboxes, files as { id: number }[], input, signal) : new Map<string, number[]>()
  const folders = new Map<string, string[]>()
  const held = new Map<string, MailRef[]>()
  for (const mailbox of mailboxes) {
    const own = mailEvidence.get(mailbox)
    if (!own?.length) continue
    const inFiles: Condition = { field: 'evidenceId', op: 'in', value: own }
    const names = (await source.aggregateMails({ conditions: [inFiles] }, 'folder', 5_000, signal)).groups.map((g) => g.value)
    folders.set(mailbox, names)
    const syncs = mine.filter((a) => a.mailbox === mailbox && a.kind === 'sync')
    const synced = new Set(syncs.flatMap((a) => a.folders.map(folderLeaf)))
    const paths = names.filter((n) => synced.has(folderLeaf(n)))
    const rows = new Map<number, MailRef>()
    const take = async (conditions: Condition[]) => {
      const found = await mailsWhere(source, [inFiles, ...conditions], MAX_MESSAGES, signal)
      for (const m of found.rows) rows.set(m.id, m)
      if (found.cut) rowsCut.push({ what: 'messages', kept: found.rows.length })
    }
    if (paths.length) await take([{ field: 'folder', op: 'in', value: paths }])
    for (const p of forwards.filter((f) => f.mailbox === mailbox && f.from != null))
      await take([{ field: 'date', op: 'gte', value: p.from }, ...(p.until != null ? [{ field: 'date', op: 'lte', value: p.until } as Condition] : [])])
    held.set(mailbox, [...rows.values()])
  }

  // audit exports cut short, as the evidence itself records it
  const cutFiles: { file: string; records: number | null }[] = []
  for (const g of await loadEvidenceGaps(kase.id!, source)) {
    if (g.say.kind === 'export-cap' && g.say.source === 'ual') cutFiles.push({ file: g.say.file, records: g.say.records })
    else if (g.say.kind === 'parse-limit') cutFiles.push({ file: g.say.file, records: g.say.kept })
  }
  const built = buildExposure({ accesses, attacker: input, traces, mails, held, mailEvidence, folders, activity, cut: cutFiles, rowsCut })
  return { ...built, mailFiles: files.map((f) => ({ id: f.id!, name: f.name, count: f.count })) }
}
