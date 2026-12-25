/**
 * What the attacker could see of a mailbox, message by message, with the records that say so, and
 * where the records stop. Pure: load.ts reads the case and calls it.
 *
 * Two degrees are kept apart everywhere, because a notification rests on the difference:
 * - established: a record names the message (fetched, sent, or delivered to the attacker's address);
 * - possible: a record covers it without naming it as read (its folder was synchronised, it was
 *   delivered while a forward stood, it was moved or deleted).
 * Where the records cannot answer, a limit says so in words, and a mailbox with no trace of access
 * and an open limit is "unknown", never "not read".
 */
import { folderLeaf, idKey, type Access } from './accesses'
import { actorOf, type AttackerInput } from './attacker'

const HOUR = 3_600_000
/** after its 1,000th record in 24 hours, Exchange stops recording a mailbox's reads for 24 hours */
export const THROTTLE_MS = 24 * HOUR
/** records kept beside each message; the count says how many there were */
const EVIDENCE_KEPT = 20

/** A message of the case's mailboxes, as much of it as the list shows. */
export interface MailRef {
  id: number
  evidenceId: number
  messageId: string | null
  subject: string
  from: string
  date: number | null
  folder: string
  attachments: string[]
}

/** A message trace row: one message to one recipient. */
export interface TraceRef {
  rowId: number
  ts: number | null
  messageId: string
  subject: string
  sender: string
  recipient: string
  delivered: boolean
}

export type Way = 'read' | 'sent' | 'forwarded' | 'synced' | 'handled' | 'in-forward-period'
export const WAYS: Way[] = ['read', 'sent', 'forwarded', 'synced', 'handled', 'in-forward-period']
export const ESTABLISHED: ReadonlySet<Way> = new Set<Way>(['read', 'sent', 'forwarded'])

export interface MessageEvidence {
  rowId: number
  way: Way
  operation: string
  ts: number | null
  ip: string | null
  session: string | null
}

export interface ExposedMessage {
  key: string
  mailbox: string
  messageId: string | null
  /** every way it was exposed, strongest first */
  ways: Way[]
  established: boolean
  first: number | null
  last: number | null
  evidence: MessageEvidence[]
  evidenceCount: number
  /** the message itself, when the case holds it */
  mail: MailRef | null
  subject: string | null
  from: string | null
  date: number | null
  folder: string | null
  attachments: string[]
}

export type Limit =
  /** attackerPresent: they had come by then, and nothing says they had left; reads alone would leave no other trace */
  | { kind: 'throttled'; mailbox: string; from: number; to: number; attackerPresent: boolean }
  | { kind: 'no-records'; mailbox: string; elsewhere: boolean; from: number | null; to: number | null }
  | { kind: 'starts-late'; mailbox: string; attacker: number; first: number }
  | { kind: 'ends-early'; mailbox: string; attacker: number; last: number }
  | { kind: 'export-cut'; file: string; records: number | null }
  | { kind: 'undecided'; mailbox: string; records: number; sources: number }
  | { kind: 'unattributable'; mailbox: string; records: number }
  | { kind: 'ids-not-kept'; mailbox: string; messages: number }
  | { kind: 'items-unnamed'; mailbox: string; items: number }
  | { kind: 'synced-offline'; mailbox: string; folders: string[]; last: number | null }
  | { kind: 'folder-not-held'; mailbox: string; folders: string[] }
  | { kind: 'mailbox-not-held'; mailbox: string; messages: number }
  | { kind: 'messages-not-held'; mailbox: string; messages: number }
  | { kind: 'forward-open'; mailbox: string; to: string[]; from: number | null; until: number | null; conditional: boolean; traced: boolean }
  | { kind: 'mailbox-export'; mailbox: string; operation: string; ts: number | null }
  | { kind: 'permission'; mailbox: string; operation: string; ts: number | null }
  | { kind: 'audit-changed'; mailbox: string; operation: string; ts: number | null }
  | { kind: 'rows-cut'; what: 'records' | 'messages'; kept: number }

/** limits that leave open whether more was read than the list shows */
const OPEN: ReadonlySet<Limit['kind']> = new Set<Limit['kind']>([
  'throttled',
  'no-records',
  'starts-late',
  'ends-early',
  'export-cut',
  'undecided',
  'unattributable',
  'ids-not-kept',
  'items-unnamed',
  'mailbox-export',
  'permission',
  'audit-changed',
  'rows-cut',
])
export const isOpen = (l: Limit): boolean => OPEN.has(l.kind) && !(l.kind === 'throttled' && !l.attackerPresent)

export type Answer = 'read' | 'possible' | 'unknown' | 'none-recorded'

export interface SyncedFolder {
  name: string
  first: number | null
  last: number | null
  records: number
  /** messages the mailbox file holds in it, dated before the last synchronisation; null when it holds no such folder */
  messages: number | null
}

export interface MailboxExposure {
  mailbox: string
  answer: Answer
  /** the attacker's first and last act on the account or mailbox, reads included */
  activity: { first: number | null; last: number | null }
  counts: Record<Way, number>
  established: number
  possible: number
  folders: SyncedFolder[]
  limits: Limit[]
  /** the mail evidence read as this mailbox */
  mailEvidence: number[]
}

/** Who reached a mailbox: one session at one address with one client. */
export interface AccessSource {
  key: string
  mailbox: string
  session: string | null
  ip: string | null
  app: string | null
  client: string
  actor: 'attacker' | 'owner' | 'undecided' | 'mixed'
  records: number
  /** message reads the records name (one message fetched twice counts twice) */
  reads: number
  syncs: number
  sent: number
  handled: number
  first: number | null
  last: number | null
}

export interface ExposureInput {
  accesses: Access[]
  attacker: AttackerInput
  traces?: TraceRef[]
  /** the case's messages by id (idKey), several when several files hold one */
  mails?: Map<string, MailRef[]>
  /** by mailbox: the messages of its synchronised folders and of its forwarding periods */
  held?: Map<string, MailRef[]>
  /** by mailbox: the mail evidence read as it, and that evidence's folders */
  mailEvidence?: Map<string, number[]>
  folders?: Map<string, string[]>
  /** by account: the attacker's first and last act in any log of the case */
  activity?: Map<string, { first: number; last: number }>
  /** audit exports known to be cut short */
  cut?: { file: string; records: number | null }[]
  rowsCut?: { what: 'records' | 'messages'; kept: number }[]
}

export interface Exposure {
  mailboxes: MailboxExposure[]
  messages: ExposedMessage[]
  sources: AccessSource[]
  /** limits of the evidence as a whole */
  limits: Limit[]
}

const min = (a: number | null, b: number | null) => (a == null ? b : b == null ? a : Math.min(a, b))
const max = (a: number | null, b: number | null) => (a == null ? b : b == null ? a : Math.max(a, b))
const isAccess = (a: Access) => a.kind === 'read' || a.kind === 'sync'

/** Every session, address and client that reached a mailbox, most records first, with whose it is. */
export function accessSources(accesses: Access[], input: AttackerInput): AccessSource[] {
  const out = new Map<string, AccessSource>()
  for (const a of accesses) {
    if (a.kind === 'forwarding-off') continue
    const session = a.sessions[0] ?? null
    const key = [a.mailbox, session ?? '', a.ip ?? '', a.app ?? ''].join('\u0000')
    const actor = actorOf(a, input)
    let s = out.get(key)
    if (!s) {
      s = { key, mailbox: a.mailbox, session, ip: a.ip, app: a.app, client: a.client, actor, records: 0, reads: 0, syncs: 0, sent: 0, handled: 0, first: null, last: null }
      out.set(key, s)
    }
    if (s.actor !== actor) s.actor = 'mixed'
    if (!s.client) s.client = a.client
    s.records++
    if (a.kind === 'read') s.reads += Math.max(a.total, 1)
    else if (a.kind === 'sync') s.syncs++
    else if (a.kind === 'sent') s.sent++
    else s.handled++
    s.first = min(s.first, a.ts)
    s.last = max(s.last, a.ts)
  }
  return [...out.values()].sort((x, y) => y.records - x.records || x.key.localeCompare(y.key))
}

/** 24 hours from each throttled record, overlapping periods joined. */
export function throttledPeriods(accesses: Access[]): { from: number; to: number }[] {
  const starts = accesses.filter((a) => a.throttled && a.ts != null).map((a) => a.ts!)
  const out: { from: number; to: number }[] = []
  for (const from of starts.sort((a, b) => a - b)) {
    const last = out[out.length - 1]
    if (last && from <= last.to) last.to = from + THROTTLE_MS
    else out.push({ from, to: from + THROTTLE_MS })
  }
  return out
}

export interface ForwardPeriod {
  mailbox: string
  to: string[]
  rule: string | null
  conditional: boolean
  from: number | null
  /** when a later record took it away; null while none did */
  until: number | null
  access: Access
}

/** The forwards the attacker set, each until the record that removed it, whoever did. */
export function forwardPeriods(accesses: Access[], input: AttackerInput): ForwardPeriod[] {
  const out: ForwardPeriod[] = []
  const inOrder = accesses.filter((a) => a.kind === 'forwarding' || a.kind === 'forwarding-off').sort((a, b) => (a.ts ?? 0) - (b.ts ?? 0))
  const same = (p: ForwardPeriod, a: Access) => p.mailbox === a.mailbox && p.until == null && (p.rule ?? '').toLowerCase() === (a.forward?.rule ?? '').toLowerCase()
  for (const a of inOrder) {
    for (const p of out) if (same(p, a) && a.ts != null) p.until = a.ts
    if (a.kind === 'forwarding' && actorOf(a, input) === 'attacker')
      out.push({ mailbox: a.mailbox, to: a.forward?.to ?? [], rule: a.forward?.rule ?? null, conditional: !!a.forward?.conditional, from: a.ts, until: null, access: a })
  }
  return out
}

export function buildExposure(x: ExposureInput): Exposure {
  const { accesses, attacker } = x
  const mails = x.mails ?? new Map<string, MailRef[]>()
  const mine = accesses.filter((a) => actorOf(a, attacker) === 'attacker')
  const forwards = forwardPeriods(accesses, attacker)
  const messages = new Map<string, ExposedMessage>()

  const add = (
    mailbox: string,
    id: string | null,
    mail: MailRef | null,
    e: MessageEvidence,
    extra: { subject?: string | null; from?: string | null; folder?: string | null; attachments?: string } = {},
  ) => {
    const key = `${mailbox}\u0000${id ? idKey(id) : `mail:${mail!.id}`}`
    let m = messages.get(key)
    if (!m) {
      m = {
        key,
        mailbox,
        messageId: id,
        ways: [],
        established: false,
        first: null,
        last: null,
        evidence: [],
        evidenceCount: 0,
        mail,
        subject: mail?.subject ?? null,
        from: mail?.from ?? null,
        date: mail?.date ?? null,
        folder: mail?.folder ?? null,
        attachments: mail?.attachments ?? [],
      }
      messages.set(key, m)
    }
    m.subject ??= extra.subject ?? null
    m.from ??= extra.from ?? null
    m.folder ??= extra.folder ?? null
    if (!m.attachments.length && extra.attachments) m.attachments = extra.attachments.split('; ').map((s) => s.replace(/ \(\d{1,15}b\)$/, '').trimEnd())
    if (!m.ways.includes(e.way)) m.ways.push(e.way)
    m.established ||= ESTABLISHED.has(e.way)
    m.first = min(m.first, e.ts)
    m.last = max(m.last, e.ts)
    m.evidenceCount++
    if (m.evidence.length < EVIDENCE_KEPT) m.evidence.push(e)
  }
  // a message held by several files: the copy in the mailbox's own file
  const heldAs = (mailbox: string, id: string): MailRef | null => {
    const found = mails.get(idKey(id))
    const own = x.mailEvidence?.get(mailbox) ?? []
    return found?.find((m) => own.includes(m.evidenceId)) ?? found?.[0] ?? null
  }
  const evidenceOf = (a: Access, way: Way): MessageEvidence => ({ rowId: a.rowId, way, operation: a.operation, ts: a.ts, ip: a.ip, session: a.sessions[0] ?? null })

  const syncs = new Map<string, Map<string, SyncedFolder & { access: Access }>>()
  for (const a of mine) {
    if (a.kind === 'read' || a.kind === 'sent' || a.kind === 'handled') {
      const way: Way = a.kind
      for (const id of a.ids)
        add(a.mailbox, id, heldAs(a.mailbox, id), evidenceOf(a, way), {
          subject: a.subjects.get(idKey(id)),
          from: a.kind === 'sent' ? a.mailbox : null,
          // a record of one folder says where its messages were; one of several does not say which is where
          folder: a.folders.length === 1 ? a.folders[0] : null,
          attachments: a.attachments.get(idKey(id)),
        })
    } else if (a.kind === 'sync') {
      const box = syncs.get(a.mailbox) ?? new Map<string, SyncedFolder & { access: Access }>()
      syncs.set(a.mailbox, box)
      for (const name of a.folders) {
        const f = box.get(folderLeaf(name)) ?? { name, first: null, last: null, records: 0, messages: null, access: a }
        f.first = min(f.first, a.ts)
        if (a.ts != null && (f.last == null || a.ts >= f.last)) f.access = a
        f.last = max(f.last, a.ts)
        f.records++
        box.set(folderLeaf(name), f)
      }
    }
  }
  for (const [mailbox, box] of syncs)
    for (const [leaf, f] of box) {
      if (!(x.folders?.get(mailbox) ?? []).some((p) => folderLeaf(p) === leaf)) continue
      const inside = (x.held?.get(mailbox) ?? []).filter((m) => folderLeaf(m.folder) === leaf && (m.date == null || f.last == null || m.date <= f.last))
      f.messages = inside.length
      for (const m of inside) add(mailbox, m.messageId, m, evidenceOf(f.access, 'synced'))
    }

  // forwarded: the message trace names what was delivered to the attacker's address
  const traces = x.traces ?? []
  for (const p of forwards) {
    const delivered = traces.filter((t) => t.delivered && p.to.includes(t.recipient.toLowerCase()) && (t.ts == null || p.from == null || t.ts >= p.from))
    for (const t of delivered)
      add(
        p.mailbox,
        t.messageId,
        heldAs(p.mailbox, t.messageId),
        { rowId: t.rowId, way: 'forwarded', operation: 'MessageTrace', ts: t.ts, ip: null, session: null },
        { subject: t.subject, from: t.sender },
      )
    for (const m of x.held?.get(p.mailbox) ?? []) {
      if (m.date == null || p.from == null || m.date < p.from || (p.until != null && m.date > p.until)) continue
      if (m.from.toLowerCase() === p.mailbox) continue // a forward takes what arrives, not what is sent
      add(p.mailbox, m.messageId, m, evidenceOf(p.access, 'in-forward-period'))
    }
  }

  // ------------------------------------------------------------------ per mailbox
  const boxes = new Set([...mine.map((a) => a.mailbox), ...(x.activity?.keys() ?? [])])
  const recorded = accesses.filter((a) => isAccess(a) && a.ts != null)
  const anyFirst = recorded.reduce<number | null>((t, a) => min(t, a.ts), null)
  const anyLast = recorded.reduce<number | null>((t, a) => max(t, a.ts), null)
  const cut: Limit[] = (x.cut ?? []).map((c) => ({ kind: 'export-cut', ...c }))
  const rowsCut: Limit[] = (x.rowsCut ?? []).map((c) => ({ kind: 'rows-cut', ...c }))
  const list = [...messages.values()]
  for (const m of list) m.ways.sort((a, b) => WAYS.indexOf(a) - WAYS.indexOf(b))
  const mailboxes: MailboxExposure[] = []
  for (const mailbox of boxes) {
    if (!mailbox) continue
    const all = accesses.filter((a) => a.mailbox === mailbox)
    const own = mine.filter((a) => a.mailbox === mailbox)
    const act = x.activity?.get(mailbox)
    const first = own.reduce<number | null>((t, a) => min(t, a.ts), act?.first ?? null)
    const last = own.reduce<number | null>((t, a) => max(t, a.ts), act?.last ?? null)
    const limits: Limit[] = []
    const records = all.filter((a) => isAccess(a))
    const dated = records.filter((a) => a.ts != null)
    if (!records.length) limits.push({ kind: 'no-records', mailbox, elsewhere: recorded.length > 0, from: first, to: last })
    else if (first != null && last != null && dated.length) {
      const start = dated.reduce<number | null>((t, a) => min(t, a.ts), null)!
      const end = dated.reduce<number | null>((t, a) => max(t, a.ts), null)!
      // the export starts after the attacker did, or this mailbox's own records do by more than a day
      if ((anyFirst! > first + HOUR && start > first + HOUR) || start > first + 24 * HOUR) limits.push({ kind: 'starts-late', mailbox, attacker: first, first: start })
      if ((anyLast! < last - HOUR && end < last - HOUR) || end < last - 24 * HOUR) limits.push({ kind: 'ends-early', mailbox, attacker: last, last: end })
    }
    for (const p of throttledPeriods(all)) limits.push({ kind: 'throttled', mailbox, ...p, attackerPresent: (first == null || first <= p.to) && (attacker.to == null || attacker.to >= p.from) })
    const open = all.filter((a) => (isAccess(a) || a.kind === 'sent') && actorOf(a, attacker) === 'undecided')
    const nameless = open.filter((a) => !a.ip && !a.sessions.length)
    const undecided = open.filter((a) => a.ip || a.sessions.length)
    if (undecided.length) limits.push({ kind: 'undecided', mailbox, records: undecided.length, sources: accessSources(undecided, attacker).length })
    if (nameless.length) limits.push({ kind: 'unattributable', mailbox, records: nameless.length })
    const lost = own.reduce((t, a) => t + Math.max(0, a.total - a.ids.length), 0)
    if (lost) limits.push({ kind: 'ids-not-kept', mailbox, messages: lost })
    const unnamed = own.reduce((t, a) => t + a.unnamed, 0)
    if (unnamed) limits.push({ kind: 'items-unnamed', mailbox, items: unnamed })
    for (const a of own) {
      if (a.kind === 'export') limits.push({ kind: 'mailbox-export', mailbox, operation: a.operation, ts: a.ts })
      if (a.kind === 'permission') limits.push({ kind: 'permission', mailbox, operation: a.operation, ts: a.ts })
    }
    for (const a of all) if (a.kind === 'audit-change' && actorOf(a, attacker) !== 'owner') limits.push({ kind: 'audit-changed', mailbox, operation: a.operation, ts: a.ts })
    for (const p of forwards.filter((f) => f.mailbox === mailbox))
      limits.push({ kind: 'forward-open', mailbox, to: p.to, from: p.from, until: p.until, conditional: p.conditional, traced: traces.some((t) => p.to.includes(t.recipient.toLowerCase())) })
    const folders = [...(syncs.get(mailbox)?.values() ?? [])].map(({ access: _a, ...f }) => f)
    if (folders.length) limits.push({ kind: 'synced-offline', mailbox, folders: folders.map((f) => f.name), last: folders.reduce<number | null>((t, f) => max(t, f.last), null) })
    const mailEvidence = x.mailEvidence?.get(mailbox) ?? []
    const boxMessages = list.filter((m) => m.mailbox === mailbox)
    const notHeld = boxMessages.filter((m) => !m.mail).length
    if (!mailEvidence.length && (notHeld || folders.length)) limits.push({ kind: 'mailbox-not-held', mailbox, messages: notHeld })
    else {
      const missing = folders.filter((f) => f.messages == null).map((f) => f.name)
      if (missing.length) limits.push({ kind: 'folder-not-held', mailbox, folders: missing })
      if (notHeld) limits.push({ kind: 'messages-not-held', mailbox, messages: notHeld })
    }
    const counts = Object.fromEntries(WAYS.map((w) => [w, boxMessages.filter((m) => m.ways.includes(w)).length])) as Record<Way, number>
    const established = boxMessages.filter((m) => m.established).length
    const possible = boxMessages.length - established
    const covered = [...limits, ...cut, ...rowsCut]
    const answer: Answer =
      established || own.some((a) => a.kind === 'read')
        ? 'read'
        : possible || folders.length || forwards.some((p) => p.mailbox === mailbox)
          ? 'possible'
          : covered.some(isOpen)
            ? 'unknown'
            : 'none-recorded'
    mailboxes.push({ mailbox, answer, activity: { first, last }, counts, established, possible, folders, limits, mailEvidence })
  }
  const rank: Record<Answer, number> = { read: 0, possible: 1, unknown: 2, 'none-recorded': 3 }
  mailboxes.sort((a, b) => rank[a.answer] - rank[b.answer] || b.established - a.established || b.possible - a.possible || a.mailbox.localeCompare(b.mailbox))
  list.sort((a, b) => Number(b.established) - Number(a.established) || (b.last ?? 0) - (a.last ?? 0) || a.key.localeCompare(b.key))
  // recording turned off for the tenant, or on a mailbox the list does not hold
  const elsewhere: Limit[] = accesses
    .filter((a) => a.kind === 'audit-change' && !boxes.has(a.mailbox) && actorOf(a, attacker) !== 'owner')
    .map((a) => ({ kind: 'audit-changed', mailbox: a.mailbox, operation: a.operation, ts: a.ts }))
  return {
    mailboxes,
    messages: list, // what carries no address, session or application (the service's own work) cannot be told apart, so it is not offered
    sources: accessSources(
      accesses.filter((a) => a.ip || a.sessions.length || a.app),
      attacker,
    ),
    limits: [...cut, ...rowsCut, ...elsewhere],
  }
}
