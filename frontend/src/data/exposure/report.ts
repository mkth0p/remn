/**
 * What of the mailbox exposure leaves the page: the figures kept with the case for the report, the
 * report's section as blocks the HTML and the Word writer both print, the article 33 draft and the
 * list of messages. The kept figures and the draft hold counts and categories, never a message.
 */
import { getDb } from '../../db/schema'
import type { AttackerInput } from './attacker'
import { ESTABLISHED, WAYS, isOpen, type Exposure, type ExposedMessage, type Limit, type MailboxExposure } from './exposure'
import type { PersonalDataCount } from './personalData'
import type { ExposureWords, Fmt } from './words'

export interface ExposureReport {
  at: number
  attacker: AttackerInput
  mailboxes: Omit<MailboxExposure, 'mailEvidence'>[]
  limits: Limit[]
  personal: Omit<PersonalDataCount, 'categories'> & { categories: Omit<PersonalDataCount['categories'][number], 'messages'>[] }
  /** the evidence these figures were read from */
  evidence: { files: number; rows: number }
  /** whether the report prints them */
  printed: boolean
}

const key = (caseId: number) => `exposure-result-${caseId}`

async function evidenceNow(caseId: number): Promise<ExposureReport['evidence']> {
  const all = await getDb().evidence.where('caseId').equals(caseId).toArray()
  return { files: all.length, rows: all.reduce((n, e) => n + (e.count ?? 0), 0) }
}

export async function saveExposureReport(caseId: number, attacker: AttackerInput, exposure: Exposure, personal: PersonalDataCount, printed: boolean, at = Date.now()): Promise<ExposureReport> {
  const value: ExposureReport = {
    at,
    attacker,
    mailboxes: exposure.mailboxes.map(({ mailEvidence: _files, ...m }) => m),
    limits: exposure.limits,
    personal: { ...personal, categories: personal.categories.map(({ messages: _messages, ...c }) => c) },
    evidence: await evidenceNow(caseId),
    printed,
  }
  await getDb().kv.put({ key: key(caseId), value })
  return value
}

export async function loadExposureReport(caseId: number): Promise<ExposureReport | null> {
  return ((await getDb().kv.get(key(caseId)))?.value as ExposureReport | undefined) ?? null
}

export async function setExposurePrinted(caseId: number, printed: boolean): Promise<void> {
  const r = await loadExposureReport(caseId)
  if (r) await getDb().kv.put({ key: key(caseId), value: { ...r, printed } })
}

export const clearExposureReport = (caseId: number): Promise<void> => getDb().kv.delete(key(caseId))

const same = (a: AttackerInput, b: AttackerInput) => {
  const list = (xs: string[]) => [...xs].sort().join('\n')
  return (
    (['sessions', 'addresses', 'apps', 'ownerSessions', 'ownerAddresses'] as const).every((k) => list(a[k]) === list(b[k])) &&
    (a.from ?? null) === (b.from ?? null) &&
    (a.to ?? null) === (b.to ?? null) &&
    list((a.mailboxEvidence ?? []).map((c) => `${c.mailbox} ${c.evidenceId}`)) === list((b.mailboxEvidence ?? []).map((c) => `${c.mailbox} ${c.evidenceId}`))
  )
}

/** Whether the evidence or the attribution changed since the figures were worked out. */
export async function exposureStale(caseId: number, r: ExposureReport, input: AttackerInput): Promise<boolean> {
  const now = await evidenceNow(caseId)
  return now.files !== r.evidence.files || now.rows !== r.evidence.rows || !same(r.attacker, input)
}

// ---------------------------------------------------------------------------
// the report's section

export type Block = { h: string } | { p: string } | { note: string } | { warn: string } | { list: string[] } | { head: string[]; rows: string[][] }

const count = (r: ExposureReport, side: 'established' | 'possible') => r.personal.read[side] + r.personal.notRead[side]

function limitLines(r: ExposureReport, w: ExposureWords, f: Fmt, name: (mailbox: string) => string, only: (l: Limit) => boolean = () => true): string[] {
  return [...r.limits.filter(only).map((l) => w.limit(l, f)), ...r.mailboxes.flatMap((m) => m.limits.filter(only).map((l) => `${name(m.mailbox)}: ${w.limit(l, f)}`))]
}

function categoryRows(r: ExposureReport, w: ExposureWords, f: Fmt): string[][] {
  return r.personal.categories
    .filter((c) => c.established + c.possible > 0)
    .map((c) => {
      const notes = [c.special ? w.report.special : '', c.kind === 'subject' ? w.report.subject : ''].filter(Boolean).join('; ')
      return [w.category[c.id] + (notes ? ` (${notes})` : ''), f.num(c.established), f.num(c.possible), c.values ? f.num(c.values.established) : '', c.values ? f.num(c.values.all) : '']
    })
}

function dataLines(r: ExposureReport, w: ExposureWords, f: Fmt): { intro: string; people: string; files: string | null } {
  const { read, notRead, correspondents, attachments } = r.personal
  return {
    intro: w.report.dataIntro(f.num(read.established + read.possible), f.num(notRead.established + notRead.possible)),
    people: w.report.correspondents(f.num(correspondents.established), f.num(correspondents.all)),
    files: attachments.total ? w.report.attachments(f.num(attachments.total), f.num(attachments.unread)) : null,
  }
}

function attackerLine(r: ExposureReport, w: ExposureWords, f: Fmt): string {
  const { addresses, sessions, apps, from, to } = r.attacker
  return w.report.attacker(addresses, sessions.length, apps.length, w.report.window(from != null ? f.ts(from) : null, to != null ? f.ts(to) : null))
}

export function exposureBlocks(r: ExposureReport, stale: boolean, w: ExposureWords, f: Fmt): Block[] {
  const limits = limitLines(r, w, f, (m) => m)
  const rows = categoryRows(r, w, f)
  const data = dataLines(r, w, f)
  return [
    { p: w.report.intro },
    ...(stale ? [{ warn: w.report.stale }] : []),
    { p: `${attackerLine(r, w, f)} ${w.report.calculated(f.ts(r.at))}` },
    r.mailboxes.length
      ? {
          head: w.report.mailboxHead,
          rows: r.mailboxes.map((m) => [
            m.mailbox,
            w.answer[m.answer],
            f.num(m.established),
            f.num(m.counts.read),
            f.num(m.counts.sent),
            f.num(m.counts.forwarded),
            f.num(m.possible),
            m.activity.first == null ? '' : `${f.ts(m.activity.first)} / ${f.ts(m.activity.last)}`,
          ]),
        }
      : { p: w.report.noMailbox },
    { h: w.report.unknownHead },
    limits.length ? { list: limits } : { p: w.report.noLimits },
    { h: w.report.dataHead },
    { p: data.intro },
    rows.length ? { head: w.report.categoryHead, rows } : { p: w.report.noData },
    { note: data.people },
    ...(data.files ? [{ note: data.files }] : []),
    { h: w.report.methodHead },
    { list: [...w.report.method, w.report.list] },
  ]
}

// ---------------------------------------------------------------------------
// the article 33 draft

/** A markdown table cell: text of the case never opens a cell, a tag or a line of its own. */
const cell = (s: string) => s.replace(/\r?\n/g, ' ').replace(/</g, '&lt;').replace(/\|/g, '\\|')

/**
 * The points article 33(3) asks for, those the evidence answers filled in and the others left to
 * complete. Mailboxes are numbered, not named: the authority asks for numbers and categories.
 */
export function article33Draft(r: ExposureReport, stale: boolean, w: ExposureWords, f: Fmt): string {
  const d = w.draft
  const number = new Map(r.mailboxes.map((m, i) => [m.mailbox, d.mailbox(i + 1)]))
  const answered = (a: string) => r.mailboxes.filter((m) => m.answer === a).length
  const first = r.mailboxes.reduce<number | null>((t, m) => (m.activity.first == null ? t : t == null ? m.activity.first : Math.min(t, m.activity.first)), null)
  const last = r.mailboxes.reduce<number | null>((t, m) => (m.activity.last == null ? t : t == null ? m.activity.last : Math.max(t, m.activity.last)), null)
  const people = r.personal.categories.find((c) => c.id === 'national-id')?.values?.established ?? 0
  const rows = categoryRows(r, w, f)
  const data = dataLines(r, w, f)
  // a limit can name the mailbox itself, its folders or the attacker's address: only the mailbox is replaced
  const open = limitLines(r, w, f, (m) => number.get(m) ?? m, isOpen).map((l) => [...number].reduce((t, [m, n]) => t.split(m).join(n), l))
  const table = (head: string[], body: string[][]) => [`| ${head.map(cell).join(' | ')} |`, `|${head.map(() => ' --- |').join('')}`, ...body.map((x) => `| ${x.map(cell).join(' | ')} |`)]
  const blank = (k: keyof typeof d.blank) => d.fill(d.blank[k])
  const lines = [
    `# ${d.title}`,
    '',
    d.status,
    ...(stale ? ['', `**${w.report.stale}**`] : []),
    '',
    `## ${d.h.nature}`,
    '',
    d.nature(f.num(r.mailboxes.length), first == null ? blank('time') : f.ts(first), last == null ? blank('time') : f.ts(last)),
    '',
    d.boxes(f.num(answered('read')), f.num(answered('possible')), f.num(answered('unknown')), f.num(answered('none-recorded'))),
    '',
    blank('how'),
    '',
    `${d.aware} ${blank('aware')}. ${d.deadline}`,
    '',
    `## ${d.h.data}`,
    '',
    d.records(f.num(count(r, 'established')), f.num(count(r, 'possible'))),
    '',
    `${d.persons(people ? f.num(people) : null)} ${data.people} ${blank('persons')}`,
    '',
    ...(rows.length ? table(w.report.categoryHead, rows) : [w.report.noData]),
    '',
    data.intro + (data.files ? ` ${data.files}` : ''),
    '',
    `## ${d.h.contact}`,
    '',
    blank('contact'),
    '',
    `## ${d.h.consequences}`,
    '',
    blank('consequences'),
    '',
    `## ${d.h.measures}`,
    '',
    blank('measures'),
    '',
    `## ${d.h.unknown}`,
    '',
    ...(open.length ? [d.phases, '', ...open.map((l) => `- ${l.replace(/</g, '&lt;')}`)] : [w.report.noLimits]),
    '',
    `## ${d.h.basis}`,
    '',
    ...w.report.method.map((m) => `- ${m}`),
    '',
  ]
  return lines.join('\n')
}

// ---------------------------------------------------------------------------
// the list of messages

export const CSV_COLUMNS = [
  'mailbox',
  'established',
  'ways',
  'message_id',
  'subject',
  'from',
  'date_utc',
  'folder',
  'attachments',
  'first_utc',
  'last_utc',
  'records',
  'record_rows',
  'operations',
  'addresses',
  'sessions',
  'in_case',
]

const iso = (ms: number | null) => (ms == null ? '' : new Date(ms).toISOString())
const distinct = (xs: (string | null)[]) => [...new Set(xs.filter(Boolean))].join('; ')

/** One line per message and mailbox: how it was reached and by which records, first the established ones. */
export function messageRows(messages: ExposedMessage[]): Record<string, unknown>[] {
  return messages.map((m) => ({
    mailbox: m.mailbox,
    established: m.established ? 'yes' : 'no',
    ways: WAYS.filter((w) => m.ways.includes(w))
      .map((w) => (ESTABLISHED.has(w) ? w : `${w} (possible)`))
      .join('; '),
    message_id: m.messageId ?? '',
    subject: m.subject ?? '',
    from: m.from ?? '',
    date_utc: iso(m.date),
    folder: m.folder ?? '',
    attachments: m.attachments.join('; '),
    first_utc: iso(m.first),
    last_utc: iso(m.last),
    records: m.evidenceCount,
    record_rows: m.evidence.map((e) => e.rowId).join('; '),
    operations: distinct(m.evidence.map((e) => e.operation)),
    addresses: distinct(m.evidence.map((e) => e.ip)),
    sessions: distinct(m.evidence.map((e) => e.session)),
    in_case: m.mail ? 'yes' : 'no',
  }))
}
