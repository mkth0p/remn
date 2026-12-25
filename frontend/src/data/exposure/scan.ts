/** The content of the exposed messages read for personal data. What is kept of a message is its counts and hashes. */
import type { MailBody, MailRow } from '../../db/schema'
import type { DataSource } from '../source'
import type { ExposedMessage } from './exposure'
import { countPersonalData, findPersonalData, hashCorrespondents, type PersonalDataCount, type ScannedMessage } from './personalData'

/** messages read at once */
const AT_ONCE = 8

/** The text of a page of HTML: enough to look for values in, with block ends as line ends. */
export function htmlText(html: string): string {
  return html
    .replace(/<(style|script|head)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<(?:br|\/p|\/div|\/tr|\/li|\/h\d)\b[^>]*>/gi, '\n')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;|&#160;/gi, ' ')
    .replace(/&#(\d{1,6});/g, (_, n: string) => (Number(n) <= 0x10ffff ? String.fromCodePoint(Number(n)) : ' '))
    .replace(/&amp;/gi, '&')
}

/** The text the import kept of a message's attachments, by name (backend/services/analysis/attachments/text.py). */
export function attachmentTexts(body: MailBody | null): { name: string; text: string; cut: boolean }[] {
  const v = body?.attachmentText
  if (!v) return []
  try {
    const list = JSON.parse(v) as { name?: unknown; text?: unknown; cut?: unknown }[]
    return Array.isArray(list) ? list.filter((a) => a && typeof a.text === 'string').map((a) => ({ name: String(a.name ?? ''), text: a.text as string, cut: a.cut === true })) : []
  } catch {
    return []
  }
}

export function scanMail(row: MailRow, body: MailBody | null): ScannedMessage['scan'] {
  // a store set not to keep bodies holds the subject and a preview only: that is not the message
  const text = body?.bodyText || body?.visibleText || (body?.bodyHtml ? htmlText(body.bodyHtml) : '')
  const flags = row.flags ?? []
  const files = (row.attachments ?? []).filter((a) => !a.inline)
  if (!text && !flags.includes('no_body') && !files.length) return null
  const texts = attachmentTexts(body)
  const attachments = files.map((f) => {
    const i = texts.findIndex((t) => t.name === f.name)
    const t = i >= 0 ? texts.splice(i, 1)[0] : null
    // a text cut at its limit is searched, and still counts as a file not read whole
    return { name: f.name, text: t?.text ?? null, whole: !!t && !t.cut }
  })
  // a message past the parser's attachment limit says how many it had
  const total = Math.max(files.length, (row.attachmentCount ?? 0) - ((row.attachments ?? []).length - files.length))
  const people = [row.fromAddr, ...[...(row.to ?? []), ...(row.cc ?? []), ...(row.bcc ?? [])].map((a) => a.addr)]
  return {
    found: findPersonalData({ subject: row.subject ?? '', body: text, attachments }),
    correspondents: hashCorrespondents(people.filter(Boolean)),
    attachments: total,
    unread: total - attachments.filter((a) => a.whole).length,
  }
}

/** One case's scans, so a change of the attacker's sessions does not read the same messages again. */
export type ScanCache = Map<number, ScannedMessage['scan']>

export async function scanMessages(
  source: Pick<DataSource, 'getMail'>,
  messages: ExposedMessage[],
  cache: ScanCache = new Map(),
  onProgress?: (done: number, total: number) => void,
  signal?: AbortSignal,
): Promise<PersonalDataCount> {
  const todo = [...new Set(messages.map((m) => m.mail?.id).filter((id): id is number => id != null && !cache.has(id)))]
  let done = 0
  let next = 0
  const worker = async () => {
    while (next < todo.length) {
      signal?.throwIfAborted()
      const id = todo[next++]
      const mail = await source.getMail(id)
      if (mail) cache.set(id, scanMail(mail.row, mail.body))
      if (++done % 50 === 0 || done === todo.length) onProgress?.(done, todo.length)
    }
  }
  await Promise.all(Array.from({ length: AT_ONCE }, worker))
  // one message in two mailboxes is one message: counted once, as established when it is in either
  const byMessage = new Map<string, ScannedMessage>()
  for (const m of messages) {
    const id = m.messageId ? m.messageId.trim().toLowerCase() : m.key
    const seen = byMessage.get(id)
    const scan = m.mail ? (cache.get(m.mail.id) ?? null) : null
    if (seen) {
      seen.established ||= m.established
      seen.scan ??= scan
    } else byMessage.set(id, { key: m.key, established: m.established, scan })
  }
  return countPersonalData([...byMessage.values()])
}
