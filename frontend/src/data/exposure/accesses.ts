/**
 * Mailbox audit records read as accesses to messages. What each kind of record says, and no more:
 *
 * - MailItemsAccessed, Bind: single messages were fetched by the client. The record names them by
 *   Internet message id, those of two minutes together. It does not say a person read them (a
 *   preview pane fetches too), and the same fetch within the hour is recorded once.
 * - MailItemsAccessed, Sync: a desktop Outlook synchronised a folder. The record names the folder,
 *   never the messages, and what is read afterwards from the local copy leaves no record.
 * - Send, SendAs, SendOnBehalf: a message sent, with its id and subject.
 * - moves, copies, deletes and updates: the message was handled; the record does not say it was opened.
 * - inbox rules and mailbox forwarding: messages delivered while they stood left the mailbox.
 *
 * https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts
 */
import type { EventRow } from '../../db/schema'
import { namedMessageIds } from '../namedMessages'

export type AccessKind = 'read' | 'sync' | 'sent' | 'handled' | 'forwarding' | 'forwarding-off' | 'export' | 'audit-change' | 'permission'

export interface Access {
  rowId: number
  evidenceId: number
  ts: number | null
  operation: string
  kind: AccessKind
  /** the mailbox, in lower case */
  mailbox: string
  user: string
  ip: string | null
  sessions: string[]
  app: string | null
  client: string
  throttled: boolean
  /** folder paths or names, as the record writes them */
  folders: string[]
  /** Internet message ids, as written */
  ids: string[]
  /** messages the record names, when the parser kept fewer */
  total: number
  /** items the record lists without an Internet message id */
  unnamed: number
  subjects: Map<string, string>
  attachments: Map<string, string>
  /** forwarding: where to, the rule's name, and whether it takes every message */
  forward?: { to: string[]; rule: string | null; conditional: boolean }
}

const READ = ['mailitemsaccessed', 'messagebind']
const SENT = ['send', 'sendas', 'sendonbehalf']
const HANDLED = ['movetodeleteditems', 'softdelete', 'harddelete', 'move', 'copy', 'update']
const RULE = ['new-inboxrule', 'set-inboxrule', 'enable-inboxrule', 'updateinboxrules']
const RULE_OFF = ['remove-inboxrule', 'disable-inboxrule']
const MAILBOX = ['set-mailbox']
const EXPORT = ['new-mailboxexportrequest', 'new-compliancesearchaction', 'searchexported', 'searchexportdownloaded', 'searchresultsexported', 'searchresultexportdownloaded', 'searchreportdownloaded']
const AUDIT = ['set-mailboxauditbypassassociation', 'set-adminauditlogconfig']
const PERMISSION = ['add-mailboxpermission', 'add-mailboxfolderpermission', 'set-mailboxfolderpermission', 'modifyfolderpermissions', 'updatefolderpermissions', 'addfolderpermissions']

/** Every operation read here, in lower case (the filters compare without case). */
export const OPERATIONS = [...READ, ...SENT, ...HANDLED, ...RULE, ...RULE_OFF, ...MAILBOX, ...EXPORT, ...AUDIT, ...PERMISSION]

const FORWARD_FIELDS = ['ForwardTo', 'ForwardAsAttachmentTo', 'RedirectTo', 'ForwardingSmtpAddress', 'ForwardingAddress']
/** what narrows an inbox rule to some messages */
const CONDITION =
  /(ContainsWords|^From$|^SentTo$|FromAddress|RecipientAddress|^HasAttachment$|^WithImportance$|^MyNameIn|^SentOnlyToMe$|^WithinSizeRange|^MessageTypeMatches$|^FlaggedForAction$|^RuleCondition$)/i

const text = (v: unknown): string => (v == null ? '' : String(v))
const json = (v: unknown): unknown => {
  if (typeof v !== 'string') return v
  try {
    return JSON.parse(v)
  } catch {
    return null
  }
}
const isTrue = (v: unknown) => text(v).toLowerCase() === 'true'
const isAddress = (word: string) => {
  const at = word.indexOf('@', 1)
  return at > 0 && at < word.length - 1
}
const addressesIn = (v: string) => [
  ...new Set(
    v
      .split(/[\s"'<>;,:[\]()]/)
      .filter(isAddress)
      .map((a) => a.toLowerCase()),
  ),
]

/** A name a message is held by: ids are compared without case or surrounding space. */
export const idKey = (id: string) => id.trim().toLowerCase()

/** The folder's own name, the last part of its path ("\Inbox", "Top of Personal Folders/Inbox"). */
export const folderLeaf = (path: string) =>
  (
    path
      .split(/[\\/]/)
      .filter((p) => p.trim())
      .pop() ?? ''
  )
    .trim()
    .toLowerCase()

function folderOf(v: unknown): string | null {
  const f = json(v) as { Path?: unknown; Name?: unknown } | null
  if (!f || typeof f !== 'object') return null
  const path = text(f.Path)
  // Exchange writes "Not Available" for the path of a synchronised folder and gives its name
  return (path && path.toLowerCase() !== 'not available' ? path : text(f.Name)) || null
}

const empty = (v: unknown) => /^(|\$null|null|\$false|false)$/i.test(text(v).trim())

/** A row of the case read as an access, or null when it is none. */
export function readAccess(row: EventRow): Access | null {
  const operation = text(row.operation ?? row.description)
  const op = operation.toLowerCase()
  const d = (row.data ?? {}) as Record<string, unknown>
  if (!OPERATIONS.includes(op) || row.id == null) return null
  // a cmdlet that failed changed nothing; an access that failed gave nothing
  if (/^(failed|false|failure)$/i.test(text(row.status))) return null
  let kind: AccessKind
  let forward: Access['forward']
  const forwardsTo = FORWARD_FIELDS.filter((f) => !empty(d[f]))
  if (READ.includes(op)) kind = text(d.MailAccessType).toLowerCase() === 'sync' ? 'sync' : 'read'
  else if (SENT.includes(op)) kind = 'sent'
  else if (HANDLED.includes(op)) kind = 'handled'
  else if (EXPORT.includes(op)) kind = 'export'
  else if (PERMISSION.includes(op)) kind = 'permission'
  else if (AUDIT.includes(op)) {
    // both cmdlets also run in ordinary administration: only turning recording off counts
    if (text(d.UnifiedAuditLogIngestionEnabled).toLowerCase() !== 'false' && !isTrue(d.AuditBypassEnabled)) return null
    kind = 'audit-change'
  } else if (RULE_OFF.includes(op)) {
    kind = 'forwarding-off'
    forward = { to: [], rule: text(row.objectName) || null, conditional: false }
  } else if (RULE.includes(op)) {
    if (!forwardsTo.length) return null
    kind = 'forwarding'
    const raw = forwardsTo.map((f) => text(d[f])).join(';')
    forward = { to: addressesIn(raw), rule: text(d.Name || row.objectName) || null, conditional: Object.entries(d).some(([k, v]) => CONDITION.test(k) && !empty(v)) }
  } else {
    // Set-Mailbox: forwarding set or cleared, or auditing changed; anything else is not about access
    if (forwardsTo.length) {
      kind = 'forwarding'
      const raw = forwardsTo.map((f) => text(d[f]).replace(/^smtp:/i, '')).join(';')
      forward = { to: addressesIn(raw), rule: null, conditional: false }
    } else if ('ForwardingSmtpAddress' in d || 'ForwardingAddress' in d) {
      kind = 'forwarding-off'
      forward = { to: [], rule: null, conditional: false }
    } else if (text(d.AuditEnabled).toLowerCase() === 'false' || /remove/i.test(text(d.AuditOwner) + text(d.AuditDelegate) + text(d.AuditAdmin))) kind = 'audit-change'
    else return null
  }
  const named = namedMessageIds(row)
  const ids = [...named.ids]
  const subjects = new Map<string, string>()
  const attachments = new Map<string, string>()
  const describe = (id: string, subject: unknown, files: unknown) => {
    if (text(subject)) subjects.set(idKey(id), text(subject))
    if (text(files)) attachments.set(idKey(id), text(files))
  }
  const item = text(d['Item.InternetMessageId'])
  if (item) {
    if (!ids.some((i) => idKey(i) === idKey(item))) ids.push(item)
    describe(item, d['Item.Subject'], d['Item.Attachments'])
  }
  const affected = json(d.AffectedItems)
  if (Array.isArray(affected))
    for (const it of affected as Record<string, unknown>[]) if (it && typeof it === 'object' && it.InternetMessageId) describe(text(it.InternetMessageId), it.Subject, it.Attachments)
  const folders = text(d.Folders).split('; ').filter(Boolean)
  const single = folderOf(d['Item.ParentFolder']) ?? (text(d['Folder.Path']) || null)
  if (!folders.length && single) folders.push(single)
  // a mailbox cmdlet is run by an administrator, or the attacker, on the mailbox its Identity names
  const identity = [d.Identity, d.MailboxOwnerUPN, row.targetUser, d.ObjectId].map(text).find((v) => /^[^\s\\/]+@[^\s\\/]+$/.test(v))
  const user = text(row.upn ?? row.user ?? row.subjectUser)
  return {
    rowId: row.id,
    evidenceId: row.evidenceId,
    ts: row.ts,
    operation,
    kind,
    mailbox: (identity ?? user).toLowerCase(),
    user,
    ip: row.ipAddress ?? null,
    sessions: [...new Set([d.SessionId, d['AppAccessContext.AADSessionId']].map(text).filter(Boolean))],
    app: text(d.ClientAppId || d.AppId || d['AppAccessContext.ClientAppId']) || null,
    client: text(d.ClientInfoString || row.workstation),
    throttled: isTrue(d.IsThrottled),
    folders,
    ids,
    total: Math.max(named.total, ids.length),
    unnamed: Number(d['InternetMessageId.missing'] ?? 0) || 0,
    subjects,
    attachments,
    ...(forward ? { forward } : {}),
  }
}

/** A client in a few words, from its ClientInfoString. */
export function clientName(info: string): string {
  const v = info.replace(/^Client=/i, '')
  if (/^OWA/i.test(v)) return 'Outlook on the web'
  if (/^MSExchangeRPC/i.test(v)) return 'Outlook desktop (MAPI)'
  if (/^REST/i.test(v)) return 'REST or Graph'
  if (/^OutlookService/i.test(v)) return 'Outlook service (mobile, new Outlook)'
  if (/^WebServices/i.test(v)) return 'Exchange Web Services'
  if (/^POP3\/IMAP4|IMAP4/i.test(v)) return 'IMAP or POP'
  if (/^ActiveSync/i.test(v)) return 'ActiveSync'
  return v.split(';')[0].slice(0, 60) || 'not named'
}
