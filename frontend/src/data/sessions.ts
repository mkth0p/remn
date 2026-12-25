import { apiPost } from '../api/client'
import { getDb, type Case, type Finding } from '../db/schema'
import { replaceFindings } from './findingReviews'
import { serverRowLoader, settingsForRules } from './rules'
import { getSource } from './source'
import { POST_BUDGET } from './stories'

/**
 * The Microsoft 365 sessions of a case (docs/sessions.md): sign-in, audit and mailbox records put
 * back into the session each states, and the sessions someone other than the account's owner used.
 * services/analysis/sessions.py reads them; a server case is read in its store, a browser case
 * posts the fields the build reads. The result is a snapshot in kv and the findings of each session.
 */

/** The rule id of the findings a build writes. No rule file has it: the build owns them. */
export const SESSION_RULE = 'session-theft'

const PROVIDERS = ['Microsoft 365 Unified Audit Log', 'Microsoft Entra ID Sign-in', 'Microsoft Entra ID Audit', 'Microsoft Entra ID Protection']

// the columns and the data keys the build reads, in its own order (ROW_FIELDS and DATA_KEYS there; a test compares them)
export const SESSION_ROW_FIELDS = ['id', 'evidenceId', 'ts', 'provider', 'operation', 'user', 'targetUser', 'ipAddress', 'status', 'objectName', 'summary', 'workstation'] as const
export const SESSION_DATA_KEYS = [
  'sessionId',
  'SessionId',
  'AppAccessContext.AADSessionId',
  'DeviceProperties.SessionId',
  'uniqueTokenIdentifier',
  'AppAccessContext.UniqueTokenId',
  'id',
  'requestId',
  'IntraSystemId',
  'correlationId',
  'InterSystemsId',
  'userId',
  'UserId',
  'deviceId',
  'DeviceId',
  'DeviceProperties.Id',
  'DeviceProperties',
  'autonomousSystemNumber',
  'country',
  'city',
  'userAgent',
  'UserAgent',
  'ClientInfoString',
  'operatingSystem',
  'browser',
  'DeviceProperties.OS',
  'DeviceProperties.BrowserType',
  'isCompliant',
  'isManaged',
  'trustType',
  'DeviceProperties.IsCompliantAndManaged',
  'DeviceProperties.TrustType',
  'isInteractive',
  'signInEventTypes',
  'RequestType',
  'authenticationProtocol',
  'originalTransferMethod',
  'authenticationRequirement',
  'appId',
  'AppId',
  'ApplicationId',
  'ClientAppId',
  'ClientApplicationId',
  'AppAccessContext.ClientAppId',
  'appDisplayName',
  'resourceDisplayName',
  'riskEventTypes',
  'riskEventType',
  'riskState',
  'riskDetail',
  'riskLevel',
  'riskLevelDuringSignIn',
  'Name',
  'ForwardTo',
  'ForwardAsAttachmentTo',
  'RedirectTo',
  'ForwardingSmtpAddress',
  'ForwardingAddress',
  'DeleteMessage',
  'SoftDeleteMessage',
  'MoveToFolder',
  'MarkAsRead',
  'MailAccessType',
  'FolderItemCount',
  'Target',
  'ObjectId',
] as const

export type SessionVerdict = 'attacker' | 'suspect' | 'none'
export type LinkOn = 'session' | 'token' | 'request' | 'correlation' | 'address' | 'device' | 'app'

export interface SessionPlace {
  network: { asn: number; name: string; kind: string; basis: string; label: string }
  role: 'owner' | 'relay' | 'attacker' | 'suspect'
  ips: string[]
  ipCount: number
  country: string
  city: string
  os: string
  browsers: string[]
  userAgent: string
  first: number
  last: number
  records: number
  signIns: number
  /** why the place is one of the account's own, empty when it is not known to be */
  usual: string
  points: number
  reasons: { code: string; points: number; text: string; rows: number[]; corroborates: boolean }[]
}

/** What ties a step to its session: the identifier both records state, and where each states it. */
export interface SessionLink {
  on: LinkOn
  strength: 'strong' | 'medium' | 'weak'
  field: string
  value: string
  /** the record on the other end, when the link is to one record */
  to: number | null
  toField: string
  note: string
}

export interface SessionStep {
  ts: number
  end: number
  count: number
  rows: number[]
  kind: string
  operation: string
  act: string
  by: SessionPlace['role']
  place: number | null
  ip: string
  app: string
  summary: string
  link: SessionLink
}

export interface M365Session {
  id: string
  sessionId: string | null
  user: string
  verdict: SessionVerdict
  certainty: 'high' | 'medium' | 'low' | ''
  how: string
  howLabel: string
  start: number
  end: number
  records: number
  service: number
  evidence: number[]
  places: SessionPlace[]
  /** the first and last record of the attacker in it */
  since: number | null
  until: number | null
  tokens: string[]
  acts: Record<string, number>
  links: Partial<Record<LinkOn, number>>
  rowIds: number[]
  rowCount: number
  followed: number
  steps?: SessionStep[]
  stepsCut?: number
}

export interface SessionResult {
  version: number
  sessions: M365Session[]
  /** the sessions with no sign of anyone else, without their steps */
  quiet: M365Session[]
  stats: {
    rows: number
    signIns: number
    signInsWithSession: number
    audits: number
    auditsWithSession: number
    sessions: number
    attacker: number
    suspect: number
    quiet: number
    unlinked: number
    cut?: number
    networkTable?: { table: string; date: string; licence: string; source: string }
  }
  limits: string[]
  builtAt?: number
  /** the evidence it was read from, to say when it no longer is the case's */
  inputs?: string
}

export const ACT_LABEL: Record<string, string> = {
  'sign-in': 'sign-in',
  'failed-sign-in': 'failed sign-in',
  risk: 'Entra ID Protection detection',
  'mail-read': 'mail read',
  'mail-sent': 'mail sent',
  files: 'files',
  'inbox-rule': 'inbox rule',
  'hiding-rule': 'inbox rule that forwards or hides mail',
  forwarding: 'mailbox forwarding',
  consent: 'application consent',
  device: 'device registration',
  mfa: 'security information changed',
  role: 'directory role given',
  credential: 'application or credential added',
  permission: 'mailbox permission given',
  other: 'other',
}

const ACT_ATTACK: Record<string, string> = {
  'hiding-rule': 'T1564.008',
  forwarding: 'T1114.003',
  consent: 'T1528',
  device: 'T1098.005',
  mfa: 'T1556.006',
  role: 'T1098.003',
  credential: 'T1098.001',
  permission: 'T1098.002',
}
const HOW_ATTACK: Record<string, string[]> = {
  aitm: ['T1557', 'T1539', 'T1078.004'],
  replay: ['T1539', 'T1550.004', 'T1078.004'],
  'device-code': ['T1528', 'T1078.004'],
}
/** What an intruder does to stay or to hide: it makes a finding weigh more. */
const LASTING = ['hiding-rule', 'forwarding', 'consent', 'device', 'mfa', 'role', 'credential', 'permission']

/** The most rows a finding cites; the session page opens them all. */
const CITED = 200

/** A record's fields the build reads, and nothing else of it. */
export function slimSessionRow(row: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const k of SESSION_ROW_FIELDS) if (row[k] != null && row[k] !== '') out[k] = row[k]
  const from = (row.data ?? {}) as Record<string, unknown>
  const data: Record<string, unknown> = {}
  for (const k of SESSION_DATA_KEYS) if (from[k] != null && from[k] !== '') data[k] = from[k]
  // the text an older import kept is only read when its named values are not there
  if (data['DeviceProperties.SessionId'] || data['DeviceProperties.OS']) delete data.DeviceProperties
  out.data = data
  return out
}

const isSignIn = (r: Record<string, unknown>) => r.provider !== PROVIDERS[0] || /^userlog(gedin|infailed)$/i.test(String(r.operation ?? ''))

/** The rows that fit one request: the sign-ins first, then the other records from the oldest. */
export function fitRows(rows: Record<string, unknown>[], budget = POST_BUDGET): { rows: Record<string, unknown>[]; cut: number } {
  const utf8 = new TextEncoder()
  const byTime = [...rows].sort((a, b) => Number(a.ts) - Number(b.ts))
  const kept: Record<string, unknown>[] = []
  let left = budget - 4096
  let cut = 0
  for (const r of [...byTime.filter(isSignIn), ...byTime.filter((r) => !isSignIn(r))]) {
    const size = cut ? Infinity : utf8.encode(JSON.stringify(r)).length + 1
    if (size > left) cut++
    else {
      left -= size
      kept.push(r)
    }
  }
  return { rows: kept, cut }
}

async function evidenceStamp(caseId: number): Promise<string> {
  const files = await getDb().evidence.where('caseId').equals(caseId).toArray()
  return files
    .map((e) => `${e.id}:${e.status}:${e.count}`)
    .sort()
    .join(' ')
}

/** Read the case's sessions, keep them and write their findings. Null when the case holds no Microsoft 365 record. */
export async function buildSessions(kase: Case): Promise<SessionResult | null> {
  const db = getDb()
  const caseId = kase.id!
  const inputs = await evidenceStamp(caseId)
  const settings = settingsForRules(kase)
  let result: SessionResult
  if (kase.storage === 'server' && kase.serverKey) result = await apiPost<SessionResult>('/api/sessions/build', { storeKey: kase.serverKey, settings })
  else {
    const all: Record<string, unknown>[] = []
    await db.events
      .where('provider')
      .anyOf(PROVIDERS)
      .each((e) => {
        if (e.caseId === caseId && e.ts != null) all.push(slimSessionRow(e as unknown as Record<string, unknown>))
      })
    if (!all.length) {
      await clearSessions(caseId)
      return null
    }
    const { rows, cut } = fitRows(all)
    result = await apiPost<SessionResult>('/api/sessions/build', { events: rows, settings })
    if (cut) {
      result.stats.cut = cut
      result.limits.push(
        `${cut.toLocaleString('en-US')} of the case's ${all.length.toLocaleString('en-US')} Microsoft 365 records were not read: one request holds ${rows.length.toLocaleString('en-US')} of them, the sign-ins first.`,
      )
    }
  }
  if (!result.stats.rows) {
    await clearSessions(caseId)
    return null
  }
  result.builtAt = Date.now()
  result.inputs = inputs
  await db.kv.put({ key: `sessions-${caseId}`, value: result })
  const found = result.sessions.flatMap((s) => sessionFindings(caseId, s)) as unknown as Record<string, unknown>[]
  await replaceFindings(caseId, [SESSION_RULE], found, kase.storage === 'server' ? serverRowLoader(getSource(kase)) : undefined)
  return result
}

async function clearSessions(caseId: number): Promise<void> {
  await getDb().kv.delete(`sessions-${caseId}`)
  await replaceFindings(caseId, [SESSION_RULE], [])
}

export async function loadSessions(caseId: number): Promise<SessionResult | null> {
  return ((await getDb().kv.get(`sessions-${caseId}`))?.value as SessionResult) ?? null
}

/** Whether the case's evidence changed after the sessions were read. */
export async function sessionsStale(caseId: number, r: SessionResult): Promise<boolean> {
  return r.inputs !== (await evidenceStamp(caseId))
}

const signIn = (x: SessionStep) => x.act === 'sign-in' && x.by !== 'owner'
const rowsOf = (steps: SessionStep[]) => [...new Set(steps.flatMap((x) => x.rows))]

/**
 * The findings of a session. The first cites the sign-ins made by someone else, or the first record of
 * theirs when no sign-in was read: it is the way in, and a story starts there. What they did to stay
 * or to hide is a finding of its own, so a story gives it its own phase; the mail and files they read
 * are the session's records, listed on its page.
 */
export function sessionFindings(caseId: number, s: M365Session): Finding[] {
  const attacker = s.verdict === 'attacker'
  const places = s.places.filter((p) => p.role === s.verdict || p.role === 'relay')
  const did = Object.entries(s.acts)
    .map(([a, n]) => `${ACT_LABEL[a] ?? a} ${n}`)
    .join(', ')
  const why = places.flatMap((p) => p.reasons.map((r) => `- ${r.text}`)).join('\n')
  const steps = s.steps ?? []
  const lasting = LASTING.filter((a) => s.acts[a])
  const make = (over: Pick<Finding, 'key' | 'title' | 'description' | 'severity' | 'refs' | 'attack' | 'tags'> & Partial<Finding>): Finding => ({
    caseId,
    ruleId: SESSION_RULE,
    confidence: s.certainty || 'low',
    source: 'events',
    ts: s.since ?? s.start,
    entities: { user: s.user, ip: [...new Set(places.flatMap((p) => p.ips))].slice(0, 5).join(', '), ...(s.sessionId ? { session: s.sessionId } : {}) },
    count: over.refs.length,
    status: 'new',
    createdAt: Date.now(),
    ...over,
  })
  const ways = steps.filter(signIn)
  const cites = ways.length ? rowsOf(ways) : s.rowIds.slice(0, 1)
  const out = [
    make({
      key: `${SESSION_RULE}|${s.id}`,
      title: attacker ? `Stolen session of ${s.user}: ${s.howLabel}` : `Session of ${s.user} to check: it may have been used by someone else`,
      description: `${attacker ? `Certainty ${s.certainty}.` : `The signs are not enough to say so. If it was: ${s.howLabel}.`} ${s.rowCount} record(s) from ${places.map((p) => p.network.label).join(', ') || 'an unknown network'}: ${did}. The Sessions page lists them.\n\n${why}`,
      severity: attacker ? (s.certainty === 'high' ? 'critical' : 'high') : lasting.length ? 'medium' : 'low',
      ts: ways[0]?.ts ?? s.since ?? s.start,
      tsEnd: s.until ?? s.end,
      refs: cites.slice(0, CITED),
      count: cites.length,
      attack: attacker ? (HOW_ATTACK[s.how] ?? ['T1078.004']) : ['T1078.004'],
      tags: ['initial-access', 'session', ...(s.how ? [s.how] : [])],
    }),
  ]
  if (!attacker) return out
  for (const act of lasting) {
    const done = steps.filter((x) => x.act === act && x.by !== 'owner')
    if (!done.length) continue
    const rows = rowsOf(done)
    out.push(
      make({
        key: `${SESSION_RULE}|${s.id}|${act}`,
        title: `Done in the stolen session of ${s.user}: ${ACT_LABEL[act]}`,
        description: done
          .slice(0, 10)
          .map((x) => `- ${x.summary || x.operation} (in the session by its ${x.link.field}, ${x.link.value})`)
          .join('\n'),
        severity: 'high',
        ts: done[0].ts,
        tsEnd: done[done.length - 1].end,
        refs: rows.slice(0, CITED),
        count: rows.length,
        attack: [ACT_ATTACK[act]],
        tags: ['session'],
      }),
    )
  }
  return out
}
