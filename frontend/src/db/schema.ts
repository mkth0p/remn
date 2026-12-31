import Dexie, { type Table } from 'dexie'
import { uuid4 } from '../util/uuid'
import { anchorStoredFindings } from '../data/findingAnchors'
import { PANEL_IDS } from '../investigation/contract'

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type EvidenceKind = 'evtx' | 'mail' | 'package' | 'disk'
export type EvidenceStatus = 'hashing' | 'uploading' | 'parsing' | 'done' | 'error'

export interface CaseSettings {
  internalDomains: string[]
  /** ISO country codes where sign-ins are expected (M365 / Entra rules) */
  expectedCountries?: string[]
  vipNames: string[]
  /** display names of everyone in the organisation (Sublime's $org_display_names); VIPs are the subset that matters most */
  orgDisplayNames?: string[]
  adminAccounts: string[]
  serviceAccounts: string[]
  internalIps: string[]
  businessHours: { start: number; end: number; tz: string }
  weekendDays: number[] // 0 = Sunday ... 6 = Saturday
  brands: string[]
  /** senders (addresses or domains) the analyst trusts: risk capped, spoofing rules skip them */
  trustedSenders: string[]
  /** mailing lists and forwarders whose ARC seal is trusted to vouch for the original authentication */
  trustedArcSealers?: string[]
  networkAllowed: boolean
  providers: string[] // reputation providers enabled (empty = all configured)
  includeRaw: boolean
  /** server store only: run the deep attachment analyzers (macros, PDF, archives) during ingestion */
  deepAttachments?: boolean
  /** server store only: keep mail bodies / raw headers */
  keepBodies?: boolean
  /** run the enabled rules when an ingest finishes so the findings never lag the evidence (default on) */
  autoRunRules?: boolean
  /** browser store only: parse .evtx files in this browser, never uploading them (default off) */
  parseEvtxInBrowser?: boolean
  /** a collection laid out like a drive: also read its $MFT and USN journal (default off; millions of rows, and slower) */
  readFileSystem?: boolean
  /**
   * which findings the rules raise, 1 (fewest false positives) to 5 (every finding), from each
   * rule's measured noise on clean machines (data/detectionLevel.ts). A new case starts at
   * DEFAULT_DETECTION_LEVEL there (2); a case from before levels has none and raises every
   * finding, as it always did.
   */
  detectionLevel?: number
}

export const defaultSettings = (): CaseSettings => ({
  internalDomains: [],
  expectedCountries: [],
  vipNames: [],
  orgDisplayNames: [],
  adminAccounts: [],
  serviceAccounts: [],
  internalIps: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '::1', 'fe80::/10', 'fc00::/7'],
  businessHours: { start: 8, end: 19, tz: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC' },
  weekendDays: [0, 6],
  brands: [],
  trustedSenders: [],
  networkAllowed: false,
  providers: [],
  includeRaw: true,
})

export interface Case {
  id?: number
  name: string
  analyst?: string
  notes?: string
  createdAt: number
  updatedAt: number
  settings: CaseSettings
  /** 'browser' = rows in IndexedDB (portable, small cases); 'server' = rows in a DuckDB case store (GB-scale). */
  storage?: 'browser' | 'server'
  /** UUID of the server case store when storage === 'server'. */
  serverKey?: string
  /** A bundle restore still writing this case's rows (data/caseBundle.ts), under this Web Lock; gone once it finishes. */
  restoring?: { lock?: string; since: number }
}

export function newServerKey(): string {
  return uuid4().toLowerCase()
}

export interface Evidence {
  id?: number
  caseId: number
  name: string
  size: number
  kind: EvidenceKind
  format?: string
  sha256Client?: string
  sha256Server?: string
  integrity: 'pending' | 'verified' | 'mismatch'
  addedAt: number
  lastModified?: number
  status: EvidenceStatus
  progress?: number
  count: number
  stats?: Record<string, unknown>
  error?: string
  note?: string
  analyst?: string
  /** the Web Lock its import holds while it runs (data/interruptedImports.ts) */
  importLock?: string
  /** where the file was parsed: 'browser' when it never left this page */
  parsedIn?: 'browser' | 'server'
  /** the job reading it on the server, for a disk image: the page may be closed and opened again meanwhile */
  serverJob?: string
  /** the date order and time zone the file was read in where it does not say (data/dateSetting.ts) */
  dates?: DateSetting
}

/**
 * What the analyst says of one evidence file's dates where the file cannot say: the order of a
 * numeric date's day and month, and the zone of a time written without one. Microsoft 365 and
 * Entra exports are read with it; the import says which records it applied to.
 */
export interface DateSetting {
  order?: 'day-first' | 'month-first'
  /** UTC, an offset (+02:00) or an IANA zone name (Europe/Paris) */
  zone?: string
}

export interface EventRow {
  recordKind?: 'event' | 'observation'
  artifactType?: string
  observedAt?: number | null
  packageId?: string
  sourceFile?: string
  sourceSha256?: string
  sourceIndex?: number
  memberIndex?: number
  parserVersion?: string
  /** a cloud record's own identity (UAL AuditData.Id, Graph sign-in id): the case holds it once */
  recordKey?: string
  id?: number
  caseId: number
  evidenceId: number
  recordId?: number | null
  ts: number | null
  tsIso?: string | null
  eventId: number | null
  provider?: string | null
  channel?: string | null
  computer?: string | null
  level?: number | null
  levelName?: string | null
  category?: string | null
  description?: string | null
  summary?: string
  targetUser?: string | null
  targetDomain?: string | null
  subjectUser?: string | null
  subjectDomain?: string | null
  logonType?: number | null
  logonTypeName?: string | null
  ipAddress?: string | null
  ipPort?: number | null
  workstation?: string | null
  status?: string | null
  subStatus?: string | null
  statusText?: string | null
  authPackage?: string | null
  processName?: string | null
  commandLine?: string | null
  parentProcessName?: string | null
  serviceName?: string | null
  serviceFile?: string | null
  taskName?: string | null
  memberName?: string | null
  groupName?: string | null
  shareName?: string | null
  relativeTargetName?: string | null
  objectName?: string | null
  scriptBlockText?: string | null
  image?: string | null
  parentImage?: string | null
  destinationIp?: string | null
  destinationPort?: number | null
  query?: string | null
  targetFilename?: string | null
  targetObject?: string | null
  threatName?: string | null
  path?: string | null
  message?: string | null
  data?: Record<string, unknown>
  raw?: string
  [key: string]: unknown
}

export interface AttachmentSummary {
  name: string
  ext: string
  realExt: string
  realMime?: string
  size: number
  sha256: string | null
  md5: string | null
  risk: number
  flags: string[]
  category?: string | null
  inline?: boolean
  details?: Record<string, unknown>
  rescoreLimited?: boolean
}

export interface MailAssessment {
  version: string
  confidence: 'low' | 'medium' | 'high'
  groups: Record<string, number>
  attachmentRisk: number
  expectedSender: boolean
  limitations: string[]
}

export interface UrlEntry {
  url: string
  normalized: string
  defanged: string
  host: string
  domain: string
  scheme?: string
  flags: string[]
  text?: string
  source?: string
}

export interface MailRow {
  id?: number
  caseId: number
  evidenceId: number
  sourceIndex?: number
  sourceFormat?: string
  sourceName?: string
  folder: string
  subject: string
  date: number | null
  dateIso?: string | null
  fromName: string
  fromNameNorm: string
  fromAddr: string
  fromDomain: string
  fromRegistrable: string
  replyTo: { name: string; addr: string; domain: string }[]
  returnPath: string | null
  to: { name: string; addr: string; domain: string }[]
  cc: { name: string; addr: string; domain: string }[]
  bcc: { name: string; addr: string; domain: string }[]
  recipientCount: number
  messageId: string | null
  inReplyTo?: string | null
  references?: string[]
  xMailer?: string | null
  priority?: string | null
  originIp: string | null
  originIpSource?: string | null
  originHelo?: string | null
  originRdns?: string | null
  hopCount: number
  hops: Record<string, unknown>[]
  auth: Record<string, unknown>
  textPreview?: string
  keywordHits: Record<string, string[]>
  hiddenText?: string[]
  urls: UrlEntry[]
  urlCount: number
  htmlInfo?: Record<string, unknown>
  attachments: AttachmentSummary[]
  attachmentCount: number
  maxAttachmentRisk: number
  lookalike: Record<string, unknown>
  replyToLookalike?: Record<string, unknown> | null
  /** sender baseline / campaign enrichment (data/enrich.ts), absent until the pass runs */
  senderPrevalence?: 'new' | 'rare' | 'common'
  senderPriorCount?: number
  senderFirstSeen?: number
  senderDaysKnown?: number
  senderSolicited?: boolean | null
  senderAuthRegression?: boolean
  campaignId?: string
  campaignSize?: number
  campaignSenders?: number
  flags: string[]
  risk: number
  assessment?: MailAssessment
  size?: number | null
  reputation?: { originIp?: { verdict: string }; worst?: string; checkedAt?: number }
  [key: string]: unknown
}

export interface MailBody {
  mailId: number
  caseId: number
  bodyText: string | null
  bodyHtml: string | null
  headersText: string | null
  visibleText: string | null
  /** the text of the attachments that hold some, as JSON [{name, text, cut?}]; absent when none does */
  attachmentText?: string | null
}

export interface AttachmentRow extends AttachmentSummary {
  id?: number
  caseId: number
  mailId: number
  evidenceId: number
  mailSubject?: string
  fromAddr?: string
  date?: number | null
}

export interface UrlRow extends UrlEntry {
  id?: number
  caseId: number
  mailId: number
  evidenceId: number
}

/** A step of a sequence rule in a finding: its rows are the next `rows` of the finding's refs (rules/sequence.ts stepRefs). */
export interface FindingStep {
  name: string
  rows: number
  /** the time of its first row */
  ts: number | null
}
export interface Finding {
  id?: number
  caseId: number
  ruleId: string
  key: string
  title: string
  description?: string
  severity: Severity
  confidence?: 'low' | 'medium' | 'high'
  source: 'events' | 'mails'
  ts: number | null
  tsEnd?: number | null
  entities: Record<string, string>
  count: number
  /** the rows the finding cites, by their id in this browser (renumbered when evidence is added again) */
  refs: number[]
  /** the steps of a sequence rule, whose rows `refs` holds step after step */
  steps?: FindingStep[]
  /**
   * the record key of each of those rows, in the same order (data/recordKeys.ts): the file's
   * SHA-256 and the record's place in it, which re-ingest and case import leave unchanged; empty
   * where the row could not be read. A decision on a one-row finding is archived under it
   * (data/findingAnchors.ts), so it follows the record and not the row id.
   */
  recordKeys?: string[]
  attack: string[]
  tags?: string[]
  status: 'new' | 'reviewed' | 'false_positive' | 'escalated'
  notes?: string
  createdAt: number
  escalation?: string
  /**
   * how many findings of the rule on this host this one stands for, when the case's detection level
   * folded them into one (data/detectionLevel.ts); absent for a finding raised on its own
   */
  folded?: number
  /** analyst rescoring (Review page); the rule severity stays in `severity` */
  severityOverride?: Severity
  /** kept out of the report whatever its severity */
  reportExclude?: boolean
  /** taken out of its attack chain by the analyst (or the model): decided on its own again */
  chainUnlinked?: boolean
  /** who made the last decision on this finding */
  decidedBy?: 'analyst' | 'ai'
  /** when that decision was made (data/findingPriority.ts says it beside a past false positive) */
  decidedAt?: number
  /** the model's reason when it decided (kept apart from the analyst's note) */
  aiReason?: string
  /** who wrote the note last (a note the model drafted is replaced by the next triage; the analyst's is kept) */
  notesBy?: 'analyst' | 'ai'
  /** an external engine's finding (Hayabusa): the id of the Sigma rule it ran, as the engine reports it */
  sigmaId?: string
  /**
   * the same detection by an external engine: its rule ran the Sigma rule this finding's rule was
   * converted from (the same id), on the same record. One finding is kept for both, and this names
   * the other (data/engineDuplicates.ts)
   */
  alsoBy?: { engine: string; ruleId: string; title: string; severity: Severity }[]
}

/** kv iocs-capped-<caseId>: the imports that stopped collecting indicators at the limit, or the recount after a removal that did. */
export interface IocsCapped {
  limit: number
  files: string[]
  rebuilt?: boolean
}

export interface Ioc {
  id?: number
  caseId: number
  kind: 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'user' | 'host'
  value: string
  sources: string[]
  firstSeen: number | null
  lastSeen: number | null
  count: number
  reputation?: Record<string, unknown> | null
  checkedAt?: number | null
  verdict?: string | null
  tags?: string[]
}

export interface Facet {
  id?: number
  caseId: number
  source: 'events' | 'mails'
  field: string
  value: string
  count: number
}

export interface AiSession {
  id?: number
  caseId: number
  title: string
  messages: Record<string, unknown>[]
  createdAt: number
  updatedAt: number
  /** the refs the tools returned in this conversation, which its answers may cite (ai/evidence.ts) */
  seen?: string[]
  /** the investigation plan as the agent last wrote it */
  plan?: { title: string; status: string }[]
}

/**
 * One entry of a case's AI ledger: what the model was asked, which tools it ran (with a hash of each
 * result, not the result), what it proposed and what the analyst decided. Entries are chained by
 * hash (`prev` → `hash`), so an edited or removed entry breaks the chain; see ai/ledger.ts.
 */
export interface AiLedgerEntry {
  id?: number
  caseId: number
  seq: number
  at: number
  kind: 'run' | 'tool' | 'proposal' | 'accepted' | 'rejected' | 'undone' | 'answer' | 'notice' | 'triage'
  text: string
  /** JSON detail (a string, so the hash covers exactly what was stored) */
  data: string
  prev: string
  hash: string
}

export interface SavedSearch {
  id?: number
  caseId: number
  name: string
  source: 'events' | 'mails'
  filter: Record<string, unknown>
  createdAt: number
}

export interface CustomRule {
  id?: number
  caseId: number | null // null = global
  ruleId: string
  yaml: string
  enabled: boolean
  updatedAt: number
}

export interface KV {
  key: string
  value: unknown
}

/** Analyst-authored case material (Case notes view): timeline entries, tasks and notes. */
export type RowMarkVerdict = 'relevant' | 'noise' | 'pivot'

/**
 * What a row was, at the moment it was marked.
 *
 * Row ids are not stable: deleting evidence and re-ingesting it renumbers everything, which is a
 * routine mid-case action when a fuller collection arrives. Recording where the row came from lets
 * a later pass re-attach the mark without any change to this schema.
 */
export interface RowProvenance {
  sourceFile: string | null
  sourceSha256: string | null
  sourceIndex: number | null
  /** EventRecordID for an EVTX row: unique within its channel and file. */
  recordId: number | null
  channel: string | null
  computer: string | null
  messageId: string | null
  ts: number | null
}

/** An analyst's verdict on one evidence row. Never stored on the row itself: that is evidence. */
export interface RowMark {
  id?: number
  caseId: number
  source: 'events' | 'mails'
  rowId: number
  evidenceId: number | null
  verdict: RowMarkVerdict
  tags: string[]
  reason: string
  provenance?: RowProvenance
  by: 'analyst' | 'ai'
  createdAt: number
  updatedAt: number
}

export interface CaseNote {
  id?: number
  caseId: number
  kind: 'note' | 'task' | 'timeline'
  text: string
  /** event time for timeline entries; creation time otherwise */
  ts: number
  /** a timeline entry added from a row with no event time (a collected artefact): ts only orders it */
  untimed?: boolean
  createdAt: number
  updatedAt: number
  done?: boolean
  severity?: string
  /** the row, finding or chain a timeline entry was added from */
  link?: { source: 'events' | 'mails' | 'findings' | 'chains' | 'stories'; id: number | string; label?: string }
}

/**
 * What the analyst cites for an answer: an event or mail row, or a finding. A row is held by its
 * record key (data/recordKeys.ts), which removing and adding the evidence again, or importing the
 * case elsewhere, leaves unchanged; the row id beside it is where it was last seen, and is looked
 * up again from the key when it no longer names that record (data/questions/answers.ts).
 */
export interface QuestionCitation {
  source: 'events' | 'mails' | 'findings'
  /** a row's id when it was cited (renumbered by a bundle import, stale after re-ingest) */
  rowId?: number
  /** a row's record key: file SHA-256 and place in the file */
  recordKey?: string
  /** a finding's key as its decision is archived (data/findingAnchors.ts reviewKey) */
  key?: string
  /** what the report prints: the file and record, or the finding's title */
  label: string
  ts?: number | null
  addedAt: number
}

/** The analyst's answer to one investigative question of the case (a DFIQ Conclusion). */
export interface QuestionAnswer {
  id?: number
  caseId: number
  /** the DFIQ id (Q1074) or REMN's own (Q0001) */
  questionId: string
  status: 'open' | 'answered' | 'cannot'
  text: string
  citations: QuestionCitation[]
  createdAt: number
  updatedAt: number
}

export class RemnDB extends Dexie {
  cases!: Table<Case, number>
  evidence!: Table<Evidence, number>
  events!: Table<EventRow, number>
  mails!: Table<MailRow, number>
  mailBodies!: Table<MailBody, number>
  attachments!: Table<AttachmentRow, number>
  urls!: Table<UrlRow, number>
  findings!: Table<Finding, number>
  iocs!: Table<Ioc, number>
  facets!: Table<Facet, number>
  aiSessions!: Table<AiSession, number>
  aiLedger!: Table<AiLedgerEntry, number>
  savedSearches!: Table<SavedSearch, number>
  customRules!: Table<CustomRule, number>
  kv!: Table<KV, string>
  caseNotes!: Table<CaseNote, number>
  rowMarks!: Table<RowMark, number>
  questionAnswers!: Table<QuestionAnswer, number>

  constructor(name = 'remn') {
    super(name)
    this.version(1).stores({
      cases: '++id, name, createdAt',
      evidence: '++id, caseId, kind, status, sha256Client',
      events: '++id, caseId, evidenceId, ts, eventId, [caseId+ts], [caseId+eventId], [caseId+evidenceId], computer, targetUser, subjectUser, ipAddress, logonType, channel, provider, category',
      mails: '++id, caseId, evidenceId, date, [caseId+date], [caseId+evidenceId], fromAddr, fromDomain, fromRegistrable, fromNameNorm, originIp, folder, risk, messageId, *flags',
      mailBodies: 'mailId, caseId',
      attachments: '++id, caseId, mailId, evidenceId, sha256, ext, realExt, risk, *flags',
      urls: '++id, caseId, mailId, evidenceId, host, domain, *flags',
      findings: '++id, caseId, ruleId, severity, ts, status, key, [caseId+ruleId], [caseId+status]',
      iocs: '++id, caseId, kind, value, [caseId+kind+value], [caseId+kind], verdict',
      facets: '++id, caseId, [caseId+source+field], [caseId+source+field+value]',
      aiSessions: '++id, caseId, updatedAt',
      savedSearches: '++id, caseId, source',
      customRules: '++id, caseId, ruleId',
      kv: 'key',
    })
    this.version(2).stores({ caseNotes: '++id, caseId, kind, ts, [caseId+kind], [caseId+ts]' })
    this.version(3).stores({
      events:
        '++id, caseId, evidenceId, ts, eventId, [caseId+id], [caseId+artifactType], [caseId+ts], [caseId+eventId], [caseId+evidenceId], computer, targetUser, subjectUser, ipAddress, logonType, channel, provider, category',
      mails: '++id, caseId, evidenceId, date, [caseId+id], [caseId+date], [caseId+evidenceId], fromAddr, fromDomain, fromRegistrable, fromNameNorm, originIp, folder, risk, messageId, *flags',
    })
    // A new table only: existing stores are untouched, so an existing case opens without an
    // upgrade function and without rewriting a single row.
    this.version(4).stores({
      rowMarks: '++id, caseId, [caseId+source+rowId], [caseId+source], [caseId+verdict], evidenceId, *tags',
    })
    // One index more on events, for the record keys of cloud audit and sign-in rows. A row
    // without a key (every event log row) is not in it, so the upgrade adds nothing for those.
    this.version(5).stores({
      events:
        '++id, caseId, evidenceId, ts, eventId, [caseId+id], [caseId+artifactType], [caseId+ts], [caseId+eventId], [caseId+evidenceId], [caseId+recordKey], computer, targetUser, subjectUser, ipAddress, logonType, channel, provider, category',
    })
    // The AI ledger: one row per entry, appended and never rewritten.
    this.version(6).stores({ aiLedger: '++id, caseId, [caseId+seq]' })
    // No store changes: findings gain the record keys of the rows they cite, and the decisions
    // archived under a row id move to the key of that row's record (data/findingAnchors.ts).
    this.version(7)
      .stores({})
      .upgrade((tx) =>
        anchorStoredFindings({
          findings: tx.table('findings'),
          events: tx.table('events'),
          mails: tx.table('mails'),
          evidence: tx.table('evidence'),
          kv: tx.table('kv'),
        }),
      )
    // A new table only, for the answers to the case's investigative questions: nothing existing is
    // rewritten, so an existing case opens without an upgrade function.
    this.version(8).stores({ questionAnswers: '++id, caseId, [caseId+questionId]' })
  }
}

let _db: RemnDB | null = null
export function getDb(): RemnDB {
  if (!_db) _db = new RemnDB()
  return _db
}
/** Test hook: point the module at another database instance. */
export function setDb(db: RemnDB | null): void {
  _db = db
}

/** kv keys that belong to one case, the only list of them: deleting, exporting and importing a case read it. */
export const CASE_KV_KEYS = (caseId: number) =>
  [
    'chains',
    'ruleDiags',
    'baseline',
    // the period the analyst set for the evidence coverage map (data/coverage)
    'coverage-period',
    'mail-calibration',
    'report-summary',
    'report-summary-by',
    'report-summary-at',
    'finding-reviews',
    'chain-reviews',
    'report-settings',
    'findingCounts',
    'ai-suggestions',
    'ai-triage',
    // the agent's proposals waiting for the analyst (and the decided ones), and its hypothesis board
    'ai-inbox',
    'ai-hypotheses',
    'relationship-reviews',
    'relationship-aliases',
    'relationship-cache',
    'relationship-stories',
    // the stories and campaigns of the case (data/stories.ts), rebuilt from the evidence, the analyst's notes on them,
    // and the analyst's decisions on them (data/storyDecisions.ts), applied to every build
    'stories',
    'story-notes',
    'story-decisions',
    // the Microsoft 365 sessions read from the evidence (data/sessions.ts)
    'sessions',
    // the rule choices in force when the case was exported (packs, disabled rules), for the record
    'rule-context',
    // facet fields whose distinct values passed what one ingest counts, and the imports that stopped collecting indicators
    'facets-capped',
    'iocs-capped',
    // the analyst's waivers and the time the report was issued as final
    'report-final',
    // the investigative scenarios chosen for the case (data/questions/answers.ts); the answers are rows of questionAnswers
    'question-scenarios',
    // an engine's findings kept inside REMN's finding of the same Sigma rule on the same record (data/engineDuplicates.ts)
    'engine-duplicates',
    // the attacker's sessions and addresses the mailbox exposure is worked out from (data/exposure/attacker.ts)
    'exposure',
    // the counts worked out from them, as the Mailbox exposure page last showed them, for the report
    'exposure-result',
    // the host check last opened and the traces the analyst set aside (data/fleet/decisions.ts)
    'fleet',
    // the Investigation area: the story it is on, and what each of its panels keeps (investigation/panelState.ts)
    'investigation',
    ...PANEL_IDS.map((p) => `investigation-${p}`),
  ].map((p) => `${p}-${caseId}`)

/**
 * The attacker memory (data/attackerMemory/): what is remembered across cases, one row a record, and
 * the last comparison of a case with it. Not among CASE_KV_KEYS on purpose: those travel in the case
 * bundle, and what another client's case held must not.
 */
export const ATTACKER_MEMORY_PREFIX = 'attacker-memory:'
export const ATTACKER_LAST_KEY = (caseId: number) => `attacker-memory-last-${caseId}`

/** kv keys of one case that carry an extra suffix after the case id (one record per hypothesis). */
export const CASE_KV_PREFIXES_WITH_SUFFIX = (caseId: number) => [`relationship-hypothesis-${caseId}-`]

/**
 * Every table whose rows carry a caseId. One list, because it was previously written twice inside
 * deleteCaseData and a table added to only one of them would be left behind on delete.
 */
export const CASE_TABLES = (db: RemnDB): Table<{ caseId: number }, number>[] =>
  [
    db.events,
    db.mails,
    db.mailBodies,
    db.attachments,
    db.urls,
    db.findings,
    db.iocs,
    db.facets,
    db.aiSessions,
    db.aiLedger,
    db.savedSearches,
    db.evidence,
    db.caseNotes,
    db.rowMarks,
    db.questionAnswers,
  ] as Table<{ caseId: number }, number>[]

export async function deleteCaseData(db: RemnDB, caseId: number): Promise<void> {
  const tables = CASE_TABLES(db)
  await db.transaction('rw', [...tables, db.kv], async () => {
    for (const t of tables) await t.where('caseId').equals(caseId).delete()
    await db.kv.bulkDelete(CASE_KV_KEYS(caseId)) // chain snapshot, diagnostics, calibration state, archived reviews
    // the pseudonym gateway's key and map (ai/gateway.ts): the case's alone, and never in a bundle
    await db.kv.delete(`ai-vault-${caseId}`)
    await db.kv.where('key').startsWith(`relationship-ai-${caseId}-`).delete()
    await db.kv.where('key').startsWith(`relationship-hypothesis-${caseId}-`).delete()
    // what the attacker memory took from the case, unless the analyst chose to keep it past the case
    await db.kv.delete(ATTACKER_LAST_KEY(caseId))
    await db.kv
      .where('key')
      .startsWith(ATTACKER_MEMORY_PREFIX)
      .filter((r) => (r.value as { caseId?: number; keep?: boolean }).caseId === caseId && !(r.value as { keep?: boolean }).keep)
      .delete()
  })
}

/** Everything of a case, the case row included: rows, derived state, custom rules, and the last-case pointer when it was this one. */
export async function deleteCase(db: RemnDB, caseId: number): Promise<void> {
  await deleteCaseData(db, caseId)
  // what is kept of it in the attacker memory no longer says which case it came from
  await db.kv
    .where('key')
    .startsWith(ATTACKER_MEMORY_PREFIX)
    .modify((r) => {
      const m = r.value as { caseId: number | null; links?: Record<string, unknown> }
      if (m.caseId === caseId) m.caseId = null
      if (m.links) delete m.links[caseId]
    })
  await db.customRules.where('caseId').equals(caseId).delete()
  await db.cases.delete(caseId)
  const last = await db.kv.get('lastCase')
  if (last?.value === caseId) await db.kv.delete('lastCase')
}

/** The rows of one evidence, and the evidence row itself unless `keepRecord` (an import that stopped keeps its record). */
export async function deleteEvidenceData(db: RemnDB, caseId: number, evidenceId: number, keepRecord = false): Promise<void> {
  await db.transaction('rw', [db.events, db.mails, db.mailBodies, db.attachments, db.urls, db.evidence], async () => {
    await db.events.where('[caseId+evidenceId]').equals([caseId, evidenceId]).delete()
    const mailIds = await db.mails.where('[caseId+evidenceId]').equals([caseId, evidenceId]).primaryKeys()
    if (mailIds.length) {
      await db.mailBodies.where('mailId').anyOf(mailIds).delete()
    }
    await db.mails.where('[caseId+evidenceId]').equals([caseId, evidenceId]).delete()
    await db.attachments.where('evidenceId').equals(evidenceId).delete()
    await db.urls.where('evidenceId').equals(evidenceId).delete()
    if (!keepRecord) await db.evidence.delete(evidenceId)
  })
}

export async function estimateStorage(): Promise<{ usage: number; quota: number; persisted: boolean | null } | null> {
  try {
    if (navigator.storage?.estimate) {
      const e = await navigator.storage.estimate()
      const persisted = navigator.storage.persisted ? await navigator.storage.persisted() : null
      return { usage: e.usage ?? 0, quota: e.quota ?? 0, persisted }
    }
  } catch {
    /* ignore */
  }
  return null
}

/**
 * Ask the browser to keep this site's storage. Without it, a browser short of space may clear the
 * whole IndexedDB of a site it considers idle, and with it every case, finding and decision: in
 * browser-store mode that copy is the only one. Asked when evidence is first added, where it matters.
 */
export async function requestPersistentStorage(): Promise<boolean | null> {
  try {
    if (!navigator.storage?.persist) return null
    if (navigator.storage.persisted && (await navigator.storage.persisted())) return true
    return await navigator.storage.persist()
  } catch {
    return null
  }
}
