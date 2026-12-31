/**
 * What a control would have done to each step of a story, asked of the server
 * (backend/services/analysis/controls.py, docs/controls.md). The page posts the story and, of the
 * records behind its steps, the fields the controls read; the server keeps nothing.
 */
import { apiPost } from '../../api/client'
import { getDb, type Case } from '../../db/schema'
import { recordRef } from '../recordKeys'
import { settingsForRules } from '../rules'
import { getSource } from '../source'
import { refRow, type StoryStep } from '../stories'
import type { StoryView } from '../storyDecisions'

export type Effect = 'stops' | 'may' | 'no'
export interface Control {
  /** a control of the catalogue, or `patch:CVE-…` for the fix of one named vulnerability */
  id: string
  group: 'identity' | 'mail' | 'exposure' | 'host' | 'network'
  mitigations: string[]
  source: string
  cve?: string
}
export interface Verdict {
  control: string
  step: string
  effect: Effect
  why: string
  args: Record<string, string | number>
  /** it stops the step only if the control existed by then: the analyst's date says */
  dated?: boolean
}
/** A step that led to another. `all`: the later one cannot do without it; otherwise it is one of several ways to it. */
export interface Need {
  from: string
  to: string
  kind: 'session' | 'process' | 'hop' | 'source' | 'address' | 'mail' | 'lure' | 'presence'
  all: boolean
  /** a record states the tie; otherwise time, place or an address does */
  sure: boolean
}
export interface ReadStep {
  id: string
  ts: number
  title: string
  host: string | null
  phase: string | null
  /** what the intruder did; the others are the records around it, not judged */
  attack: boolean
  /** refused at the time: there was nothing left to stop */
  failed: boolean
  /** the record keys of its rows, to find an analyst's decision on it again */
  keys: string[]
}
export interface Reading {
  version: number
  controls: Control[]
  verdicts: Verdict[]
  needs: Need[]
  steps: ReadStep[]
  stats: { steps: number; read: number; attack: number; failed: number; withoutRecord: number }
}

// what of a record is posted, in the server's order (ROW_FIELDS and DATA_KEYS there; a test compares them)
export const CONTROL_ROW_FIELDS = [
  'id',
  'ts',
  'eventId',
  'provider',
  'channel',
  'category',
  'operation',
  'status',
  'computer',
  'user',
  'upn',
  'targetUser',
  'targetDomain',
  'subjectUser',
  'logonType',
  'ipAddress',
  'workstation',
  'image',
  'processName',
  'parentImage',
  'parentProcessName',
  'commandLine',
  'scriptBlockText',
  'serviceFile',
  'targetObject',
  'summary',
  'auth',
  'attachments',
  'fromAddr',
  'to',
  'cc',
  'bcc',
] as const
export const CONTROL_DATA_KEYS = [
  'authenticationRequirement',
  'authenticationProtocol',
  'originalTransferMethod',
  'clientAppUsed',
  'isCompliant',
  'isManaged',
  'incomingTokenType',
  'ConsentContext.IsAdminConsent',
  'ForwardTo',
  'ForwardAsAttachmentTo',
  'RedirectTo',
  'ForwardingSmtpAddress',
  'ForwardingAddress',
] as const

/** the records read of one step, and of a story: a step folded from more says how many were not read */
const PER_STEP = 50
const PER_STORY = 5_000
const LONG = 4_000

type Row = Record<string, unknown>

export function slimControlRow(row: Row): Row {
  const out: Row = {}
  for (const k of CONTROL_ROW_FIELDS) {
    const v = row[k]
    if (v != null && v !== '') out[k] = typeof v === 'string' ? v.slice(0, LONG) : v
  }
  if (Array.isArray(out.attachments)) out.attachments = (out.attachments as Row[]).map(({ ext, realExt, flags, category, inline }) => ({ ext, realExt, flags, category, inline }))
  if (out.auth) out.auth = { dmarc: (out.auth as Row).dmarc }
  for (const k of ['to', 'cc', 'bcc']) if (Array.isArray(out[k])) out[k] = (out[k] as Row[]).slice(0, 200).map((a) => ({ domain: a.domain }))
  const from = (row.data ?? {}) as Row
  const data: Row = {}
  for (const k of CONTROL_DATA_KEYS) if (from[k] != null && from[k] !== '') data[k] = from[k]
  out.data = data
  return out
}

/** The records to read: those of the steps a finding, the chain or the attacker's address marks, the ones with a finding first. */
function wanted(steps: StoryStep[], attacker: Set<string>): string[] {
  const marked = steps.filter((s) => s.findings.length || s.tie.kind === 'flag' || s.tie.kind === 'chain' || (s.ip && attacker.has(s.ip)))
  return [...marked.filter((s) => s.findings.length), ...marked.filter((s) => !s.findings.length)].flatMap((s) => s.refs.slice(0, PER_STEP)).slice(0, PER_STORY)
}

async function rowsFor(kase: Case, refs: string[]): Promise<Map<string, Row>> {
  const db = getDb()
  const out = new Map<string, Row>()
  for (const source of ['events', 'mails'] as const) {
    const ids = refs
      .map(refRow)
      .filter((r) => r?.source === source)
      .map((r) => r!.id)
    const prefix = source === 'mails' ? 'mail' : 'event'
    for (let i = 0; i < ids.length; i += 500) {
      const some = ids.slice(i, i + 500)
      let rows: Row[]
      if (kase.storage === 'server') {
        const filter = { conditions: [{ field: 'id', op: 'in' as const, value: some }] }
        const src = getSource(kase)
        rows = (source === 'mails' ? await src.searchMails(filter, some.length) : await src.searchEvents(filter, some.length, undefined, true)).rows as unknown as Row[]
      } else rows = (source === 'mails' ? await db.mails.bulkGet(some) : await db.events.bulkGet(some)).filter((r) => r && r.caseId === kase.id) as unknown as Row[]
      for (const r of rows) out.set(`${prefix}:${Number(r.id)}`, r)
    }
  }
  return out
}

/** Read a story against the controls. The steps the analyst disputed are left out, as everywhere else. */
export async function readControls(kase: Case, view: StoryView): Promise<Reading> {
  const { story } = view
  const steps = story.steps.filter((s) => view.steps.get(s.id)?.verdict !== 'disputed')
  const refs = wanted(steps, new Set(story.attackerAddresses))
  const keys = new Set(steps.flatMap((s) => s.findings.flatMap((f) => [f.key, f.ruleId])))
  const [rows, findings, evidence] = await Promise.all([rowsFor(kase, refs), getDb().findings.where('caseId').equals(kase.id!).toArray(), getDb().evidence.where('caseId').equals(kase.id!).toArray()])
  const files = new Map(evidence.map((e) => [e.id!, e]))
  const got = await apiPost<Omit<Reading, 'steps'> & { steps: Pick<ReadStep, 'id' | 'attack' | 'failed'>[] }>('/api/controls/replay', {
    story: { subject: story.subject, steps, lineage: story.lineage, attackerAddresses: story.attackerAddresses },
    findings: findings.filter((f) => keys.has(f.key) || keys.has(f.ruleId)).map(({ key, ruleId, attack, tags }) => ({ key, ruleId, attack, tags })),
    rows: Object.fromEntries([...rows].map(([ref, r]) => [ref, slimControlRow(r)])),
    settings: settingsForRules(kase),
  })
  const by = new Map(steps.map((s) => [s.id, s]))
  return {
    ...got,
    steps: got.steps.map((s) => {
      const { ts, title, host, phase, refs: all, source } = by.get(s.id)!
      const own = all.slice(0, PER_STEP).flatMap((r) => (rows.has(r) ? [recordRef(rows.get(r)!, source, files.get(Number(rows.get(r)!.evidenceId))).key] : []))
      return { ...s, ts, title, host, phase, keys: own }
    }),
  }
}
