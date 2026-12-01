/**
 * The approval inbox: everything the agent wants to change in a case waits here for the analyst.
 *
 * The model has no tool that writes to the case. A review decision, a note or timeline entry, row
 * marks, a detection rule or the executive summary is queued as a proposal with its reason and
 * the rows it cites; the analyst accepts it (one by one or all at once) or rejects it, and only
 * the acceptance writes. An accepted proposal keeps what it replaced, so it can be undone. Nothing
 * in the evidence can accept a proposal: acceptance is a click in this page, and a proposal made
 * after the agent read text addressed to a model, or evidence too long for that check to read
 * whole, is marked and never accepted in bulk: "accept all" leaves it for a one-by-one look.
 *
 * Stored in kv `ai-inbox-<case>` in the shape the case bundle remaps on import (refs as
 * {source, id}, row ids under `refs`, review targets under `target`).
 */
import { create } from 'zustand'
import { getDb, type CaseNote, type Finding, type RowMark, type RowMarkVerdict, type Severity } from '../db/schema'
import { addNote, deleteNote } from '../data/caseNotes'
import { loadRowMarks, markRows, clearRowMarks } from '../data/rowMarks'
import { getSource } from '../data/source'
import { useStore } from '../state/store'
import { appendLedger } from './ledger'
import type { RowRef } from './evidence'
import { refKey } from './evidence'
import type { Case } from '../db/schema'
import type { Decision, TriageEntry } from '../data/aiReview'
import { loadReportSettings, saveReportSettings, type ClientReport, type CustomSection, type ReportSettings } from '../data/review'
import { addKeyFinding, type KeyFindingDraft } from '../data/keyFindings'

export type ProposalKind = 'decision' | 'note' | 'row_mark' | 'rule' | 'summary' | 'report_settings' | 'rule_decision' | 'report_fields' | 'key_finding' | 'report_section'

/** The report settings the agent may propose: what prints, not who the report is for or how it looks. */
export type ProposedReportSettings = Partial<
  Pick<
    ReportSettings,
    | 'minSeverity'
    | 'includeChains'
    | 'includeGraphs'
    | 'chainDetail'
    | 'includeTimeline'
    | 'includeTasks'
    | 'includeNotes'
    | 'includeIocs'
    | 'includeEvidence'
    | 'includeFp'
    | 'includeReviewed'
    | 'onlyReviewed'
    | 'includeStories'
  >
>

/** The parts of the client report the agent may draft: the conclusion, the scope and the advice, all text. */
export const REPORT_FIELDS = [
  'objectives',
  'periodFrom',
  'periodTo',
  'systemsIn',
  'systemsOut',
  'accountsIn',
  'accountsOut',
  'initialAccess',
  'rootCause',
  'confidenceBasis',
  'impact',
  'recShort',
  'recMedium',
  'recLong',
] as const satisfies readonly (keyof ClientReport)[]
export type ReportField = (typeof REPORT_FIELDS)[number]
export type ProposedReportFields = Partial<Record<ReportField, string>>

/** A finding's decision as it was before a rule-wide decision, for undo. */
export interface FindingBefore {
  id: number
  status: Finding['status']
  severityOverride?: Severity
  reportExclude?: boolean
  decidedBy?: 'analyst' | 'ai'
  decidedAt?: number
  aiReason?: string
}
export type ProposalStatus = 'pending' | 'accepted' | 'rejected' | 'superseded'

export interface Proposal {
  id: string
  kind: ProposalKind
  status: ProposalStatus
  /** one line for the list */
  title: string
  reason: string
  citations: RowRef[]
  /** decision: 'finding:<id>' | 'chain:<id>' | 'incident:<id>' */
  target?: string
  /** `from`: the item's severity when the decision was proposed, so a proposal that lowers it is known */
  decision?: { decision?: Decision; severity?: Severity; from?: Severity; include?: boolean; unlink?: number[]; narrative?: string; note?: string }
  note?: { kind: CaseNote['kind']; text: string; ts?: number | null; link?: CaseNote['link'] }
  mark?: { source: 'events' | 'mails'; refs: number[]; verdict: RowMarkVerdict; tags: string[] }
  rule?: { yaml: string; ruleId: string; test: { findings: number; errors: string[]; sample: string[] } }
  summary?: { text: string }
  /** report_settings: the settings to change, and what each was when proposed (`from`) */
  settings?: { set: ProposedReportSettings; from: ProposedReportSettings }
  /**
   * rule_decision: one decision on every finding of a rule outside an attack chain. `from` is the
   * worst severity among them when proposed, `count` how many there were, `analyst` how many of
   * those an analyst had decided (left as they are when it is accepted)
   */
  ruleDecision?: { ruleId: string; ruleTitle: string; decision?: Decision; severity?: Severity; from?: Severity; include?: boolean; count: number; analyst: number }
  /** report_fields: the client report's text fields to write, and the ones holding text already when proposed */
  fields?: { set: ProposedReportFields; replaces: ReportField[] }
  keyFinding?: KeyFindingDraft
  /** report_section: the section to add, or to put in place of the custom section of the same title (`replaces`) */
  section?: CustomSection & { replaces?: boolean }
  createdAt: number
  decidedAt?: number
  by: 'agent' | 'triage' | 'chat'
  model?: string
  /** the conversation that proposed it */
  session?: number
  /** the run had read evidence text addressed to a model before it proposed this */
  exposed?: boolean
  /** the run had read evidence too long or too deeply nested for that check to read whole */
  unchecked?: boolean
  /** what accepting it replaced, for undo */
  applied?: {
    entry?: TriageEntry
    /** the note or custom rule it added ({source, id}: the case bundle renumbers both on import) */
    created?: { source: 'caseNotes' | 'customRules' | 'findings'; id: number }
    /** report_settings and report_fields: the settings as they were */
    settingsBefore?: ProposedReportSettings
    fieldsBefore?: ProposedReportFields
    /** rule_decision: the findings it changed, as they were (under `findings`, so a bundle import renumbers them) */
    findings?: FindingBefore[]
    /** report_section: the custom sections as they were */
    sectionsBefore?: CustomSection[]
    previousSummary?: { text: string | null; by: unknown; at: unknown }
    marksBefore?: RowMark[]
    undone?: boolean
  }
  error?: string
}

/** bumped on every change, so the views that list proposals reload */
export const useInbox = create<{ version: number }>(() => ({ version: 0 }))
const bump = () => useInbox.setState((s) => ({ version: s.version + 1 }))

const key = (caseId: number) => `ai-inbox-${caseId}`
const KEEP_DECIDED = 400

export async function loadInbox(caseId: number): Promise<Proposal[]> {
  const row = await getDb().kv.get(key(caseId))
  return ((row?.value as { items?: Proposal[] } | undefined)?.items ?? []).slice()
}

const queues = new Map<number, Promise<unknown>>()
/** Read, change and write the inbox of one case, one change at a time. */
export function updateInbox<T>(caseId: number, change: (items: Proposal[]) => T | Promise<T>): Promise<T> {
  const prev = queues.get(caseId) ?? Promise.resolve()
  const next = prev
    .catch(() => undefined)
    .then(async () => {
      const items = await loadInbox(caseId)
      const out = await change(items)
      const pending = items.filter((p) => p.status === 'pending')
      const decided = items.filter((p) => p.status !== 'pending').slice(-KEEP_DECIDED)
      await getDb().kv.put({ key: key(caseId), value: { items: [...decided, ...pending].sort((a, b) => a.createdAt - b.createdAt) } })
      bump()
      return out
    })
  queues.set(caseId, next)
  return next
}

export const newProposalId = () => `p-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`

/** Queue a proposal. A pending proposal on the same target (decisions) or the same summary is superseded by the new one. */
export async function propose(caseId: number, p: Omit<Proposal, 'id' | 'status' | 'createdAt'> & { id?: string }): Promise<Proposal> {
  const proposal: Proposal = { ...p, id: p.id ?? newProposalId(), status: 'pending', createdAt: Date.now() }
  await updateInbox(caseId, (items) => {
    for (const it of items) {
      if (it.status !== 'pending') continue
      const same =
        (p.kind === 'decision' && it.kind === 'decision' && it.target === p.target) ||
        (p.kind === 'rule_decision' && it.kind === 'rule_decision' && it.target === p.target) ||
        (p.kind === 'summary' && it.kind === 'summary') ||
        (p.kind === 'report_settings' && it.kind === 'report_settings') ||
        (p.kind === 'report_section' && it.kind === 'report_section' && it.section?.title.toLowerCase() === p.section?.title.toLowerCase())
      if (same) {
        it.status = 'superseded'
        it.decidedAt = Date.now()
      }
    }
    items.push(proposal)
  })
  await appendLedger(caseId, 'proposal', `${p.kind}: ${p.title}`, {
    id: proposal.id,
    kind: p.kind,
    target: p.target,
    by: p.by,
    model: p.model,
    exposed: p.exposed || undefined,
    unchecked: p.unchecked || undefined,
    cites: p.citations.map(refKey).slice(0, 40),
  })
  return proposal
}

export const pendingCount = (items: Proposal[]) => items.filter((p) => p.status === 'pending').length

// ---------------------------------------------------------------------------
// accepting, rejecting, undoing
// ---------------------------------------------------------------------------
async function applyOne(kase: Case, p: Proposal): Promise<Proposal['applied']> {
  const caseId = kase.id!
  const db = getDb()
  switch (p.kind) {
    case 'decision': {
      const { applyProposedDecision } = await import('../data/aiReview')
      const entry = await applyProposedDecision(caseId, p)
      return { entry }
    }
    case 'note': {
      const n = p.note!
      const id = await addNote(caseId, n.kind, n.text, { ts: n.ts ?? Date.now(), link: n.link, ...(n.kind === 'timeline' && n.ts == null ? { untimed: true } : {}) })
      return { created: { source: 'caseNotes', id } }
    }
    case 'row_mark': {
      const m = p.mark!
      const before = await loadRowMarks(caseId, m.source, m.refs)
      const ds = getSource(kase)
      const rows: Record<string, unknown>[] = []
      for (const id of m.refs) {
        const row = m.source === 'events' ? await ds.getEvent(id) : (await ds.getMail(id))?.row
        rows.push((row as Record<string, unknown> | null) ?? { id })
      }
      await markRows(caseId, m.source, rows, { verdict: m.verdict, addTags: m.tags, reason: p.reason, by: 'ai' })
      // without the table id: a bundle import renumbers marks, and undo finds the current mark by row
      return { marksBefore: [...before.values()].map(({ id: _id, ...rest }) => rest as RowMark) }
    }
    case 'rule': {
      const r = p.rule!
      const id = await db.customRules.add({ caseId, ruleId: r.ruleId, yaml: r.yaml, enabled: true, updatedAt: Date.now() })
      useStore.getState().bumpRules()
      return { created: { source: 'customRules', id } }
    }
    case 'summary': {
      const [text, by, at] = await Promise.all([db.kv.get(`report-summary-${caseId}`), db.kv.get(`report-summary-by-${caseId}`), db.kv.get(`report-summary-at-${caseId}`)])
      await db.kv.bulkPut([
        { key: `report-summary-${caseId}`, value: p.summary!.text },
        { key: `report-summary-by-${caseId}`, value: 'ai' },
        { key: `report-summary-at-${caseId}`, value: Date.now() },
      ])
      return { previousSummary: { text: (text?.value as string | undefined) ?? null, by: by?.value ?? null, at: at?.value ?? null } }
    }
    case 'report_settings': {
      const cur = await loadReportSettings(caseId)
      const set = p.settings!.set
      const before = Object.fromEntries(Object.keys(set).map((k) => [k, cur[k as keyof ReportSettings]])) as ProposedReportSettings
      await saveReportSettings(caseId, { ...cur, ...set })
      return { settingsBefore: before }
    }
    case 'report_fields': {
      const cur = await loadReportSettings(caseId)
      const set = p.fields!.set
      const before = Object.fromEntries(Object.keys(set).map((k) => [k, cur.client[k as ReportField]])) as ProposedReportFields
      await saveReportSettings(caseId, { ...cur, client: { ...cur.client, ...set } })
      return { fieldsBefore: before }
    }
    case 'rule_decision': {
      const r = p.ruleDecision!
      const targets = await ruleDecisionTargets(caseId, r.ruleId)
      const now = Date.now()
      const status: Finding['status'] | undefined = r.decision === 'escalated' || r.decision === 'reviewed' || r.decision === 'false_positive' ? r.decision : undefined
      const changed: FindingBefore[] = []
      for (const f of targets) {
        if (f.decidedBy === 'analyst') continue
        changed.push({ id: f.id!, status: f.status, severityOverride: f.severityOverride, reportExclude: f.reportExclude, decidedBy: f.decidedBy, decidedAt: f.decidedAt, aiReason: f.aiReason })
        await db.findings.update(f.id!, {
          ...(status ? { status } : {}),
          ...(r.severity ? { severityOverride: r.severity === f.severity ? undefined : r.severity } : {}),
          ...(r.include != null ? { reportExclude: r.include ? undefined : true } : {}),
          decidedBy: 'ai',
          decidedAt: now,
          aiReason: p.reason || undefined,
        })
      }
      return { findings: changed }
    }
    case 'report_section': {
      const cur = await loadReportSettings(caseId)
      const { replaces: _r, ...section } = p.section!
      const same = (x: CustomSection) => x.title.trim().toLowerCase() === section.title.trim().toLowerCase()
      const next = cur.customSections.some(same) ? cur.customSections.map((x) => (same(x) ? section : x)) : [...cur.customSections, section]
      await saveReportSettings(caseId, { ...cur, customSections: next })
      return { sectionsBefore: cur.customSections }
    }
    case 'key_finding': {
      const id = await addKeyFinding(caseId, p.keyFinding!, 'ai', p.reason)
      return { created: { source: 'findings', id } }
    }
  }
}

/**
 * The findings a rule-wide decision reaches: every finding of the rule in the case but those linked
 * to an attack chain, which are decided with their chain.
 */
export async function ruleDecisionTargets(caseId: number, ruleId: string): Promise<Finding[]> {
  const db = getDb()
  const all = await db.findings.where('[caseId+ruleId]').equals([caseId, ruleId]).toArray()
  const chains = (await db.kv.get(`chains-${caseId}`))?.value as { chains?: { id: string }[] } | undefined
  if (!chains?.chains?.length) return all
  const [{ loadChains }, { chainMembership }] = await Promise.all([import('../data/chains'), import('../rules/incidents')])
  const res = await loadChains(caseId)
  if (!res?.chains.length) return all
  const everything = await db.findings.where('caseId').equals(caseId).toArray()
  const membership = chainMembership(everything, res.chains)
  return all.filter((f) => f.id == null || !membership.has(f.id))
}

/** Accept proposals (the analyst's click): each is written, logged, and kept with what it replaced. */
export async function acceptProposals(kase: Case, ids: string[], edits: Record<string, Partial<Proposal>> = {}): Promise<{ accepted: number; failed: { id: string; error: string }[] }> {
  const caseId = kase.id!
  const failed: { id: string; error: string }[] = []
  let accepted = 0
  for (const id of ids) {
    const items = await loadInbox(caseId)
    const found = items.find((x) => x.id === id)
    if (!found || found.status !== 'pending') continue
    const p: Proposal = { ...found, ...(edits[id] ?? {}) }
    try {
      const applied = await applyOne(kase, p)
      await updateInbox(caseId, (all) => {
        const it = all.find((x) => x.id === id)
        if (it) Object.assign(it, edits[id] ?? {}, { status: 'accepted', decidedAt: Date.now(), applied, error: undefined })
      })
      await appendLedger(caseId, 'accepted', `${p.kind}: ${p.title}`, { id, kind: p.kind, edited: edits[id] ? Object.keys(edits[id]) : undefined })
      accepted++
    } catch (e) {
      const error = (e as Error).message || String(e)
      failed.push({ id, error })
      await updateInbox(caseId, (all) => {
        const it = all.find((x) => x.id === id)
        if (it) it.error = error
      })
    }
  }
  return { accepted, failed }
}

const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }

/**
 * Why a decision waits for the analyst whatever was read before it, or null. What a lure in the
 * evidence would ask for is a decision that hides: one that lowers a severity, leaves an item out
 * of the report or dismisses it as a false positive (a benign chain).
 */
export function heldByAction(p: Proposal): string | null {
  if (p.kind === 'report_settings' && p.settings) return settingsHides(p.settings.set, p.settings.from)
  if (p.kind === 'report_section' && p.section?.replaces) return `it would replace the section "${p.section.title}" already in the report`
  if (p.kind === 'report_fields' && p.fields?.replaces.length) return `it would replace text already written in ${p.fields.replaces.join(', ')}`
  const d = p.kind === 'decision' ? p.decision : p.kind === 'rule_decision' ? p.ruleDecision : undefined
  if (d?.decision === 'false_positive') return 'it would mark the item a false positive'
  if (d?.decision === 'benign') return 'it would mark the chain benign'
  if (d?.include === false) return 'it would leave the item out of the report'
  if (d?.severity && !d.from) return `it would set the severity to ${d.severity}, and the severity it replaces was not recorded`
  if (d?.severity && d.from && RANK[d.severity] < RANK[d.from]) return `it would lower the severity from ${d.from} to ${d.severity}`
  return null
}

const SECTIONS: (keyof ProposedReportSettings)[] = [
  'includeChains',
  'includeGraphs',
  'includeTimeline',
  'includeTasks',
  'includeNotes',
  'includeIocs',
  'includeEvidence',
  'includeReviewed',
  'includeStories',
]
const DETAIL = { linked: 0, weighted: 1, all: 2 } as const

/** What a settings change would take out of the report, or null when it only adds. */
export function settingsHides(set: ProposedReportSettings, from: ProposedReportSettings): string | null {
  const out: string[] = []
  if (set.minSeverity && from.minSeverity && RANK[set.minSeverity] > RANK[from.minSeverity]) out.push(`raise the floor from ${from.minSeverity} to ${set.minSeverity}`)
  if (set.minSeverity && !from.minSeverity) out.push(`set the floor to ${set.minSeverity}`)
  const off = SECTIONS.filter((k) => set[k] === false && from[k] !== false)
  if (off.length) out.push(`turn off ${off.map((k) => k.replace(/^include/, '').toLowerCase()).join(', ')}`)
  if (set.onlyReviewed === true && from.onlyReviewed !== true) out.push('print reviewed items only')
  if (set.includeFp === false && from.includeFp !== false) out.push('leave the false positives out')
  if (set.chainDetail && from.chainDetail && DETAIL[set.chainDetail] < DETAIL[from.chainDetail]) out.push(`print fewer chain steps (${set.chainDetail})`)
  return out.length ? `it would ${out.join(', ')}` : null
}

/**
 * Why a proposal waits for the analyst to look at it alone, or null when "accept all" may take it.
 * A decision that hides waits whatever the check for text addressed to a model found, since that
 * check finds only the phrasings it has patterns for (a lure in another language, encoded or split
 * passes). What it did find, and what it could not read whole, keep any proposal out too.
 */
export function heldForReview(p: Proposal): string | null {
  const byAction = heldByAction(p)
  if (byAction) return byAction
  if (p.exposed) return 'the agent proposed it after reading evidence text addressed to a model'
  if (p.unchecked) return 'the agent proposed it after reading evidence too long or too deeply nested to check whole for such text'
  return null
}

/** "Accept all": every pending proposal but those held for review, which stay pending. */
export async function acceptAll(kase: Case): Promise<{ accepted: number; failed: { id: string; error: string }[]; held: number }> {
  const pending = (await loadInbox(kase.id!)).filter((p) => p.status === 'pending').reverse()
  const bulk = pending.filter((p) => !heldForReview(p))
  const r = await acceptProposals(
    kase,
    bulk.map((p) => p.id),
  )
  return { ...r, held: pending.length - bulk.length }
}

export async function rejectProposals(caseId: number, ids: string[], why = ''): Promise<void> {
  const done: Proposal[] = []
  await updateInbox(caseId, (all) => {
    for (const it of all)
      if (ids.includes(it.id) && it.status === 'pending') {
        it.status = 'rejected'
        it.decidedAt = Date.now()
        done.push(it)
      }
  })
  for (const p of done) await appendLedger(caseId, 'rejected', `${p.kind}: ${p.title}`, { id: p.id, kind: p.kind, why: why || undefined })
}

/** Put back what an accepted proposal changed. */
export async function undoProposal(kase: Case, id: string): Promise<void> {
  const caseId = kase.id!
  const db = getDb()
  const p = (await loadInbox(caseId)).find((x) => x.id === id)
  if (!p || p.status !== 'accepted' || !p.applied || p.applied.undone) return
  const a = p.applied
  if (a.entry) {
    const { undoEntry } = await import('../data/aiReview')
    await undoEntry(caseId, a.entry)
  }
  if (a.created?.source === 'caseNotes') await deleteNote(a.created.id)
  if (a.created?.source === 'findings') {
    await db.findings.delete(a.created.id)
  }
  if (a.settingsBefore || a.fieldsBefore || a.sectionsBefore) {
    const cur = await loadReportSettings(caseId)
    await saveReportSettings(caseId, {
      ...cur,
      ...(a.settingsBefore ?? {}),
      client: { ...cur.client, ...(a.fieldsBefore ?? {}) },
      ...(a.sectionsBefore ? { customSections: a.sectionsBefore } : {}),
    })
  }
  if (a.findings?.length) {
    for (const f of a.findings) {
      const { id, ...was } = f
      await db.findings.update(id, { ...was, severityOverride: was.severityOverride, reportExclude: was.reportExclude, decidedBy: was.decidedBy, decidedAt: was.decidedAt, aiReason: was.aiReason })
    }
  }
  if (a.created?.source === 'customRules') {
    await db.customRules.delete(a.created.id)
    useStore.getState().bumpRules()
  }
  if (a.previousSummary) {
    const s = a.previousSummary
    if (s.text == null) await db.kv.bulkDelete([`report-summary-${caseId}`, `report-summary-by-${caseId}`, `report-summary-at-${caseId}`])
    else
      await db.kv.bulkPut([
        { key: `report-summary-${caseId}`, value: s.text },
        { key: `report-summary-by-${caseId}`, value: s.by },
        { key: `report-summary-at-${caseId}`, value: s.at },
      ])
  }
  if (a.marksBefore && p.mark) {
    const had = new Set(a.marksBefore.map((m) => m.rowId))
    await clearRowMarks(
      caseId,
      p.mark.source,
      p.mark.refs.filter((r) => !had.has(r)),
    )
    const current = await loadRowMarks(caseId, p.mark.source, [...had])
    if (a.marksBefore.length) await db.rowMarks.bulkPut(a.marksBefore.map((m) => ({ ...m, id: current.get(m.rowId)?.id })))
  }
  await updateInbox(caseId, (all) => {
    const it = all.find((x) => x.id === id)
    if (it?.applied) it.applied.undone = true
  })
  await appendLedger(caseId, 'undone', `${p.kind}: ${p.title}`, { id, kind: p.kind })
}
