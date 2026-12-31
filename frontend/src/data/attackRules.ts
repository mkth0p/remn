/**
 * Detection rules proposed from a confirmed attack (docs/attack-rules.md).
 *
 * The server writes and tests them (backend/services/analysis/attackrules): it is sent the records of
 * the confirmed story's steps and the names the case knows, and keeps neither. This page then runs
 * each rule on the case itself, and the analyst decides. An approved rule is a custom rule of every
 * case; what it was written from, and the words kept out of it, stay with this case.
 */
import { apiPost } from '../api/client'
import { getDb, type Case, type CustomRule, type EventRow, type Evidence, type Finding, type QuestionCitation, type Severity } from '../db/schema'
import type { Subject } from '../investigation/contract'
import { loadPanelState, savePanelState, type Saved } from '../investigation/panelState'
import type { Rule } from '../rules/engine'
import { useStore } from '../state/store'
import { resolveCitation, rowCitation } from './questions/answers'
import { dryRunRules, parseRuleYaml, settingsForRules } from './rules'
import { getSource } from './source'
import { refRow } from './stories'
import type { StoryView } from './storyDecisions'

export interface Variation {
  id: string
  /** elsewhere: on another machine; written: typed otherwise; hidden: someone trying not to be seen */
  group: 'original' | 'elsewhere' | 'written' | 'hidden'
  label: string
  caught: number
  of: number
  seen: boolean
}
export interface CleanTest {
  tested: boolean
  /** why it could not be, when it was not */
  why?: string
  /** the clean machines there are, the records the rule could have matched there and on how many of them */
  of?: number
  scope?: number
  scopeMachines?: number
  /** what it matched */
  records?: number
  machines?: number
  examples?: string[]
  steps?: { name: string; records: number; machines: number }[]
}
export interface RuleTests {
  problems: { code: 'invalid' | 'names' | 'misses-attack' | 'tied' | 'clean'; text: string }[]
  variations: Variation[]
  clean: CleanTest
  names: string[]
}
/** The rule run on this case: what it finds there besides the attack. */
export interface OnCase {
  findings: number
  /** findings that cite no record of a confirmed story, among those the run gave back */
  outside: number
  /** of those, the ones on a record of a finding marked a false positive */
  dismissed: number
  /** more findings than a dry run gives back: `outside` is then of the first ones */
  cut: boolean
  cites: QuestionCitation[]
  error?: string
}
export type Decision = 'approved' | 'rejected'
export interface Proposal {
  id: string
  kind: 'record' | 'sequence'
  /** missed: no rule flagged it; weak: only a low one did; chain: the steps together */
  why: 'missed' | 'weak' | 'chain'
  title: string
  severity: Severity
  yaml: string
  attack: string[]
  tests: RuleTests
  onCase?: OnCase
  /** the records of the attack it was written from */
  cites: QuestionCitation[]
  /** the words of those records kept out of the rule: only this case holds them */
  withheld: { field: string; value: string; why: 'name' | 'unknown' }[]
  edited?: boolean
  decision?: { what: Decision; at: number; reason?: string; scope?: 'every' | 'case'; customId?: number }
}
export interface AttackRules {
  version: 1
  builtAt: number
  proposals: Proposal[]
  setAside: { step: string; title: string; why: string }[]
  detected: { step: string; title: string; by: string[] }[]
  reference: { machines: number; records: number } | null
  cut: boolean
}

interface BuildResponse {
  proposals: { id: string; kind: Proposal['kind']; why: Proposal['why']; rule: Rule; yaml: string; rows: number[]; tests: RuleTests; withheld: Proposal['withheld'] }[]
  setAside: AttackRules['setAside']
  detected: AttackRules['detected']
  reference: AttackRules['reference']
  cut: boolean
}

const PANEL = 'case-to-rule' as const
/** the records of a step sent: a step of a thousand like records says no more than its first ones */
const STEP_ROWS = 25
const NAME_VALUES = 2000
const CITES = 20
/** ids of the rules set aside in any case, so that the next case does not propose them as new; no word of a case is in it */
const REJECTED_KEY = 'attack-rules-rejected'
const FROM_CASE = /^case-[0-9a-f]{10}/

// the fields the server reads of a record (shapes.py, variations.py); a test compares them
export const ATTACK_ROW_FIELDS = [
  'id',
  'ts',
  'eventId',
  'provider',
  'channel',
  'computer',
  'operation',
  'user',
  'subjectUser',
  'targetUser',
  'upn',
  'ipAddress',
  'destinationIp',
  'destinationPort',
  'workstation',
  'image',
  'processName',
  'parentImage',
  'parentProcessName',
  'commandLine',
  'parentCommandLine',
  'originalFileName',
  'serviceName',
  'serviceFile',
  'taskName',
  'taskContent',
  'targetObject',
  'details',
  'newValue',
  'objectName',
  'objectValueName',
  'targetFilename',
  'scriptBlockText',
  'payload',
  'pipeName',
  'imageLoaded',
  'signed',
  'sourceImage',
  'targetImage',
  'grantedAccess',
  'wmiConsumer',
  'shareName',
  'relativeTargetName',
  'data',
] as const

const slim = (row: EventRow): Record<string, unknown> => Object.fromEntries(ATTACK_ROW_FIELDS.filter((f) => row[f] != null && row[f] !== '' && (f !== 'data' || row.operation)).map((f) => [f, row[f]]))

/** The stories a set of rules is made from: the one under investigation, or every confirmed one of the case. */
export function confirmedStories(subject: Pick<Subject, 'story' | 'stories'>): StoryView[] {
  return (subject.story ? [subject.story] : subject.stories).filter((v) => v.call?.verdict === 'confirmed')
}

async function eventsById(kase: Case, ids: number[]): Promise<Map<number, EventRow>> {
  const out = new Map<number, EventRow>()
  const source = getSource(kase)
  const all = [...new Set(ids)]
  for (let i = 0; i < all.length; i += 500) {
    const part = all.slice(i, i + 500)
    const res = await source.searchEvents({ conditions: [{ field: 'id', op: 'in', value: part }] }, part.length, undefined, true)
    for (const r of res.rows) out.set(Number(r.id), r)
  }
  return out
}

/** Every name the case knows: a rule that holds one is refused. */
export async function caseNames(subject: Pick<Subject, 'kase' | 'stories' | 'result' | 'identities'>): Promise<string[]> {
  const { kase } = subject
  const s = kase.settings
  const names = new Set<string>([
    ...s.internalDomains,
    ...s.vipNames,
    ...(s.orgDisplayNames ?? []),
    ...s.adminAccounts,
    ...s.serviceAccounts,
    ...subject.identities.flatMap((i) => (i.kind === 'builtin' ? [] : [i.label, i.org ?? '', ...i.forms.filter((f) => f.kind !== 'sid' && f.kind !== 'object').map((f) => f.value)])),
    ...(subject.result?.hosts ?? []).map((h) => h.name),
    ...subject.stories.flatMap((v) => v.story.hosts),
  ])
  const source = getSource(kase)
  for (const field of ['computer', 'targetUser', 'subjectUser', 'user', 'targetDomain', 'subjectDomain', 'workstation'])
    for (const g of (await source.aggregateEvents({ conditions: [] }, field, NAME_VALUES)).groups) names.add(String(g.value ?? ''))
  // DOMAIN\account, account@domain and host.domain name each of their parts
  return [...new Set([...names].flatMap((n) => [n, ...n.split(/[\\@]/)]).map((n) => n.trim()))].filter((n) => n.length > 2)
}

/** What each rule finds in the case besides the confirmed attack. */
async function tryOnCase(subject: Subject, rules: Rule[], findings: Finding[], evidence: Evidence[]): Promise<Map<string, OnCase>> {
  const attack = new Set<number>()
  // every confirmed story counts as the attack, not the one looked at alone
  for (const v of [...subject.stories, ...(subject.story ? [subject.story] : [])])
    if (v.call?.verdict === 'confirmed')
      for (const st of v.story.steps)
        for (const ref of st.refs) {
          const r = refRow(ref)
          if (r?.source === 'events') attack.add(r.id)
        }
  const dismissed = new Set(findings.filter((f) => f.status === 'false_positive' && f.source === 'events').flatMap((f) => f.refs))
  const runs = await dryRunRules(subject.kase, rules)
  const out = new Map<string, OnCase>()
  const wanted: [string, number][] = []
  for (const [id, r] of runs) {
    const outside = r.sample.filter((f) => !f.refs.some((x) => attack.has(x)))
    out.set(id, {
      findings: r.findings,
      outside: outside.length,
      dismissed: outside.filter((f) => f.refs.some((x) => dismissed.has(x))).length,
      cut: r.findings > r.sample.length,
      cites: [],
      ...(r.errors.length ? { error: r.errors[0] } : {}),
    })
    for (const f of outside.slice(0, 5)) if (f.refs[0] != null) wanted.push([id, f.refs[0]])
  }
  const rows = await eventsById(
    subject.kase,
    wanted.map(([, id]) => id),
  )
  for (const [id, row] of wanted) if (rows.has(row)) out.get(id)!.cites.push(cite(rows.get(row)!, evidence))
  return out
}

const cite = (row: EventRow, evidence: Evidence[]): QuestionCitation =>
  rowCitation(
    row,
    'events',
    evidence.find((e) => e.id === row.evidenceId),
  )

export const loadAttackRules = (subject: Subject): Promise<Saved<AttackRules> | null> => loadPanelState<AttackRules>(PANEL, subject)

/** Write and test rules from the confirmed attack. What the analyst already decided is kept. */
export async function buildAttackRules(subject: Subject, onStage?: (text: string) => void): Promise<AttackRules> {
  const { kase } = subject
  const stories = confirmedStories(subject)
  if (!stories.length) throw new Error('No confirmed story: rules are written only from an attack you confirmed.')
  onStage?.('Reading the records of the attack')
  const db = getDb()
  const [findings, evidence, names] = await Promise.all([db.findings.where('caseId').equals(kase.id!).toArray(), db.evidence.where('caseId').equals(kase.id!).toArray(), caseNames(subject)])
  const attackOf = new Map(findings.map((f) => [f.key, f.attack]))
  const steps = stories.flatMap((v) =>
    v.story.steps
      .filter((st) => st.source === 'events' && v.steps.get(st.id)?.verdict !== 'disputed')
      .map((st) => ({ st, confirmed: v.steps.get(st.id)?.verdict === 'confirmed', ids: st.refs.flatMap((r) => refRow(r)?.id ?? []).slice(0, STEP_ROWS) })),
  )
  const rows = await eventsById(
    kase,
    steps.flatMap((s) => s.ids),
  )
  onStage?.('Writing rules and trying them on altered copies of the attack and on clean machines')
  const res = await apiPost<BuildResponse>('/api/attack-rules/build', {
    names,
    settings: settingsForRules(kase),
    steps: steps.map(({ st, confirmed, ids }) => {
      // a rule approved from this case flags the step it was written from: that is no reason to stop proposing it
      const by = st.findings.filter((f) => !FROM_CASE.test(f.ruleId))
      return {
        id: st.id,
        title: st.title,
        phase: st.phase,
        routine: st.routine,
        confirmed,
        findings: by.map((f) => ({ ruleId: f.ruleId, title: f.title, severity: f.severity })),
        attack: [...new Set(by.flatMap((f) => attackOf.get(f.key ?? '') ?? []))],
        rows: ids.flatMap((id) => (rows.has(id) ? [slim(rows.get(id)!)] : [])),
      }
    }),
  })
  onStage?.('Running them on this case')
  const onCase = await tryOnCase(
    subject,
    res.proposals.map((p) => p.rule),
    findings,
    evidence,
  )
  const before = (await loadAttackRules(subject))?.value.proposals ?? []
  const rejected = await rejectedRules()
  const proposals: Proposal[] = res.proposals.map((p) => {
    const old = before.find((b) => b.id === p.id)
    // what the analyst wrote over the proposal, or decided on it, stands
    if (old?.edited || old?.decision) return { ...old, onCase: old.edited ? old.onCase : onCase.get(p.id) }
    return {
      id: p.id,
      kind: p.kind,
      why: p.why,
      title: p.rule.title,
      severity: p.rule.severity,
      yaml: p.yaml,
      attack: p.rule.attack ?? [],
      tests: p.tests,
      onCase: onCase.get(p.id),
      cites: p.rows.slice(0, CITES).flatMap((id) => (rows.has(id) ? [cite(rows.get(id)!, evidence)] : [])),
      withheld: p.withheld,
      ...(rejected[p.id] ? { decision: { what: 'rejected' as const, at: rejected[p.id], reason: 'Set aside in an earlier case.' } } : {}),
    }
  })
  const value: AttackRules = {
    version: 1,
    builtAt: Date.now(),
    proposals: [...proposals, ...before.filter((b) => b.decision && proposals.every((p) => p.id !== b.id))],
    setAside: res.setAside,
    detected: res.detected,
    reference: res.reference,
    cut: res.cut,
  }
  await savePanelState(PANEL, subject, value)
  return value
}

async function change(subject: Subject, id: string, edit: (p: Proposal) => Proposal): Promise<AttackRules> {
  const saved = await loadAttackRules(subject)
  if (!saved) throw new Error('The proposals of this story are no longer kept; search again.')
  const value = { ...saved.value, proposals: saved.value.proposals.map((p) => (p.id === id ? edit(p) : p)) }
  await savePanelState(PANEL, subject, value)
  return value
}

async function rejectedRules(): Promise<Record<string, number>> {
  return ((await getDb().kv.get(REJECTED_KEY))?.value as Record<string, number> | undefined) ?? {}
}
async function markRejected(id: string, on: boolean): Promise<void> {
  const db = getDb()
  await db.transaction('rw', db.kv, async () => {
    const all = { ...(await rejectedRules()) }
    if (on) all[id] = Date.now()
    else delete all[id]
    await db.kv.put({ key: REJECTED_KEY, value: all })
  })
}

/** The one rule of a YAML text, or why it is not one. */
export function ruleOf(yaml: string): { rule?: Rule; error?: string } {
  const { rules, errors } = parseRuleYaml(yaml)
  if (errors.length) return { error: errors.join('; ') }
  if (rules.length !== 1) return { error: rules.length ? 'one rule at a time' : 'no rule in the text' }
  if (rules[0].source !== 'events') return { error: 'a rule written from events reads events' }
  return { rule: rules[0] }
}

const logic = (r: Rule) => JSON.stringify([r.where, r.exclude, r.sequence, r.group_by, r.threshold, r.window, r.distinct, r.then, r.any_in_group, r.time])

/** Every test again, on the analyst's text; the proposal then holds that text and its tests. */
export async function retestProposal(subject: Subject, p: Proposal, yaml: string): Promise<AttackRules> {
  const { rule, error } = ruleOf(yaml)
  if (!rule) throw new Error(error)
  const first = ruleOf(p.yaml).rule
  // a proposal's id says what it matches: a rule that matches something else is another rule
  if (rule.id === p.id && first && logic(first) !== logic(rule)) {
    yaml = yaml.replace(new RegExp(`^id:\\s*['"]?${p.id}['"]?\\s*$`, 'm'), `id: ${p.id}-edited`)
    rule.id = `${p.id}-edited`
  }
  const db = getDb()
  const caseId = subject.kase.id!
  const [findings, evidence, names] = await Promise.all([db.findings.where('caseId').equals(caseId).toArray(), db.evidence.where('caseId').equals(caseId).toArray(), caseNames(subject)])
  const source = getSource(subject.kase)
  const ids = await Promise.all(p.cites.map((c) => resolveCitation(c, source, evidence, findings)))
  const rows = await eventsById(
    subject.kase,
    ids.flatMap((r) => r.id ?? []),
  )
  if (!rows.size) throw new Error('The records this rule was written from are no longer in the case.')
  const tests = await apiPost<RuleTests>('/api/attack-rules/test', { rule, rows: [...rows.values()].map(slim), names, settings: settingsForRules(subject.kase) })
  const onCase = tests.problems.some((x) => x.code === 'invalid') ? undefined : (await tryOnCase(subject, [rule], findings, evidence)).get(rule.id)
  return change(subject, p.id, (old) => ({ ...old, yaml, title: rule.title, severity: rule.severity, attack: rule.attack ?? [], tests, onCase, edited: true }))
}

/** Why a rule cannot be approved for every case: it does not run, or it holds what only this case has. */
export function approvalBar(p: Proposal): { every: string; here: string } {
  const invalid = p.tests.problems.find((x) => x.code === 'invalid')
  if (invalid) return { every: invalid.text, here: invalid.text }
  const names = p.tests.problems.find((x) => x.code === 'names')
  return { every: names ? names.text : '', here: '' }
}

/**
 * Turn the rule on. For every case it becomes a custom rule of this browser, which carries nothing of
 * where it came from; `case` keeps it to this one. It finds something from the next run of the rules.
 */
export async function approveProposal(subject: Subject, p: Proposal, scope: 'every' | 'case'): Promise<AttackRules> {
  const { rule, error } = ruleOf(p.yaml)
  if (!rule) throw new Error(error)
  const bar = approvalBar(p)[scope === 'every' ? 'every' : 'here']
  if (bar) throw new Error(`Not turned on: ${bar}`)
  const db = getDb()
  const caseId = scope === 'every' ? null : subject.kase.id!
  const customId = await db.transaction('rw', db.customRules, async () => {
    const same = await db.customRules.where('ruleId').equals(rule.id).toArray()
    const held = same.find((c) => c.caseId === caseId)
    const row: CustomRule = { caseId, ruleId: rule.id, yaml: p.yaml, enabled: true, updatedAt: Date.now() }
    if (!held) return db.customRules.add(row)
    await db.customRules.update(held.id!, row)
    return held.id!
  })
  await markRejected(p.id, false)
  useStore.getState().bumpRules()
  return change(subject, p.id, (old) => ({ ...old, decision: { what: 'approved', at: Date.now(), scope, customId } }))
}

/** Set a proposal aside: it is not turned on, and the next case that gives the same rule says it was. */
export async function rejectProposal(subject: Subject, p: Proposal, reason: string): Promise<AttackRules> {
  await markRejected(p.id, true)
  return change(subject, p.id, (old) => ({ ...old, decision: { what: 'rejected', at: Date.now(), reason: reason.trim() } }))
}

/** Take a decision back. A rule that was on is removed from the custom rules. */
export async function reopenProposal(subject: Subject, p: Proposal): Promise<AttackRules> {
  const db = getDb()
  if (p.decision?.what === 'approved') {
    const { rule } = ruleOf(p.yaml)
    const held = p.decision.customId != null ? await db.customRules.get(p.decision.customId) : undefined
    // the id may be another rule's in a browser the case was restored in
    if (held && held.ruleId === rule?.id) await db.customRules.delete(held.id!)
    useStore.getState().bumpRules()
  }
  await markRejected(p.id, false)
  return change(subject, p.id, ({ decision: _, ...old }) => old)
}

/** Whether an approved rule is still on in this browser: the Rules page can turn it off or remove it. */
export async function stillOn(p: Proposal, caseId: number): Promise<boolean> {
  const { rule } = ruleOf(p.yaml)
  const db = getDb()
  const held = await db.customRules
    .where('ruleId')
    .equals(rule?.id ?? '')
    .toArray()
  const disabled = ((await db.kv.get('disabledRules'))?.value as string[] | undefined) ?? []
  return held.some((c) => c.enabled && (c.caseId === null || c.caseId === caseId)) && !disabled.includes(rule?.id ?? '')
}
