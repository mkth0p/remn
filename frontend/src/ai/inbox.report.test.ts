import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case, type Finding } from '../db/schema'
import { DEFAULT_REPORT, findingInReport, loadReportSettings, saveReportSettings, selectForReport } from '../data/review'
import { KEY_FINDING_RULE } from '../data/keyFindings'
import { buildIncidents } from '../rules/incidents'
import { acceptAll, acceptProposals, heldForReview, loadInbox, propose, settingsHides, undoProposal } from './inbox'

let db: RemnDB
const kase = { id: 1, name: 'c', settings: defaultSettings(), storage: 'browser', createdAt: 1, updatedAt: 1 } as Case
let n = 0
const finding = (patch: Partial<Finding> = {}): Finding => ({
  caseId: 1,
  key: `k|${++n}`,
  ruleId: 'ps-policy',
  title: 'Change PowerShell policies to an insecure level',
  source: 'events',
  severity: 'medium',
  refs: [n],
  entities: { computer: 'PC-1' },
  count: 1,
  attack: [],
  ts: n,
  status: 'new',
  createdAt: 1,
  ...patch,
})

beforeEach(async () => {
  db = new RemnDB(`inbox-report-${Math.random()}`)
  setDb(db)
  await db.cases.add(kase)
})
afterEach(async () => {
  db.close()
  await db.delete()
})

const base = { reason: 'vendor installer noise', citations: [{ source: 'events' as const, id: 1 }], by: 'agent' as const }

describe('proposals that shape the report', () => {
  it('decides every finding of a noisy rule at once, leaves the analyst decisions alone, and undoes it', async () => {
    await db.findings.bulkAdd([finding(), finding(), finding({ status: 'escalated', decidedBy: 'analyst' }), finding({ ruleId: 'other' })])
    const p = await propose(1, {
      ...base,
      kind: 'rule_decision',
      title: 'reviewed · out',
      target: 'rule:ps-policy',
      ruleDecision: { ruleId: 'ps-policy', ruleTitle: 't', decision: 'reviewed', include: false, from: 'medium', count: 3, analyst: 1 },
    })
    // leaving items out of the report is never taken by "accept all"
    expect(heldForReview(p)).toMatch(/out of the report/)
    expect((await acceptAll(kase)).accepted).toBe(0)
    await acceptProposals(kase, [p.id])
    const after = await db.findings.toArray()
    expect(after.filter((f) => f.ruleId === 'ps-policy' && f.decidedBy === 'ai').map((f) => [f.status, f.reportExclude])).toEqual([
      ['reviewed', true],
      ['reviewed', true],
    ])
    expect(after.find((f) => f.decidedBy === 'analyst')).toMatchObject({ status: 'escalated' })
    expect(after.find((f) => f.decidedBy === 'analyst')?.reportExclude).toBeUndefined()
    expect(after.find((f) => f.ruleId === 'other')?.status).toBe('new')
    await undoProposal(kase, p.id)
    const back = await db.findings.toArray()
    expect(back.filter((f) => f.ruleId === 'ps-policy' && f.decidedBy !== 'analyst').every((f) => f.status === 'new' && !f.reportExclude && !f.decidedBy)).toBe(true)
  })

  it('changes what prints, holds a change that hides content, and puts the settings back on undo', async () => {
    const hides = await propose(1, {
      ...base,
      kind: 'report_settings',
      title: 's',
      settings: { set: { includeReviewed: false, minSeverity: 'high' }, from: { includeReviewed: true, minSeverity: 'medium' } },
    })
    expect(heldForReview(hides)).toMatch(/raise the floor from medium to high/)
    expect(heldForReview(hides)).toMatch(/turn off reviewed/)
    await acceptProposals(kase, [hides.id])
    expect(await loadReportSettings(1)).toMatchObject({ includeReviewed: false, minSeverity: 'high' })
    await undoProposal(kase, hides.id)
    expect(await loadReportSettings(1)).toMatchObject({ includeReviewed: true, minSeverity: 'medium' })
    expect(settingsHides({ minSeverity: 'low', includeFp: true, chainDetail: 'all' }, { minSeverity: 'medium', includeFp: false, chainDetail: 'weighted' })).toBeNull()
  })

  it('leaves reviewed findings out when the report says so', () => {
    const reviewed = finding({ status: 'reviewed' })
    expect(findingInReport(reviewed, DEFAULT_REPORT)).toBe(true)
    expect(findingInReport(reviewed, { ...DEFAULT_REPORT, includeReviewed: false })).toBe(false)
    expect(findingInReport(finding({ status: 'escalated' }), { ...DEFAULT_REPORT, includeReviewed: false })).toBe(true)
  })

  it('writes the client sections the analyst kept after editing, holds one that replaces text, and undoes it', async () => {
    await saveReportSettings(1, { ...DEFAULT_REPORT, client: { ...DEFAULT_REPORT.client, impact: 'written by hand' } })
    const p = await propose(1, { ...base, kind: 'report_fields', title: 'f', fields: { set: { initialAccess: 'none: an insider', impact: 'tenders copied' }, replaces: ['impact'] } })
    expect(heldForReview(p)).toMatch(/replace text already written in impact/)
    await acceptProposals(kase, [p.id], { [p.id]: { fields: { set: { initialAccess: 'none: an insider (edited)' }, replaces: [] } } })
    expect((await loadReportSettings(1)).client).toMatchObject({ initialAccess: 'none: an insider (edited)', impact: 'written by hand' })
    await undoProposal(kase, p.id)
    expect((await loadReportSettings(1)).client).toMatchObject({ initialAccess: '', impact: 'written by hand' })
  })

  it('adds a key finding that stands alone, prints, is accepted in bulk, and goes on undo', async () => {
    await db.findings.add(finding({ entities: { targetUser: 'jdoe' }, ruleId: 'logon-hours', status: 'escalated', severity: 'low' }))
    const p = await propose(1, {
      ...base,
      kind: 'key_finding',
      title: 'key',
      keyFinding: {
        title: '616 files copied to a USB disk',
        description: 'd',
        severity: 'critical',
        source: 'events',
        refs: [1, 2],
        ts: 5,
        tsEnd: 9,
        entities: { targetUser: 'jdoe' },
        attack: ['T1052'],
      },
    })
    expect(heldForReview(p)).toBeNull()
    await acceptAll(kase)
    const all = await db.findings.toArray()
    const key = all.find((f) => f.ruleId === KEY_FINDING_RULE)!
    expect(key).toMatchObject({ status: 'escalated', severity: 'critical', decidedBy: 'ai', refs: [1, 2] })
    // on its own, not folded into the user's logon incident
    expect(buildIncidents(all).map((i) => i.findings.length)).toEqual([1, 1])
    expect(selectForReport(all, [], {}, DEFAULT_REPORT).findings.map((f) => f.ruleId)).toEqual([KEY_FINDING_RULE])
    const accepted = (await loadInbox(1))[0]
    expect(accepted.applied?.created).toEqual({ source: 'findings', id: key.id })
    await undoProposal(kase, p.id)
    expect(await db.findings.where('ruleId').equals(KEY_FINDING_RULE).count()).toBe(0)
  })
})

describe('a section proposed for the report', () => {
  it('adds the section, holds one that replaces a section of the same title, and undo takes it back out', async () => {
    const section = { id: 's1', title: 'Files downloaded', body: 'b', columns: ['file'], rows: [['a.zip']], after: 'incidents' as const, by: 'ai' as const }
    const p = await propose(1, { ...base, kind: 'report_section', title: 's', section })
    expect(heldForReview(p)).toBeNull()
    await acceptProposals(kase, [p.id])
    expect((await loadReportSettings(1)).customSections.map((c) => c.title)).toEqual(['Files downloaded'])
    const again = await propose(1, { ...base, kind: 'report_section', title: 's2', section: { ...section, id: 's2', rows: [['b.zip']], replaces: true } })
    expect(heldForReview(again)).toMatch(/replace the section "Files downloaded"/)
    await acceptProposals(kase, [again.id])
    expect((await loadReportSettings(1)).customSections.map((c) => c.rows)).toEqual([[['b.zip']]])
    await undoProposal(kase, again.id)
    await undoProposal(kase, p.id)
    expect((await loadReportSettings(1)).customSections).toEqual([])
  })

  it('holds turning the stories off like any section', () => {
    expect(settingsHides({ includeStories: false }, { includeStories: true })).toMatch(/turn off stories/)
  })
})
