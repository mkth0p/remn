import { readFileSync } from 'node:fs'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case } from '../db/schema'
import type { Subject } from '../investigation/contract'
import type { Meta } from '../api/client'
import { useStore } from '../state/store'
import { loadRules } from './rules'
import type { Story, StoryStep } from './stories'
import type { StoryView } from './storyDecisions'

const api = vi.hoisted(() => ({ apiPost: vi.fn() }))
vi.mock('../api/client', async (load) => ({ ...(await load<object>()), ...api }))
const rules = vi.hoisted(() => ({ dryRunRules: vi.fn() }))
vi.mock('./rules', async (load) => ({ ...(await load<object>()), ...rules }))
const source = vi.hoisted(() => ({ searchEvents: vi.fn(), aggregateEvents: vi.fn(), getEvent: vi.fn() }))
vi.mock('./source', () => ({ getSource: () => source }))

import { status } from '../investigation/panels/case-to-rule/status'
import {
  approvalBar,
  approveProposal,
  ATTACK_ROW_FIELDS,
  buildAttackRules,
  caseNames,
  confirmedStories,
  loadAttackRules,
  rejectProposal,
  reopenProposal,
  retestProposal,
  ruleOf,
  stillOn,
  type RuleTests,
} from './attackRules'

const T = Date.UTC(2026, 8, 1)
const settings = { ...defaultSettings(), internalDomains: ['norvane.example'] }
const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings }
const rows = [1, 2, 3].map((id) => ({ id, ts: T + id, evidenceId: 1, eventId: 1, computer: 'NVN-SRV-01', user: 'NORVANE\\h.oster', commandLine: `x${id}`, raw: 'never sent', summary: `record ${id}` }))
const step = (id: number, more: Partial<StoryStep> = {}) =>
  ({ id: `event:${id}`, refs: [`event:${id}`], source: 'events', title: `step ${id}`, findings: [], phase: null, routine: false, ...more }) as unknown as StoryStep
const view = (steps: StoryStep[], verdict: string | undefined = 'confirmed', calls: [string, string][] = []) =>
  ({
    story: { id: 's1', kind: 'host', subject: { kind: 'host', id: 'nvn', label: 'nvn' }, title: 't', start: T, end: T + 9, findings: ['f1'], hosts: ['NVN-SRV-01'], steps } as unknown as Story,
    call: verdict ? { verdict } : undefined,
    steps: new Map(calls.map(([id, v]) => [id, { verdict: v }])),
  }) as unknown as StoryView
const on = (story: StoryView | null, stories = story ? [story] : []): Subject => ({ kase, story, stories, result: null, identities: [] })

const YAML = 'id: case-0123456789\ntitle: vssadmin.exe, with delete, shadows\nseverity: high\nsource: events\nwhere:\n  commandLine|contains: shadows\n'
const tests: RuleTests = { problems: [], variations: [], clean: { tested: true, machines: 0, of: 7 }, names: [] }
const answer = (more: object = {}) => ({
  proposals: [
    {
      id: 'case-0123456789',
      kind: 'record',
      why: 'missed',
      rule: ruleOf(YAML).rule,
      yaml: YAML,
      rows: [1],
      tests,
      withheld: [{ field: 'commandLine', value: 'kestrelholm', why: 'unknown' }],
      ...more,
    },
  ],
  setAside: [],
  detected: [],
  reference: { machines: 7, records: 6_000_000 },
  cut: false,
})
const sample = (...refs: number[][]) => new Map([['case-0123456789', { findings: refs.length, errors: [], diagnostics: [], sample: refs.map((r) => ({ refs: r })) }]])

let db: RemnDB
beforeEach(async () => {
  db = new RemnDB(`attack-${Math.random()}`)
  setDb(db)
  await db.evidence.add({ id: 1, caseId: 1, name: 'a.evtx', status: 'done', count: 3 } as never)
  source.searchEvents.mockReset().mockImplementation(async (f: { conditions: { value: number[] }[] }) => ({ rows: rows.filter((r) => f.conditions[0].value.includes(r.id)) }))
  source.aggregateEvents.mockReset().mockResolvedValue({ groups: [] })
  source.getEvent.mockReset().mockImplementation(async (id: number) => rows.find((r) => r.id === id) ?? null)
  api.apiPost.mockReset().mockResolvedValue(answer())
  rules.dryRunRules.mockReset().mockResolvedValue(sample([1]))
})
afterEach(async () => {
  await db.delete()
})

describe('writing rules from a confirmed attack', () => {
  it('starts only from a confirmed story', async () => {
    const open = on(view([step(1)], ''))
    expect(confirmedStories(open)).toEqual([])
    await expect(buildAttackRules(open)).rejects.toThrow(/confirmed/)
    expect(api.apiPost).not.toHaveBeenCalled()
    expect((await status(open)).state).toBe('blocked')
  })

  it('sends the records without what is not needed, and no disputed step', async () => {
    const low = { ruleId: 'r1', title: 'R1', severity: 'low' }
    const own = { ruleId: 'case-aaaaaaaaaa', title: 'Ours', severity: 'high' }
    await buildAttackRules(on(view([step(1, { findings: [low, own] as never }), step(2), step(3)], 'confirmed', [['event:1', 'confirmed'], ['event:2', 'disputed']]))) // prettier-ignore
    const [path, body] = api.apiPost.mock.calls[0]
    expect(path).toBe('/api/attack-rules/build')
    expect(body.steps.map((s: { id: string }) => s.id)).toEqual(['event:1', 'event:3'])
    expect(body.steps[0]).toMatchObject({ confirmed: true, findings: [low] })
    expect(body.steps[0].findings).toHaveLength(1)
    expect(body.steps[0].rows[0]).not.toHaveProperty('raw')
  })

  it('gives the server every form of the names the case knows', async () => {
    source.aggregateEvents.mockImplementation(async (_: unknown, field: string) => ({ groups: field === 'user' ? [{ value: 'NORVANE\\h.oster' }] : [] }))
    const names = await caseNames(on(view([step(1)])))
    expect(names).toEqual(expect.arrayContaining(['norvane.example', 'NORVANE', 'h.oster', 'NVN-SRV-01']))
  })

  it('counts what the rule finds in the case besides the attack, and what was marked a false positive', async () => {
    await db.findings.add({ caseId: 1, key: 'k', source: 'events', status: 'false_positive', refs: [3], ruleId: 'r' } as never)
    rules.dryRunRules.mockResolvedValue(sample([1], [2], [3]))
    const v = await buildAttackRules(on(view([step(1)])))
    expect(v.proposals[0].onCase).toMatchObject({ findings: 3, outside: 2, dismissed: 1 })
    expect(v.proposals[0].onCase?.cites).toHaveLength(2)
  })
})

describe('deciding on a rule', () => {
  const subject = on(view([step(1)]))
  const first = async () => (await buildAttackRules(subject)).proposals[0]

  it('is off until approved, and what is kept for every case holds nothing of this one', async () => {
    const p = await first()
    expect(await db.customRules.count()).toBe(0)
    expect(await status(subject)).toMatchObject({ state: 'review', next: [{ rank: 2 }] })
    const v = await approveProposal(subject, p, 'every')
    const [row] = await db.customRules.toArray()
    expect(row).toMatchObject({ caseId: null, ruleId: p.id, enabled: true, yaml: YAML })
    expect(JSON.stringify(row)).not.toMatch(/kestrelholm|Lab|record 1/)
    expect(await stillOn(v.proposals[0], 1)).toBe(true)
    // the next run of the rules has it, in another case too
    useStore.setState({ meta: { rules: [], packs: [] } as unknown as Meta })
    expect((await loadRules(7)).filter((r) => r.enabled).map((r) => r.rule.id)).toContain(p.id)
    expect((await status(subject)).state).toBe('done')
    await db.customRules.update(row.id!, { enabled: false })
    expect(await stillOn(v.proposals[0], 1)).toBe(false)
  })

  it('goes away when the approval is taken back, and no other rule with it', async () => {
    await db.customRules.add({ caseId: null, ruleId: 'mine', yaml: 'x', enabled: true, updatedAt: 1 })
    const v = await approveProposal(subject, await first(), 'case')
    expect(await db.customRules.where('caseId').equals(1).count()).toBe(1)
    const back = await reopenProposal(subject, v.proposals[0])
    expect(back.proposals[0].decision).toBeUndefined()
    expect((await db.customRules.toArray()).map((r) => r.ruleId)).toEqual(['mine'])
  })

  it('refuses for every case a rule that names the client, and any rule that does not run', async () => {
    const p = await first()
    const named = { ...p, tests: { ...tests, problems: [{ code: 'names' as const, text: 'it holds norvane' }] } }
    expect(approvalBar(named)).toEqual({ every: 'it holds norvane', here: '' })
    await expect(approveProposal(subject, named, 'every')).rejects.toThrow('norvane')
    await approveProposal(subject, named, 'case')
    expect((await db.customRules.toArray()).map((r) => r.caseId)).toEqual([1])
    const broken = { ...p, tests: { ...tests, problems: [{ code: 'invalid' as const, text: 'no such test' }] } }
    await expect(approveProposal(subject, broken, 'case')).rejects.toThrow('no such test')
  })

  it('remembers a refusal in the next case by the id alone, and keeps decisions over a new search', async () => {
    await rejectProposal(subject, await first(), 'our backup tool')
    expect((await buildAttackRules(subject)).proposals[0].decision).toMatchObject({ what: 'rejected', reason: 'our backup tool' })
    const kept = (await db.kv.toArray()).filter((k) => k.key === 'attack-rules-rejected')
    expect(JSON.stringify(kept)).not.toContain('backup')
    const other = { ...subject, kase: { ...kase, id: 2 } }
    expect((await buildAttackRules(other)).proposals[0].decision).toMatchObject({ what: 'rejected' })
  })

  it('tests an edited rule again, under another id once it matches something else', async () => {
    const p = await first()
    const failed: RuleTests = { ...tests, problems: [{ code: 'clean', text: 'it could fire on 2 of the 7 clean machines' }] }
    api.apiPost.mockResolvedValue(failed)
    rules.dryRunRules.mockResolvedValue(new Map())
    const v = await retestProposal(subject, p, YAML.replace('shadows\n', 'delete\n').replace('contains: shadows', 'contains: delete'))
    expect(api.apiPost.mock.lastCall?.[0]).toBe('/api/attack-rules/test')
    expect(api.apiPost.mock.lastCall?.[1].rule.id).toBe('case-0123456789-edited')
    expect(v.proposals[0]).toMatchObject({ edited: true, tests: failed })
    expect((await loadAttackRules(subject))?.value.proposals[0].yaml).toContain('-edited')
    await expect(retestProposal(subject, p, 'id: x')).rejects.toThrow()
  })
})

it('sends every field the server reads of a record', () => {
  const dir = '../backend/services/analysis/attackrules/'
  const text = ['shapes.py', 'variations.py', 'propose.py'].map((f) => readFileSync(dir + f, 'utf8')).join('\n')
  const read = new Set([...text.matchAll(/\b(?:row|r\.row|out|r)(?:\.get\(|\[)"([a-zA-Z]+)"/g)].map((m) => m[1]))
  expect(read.size).toBeGreaterThan(20)
  expect([...read].filter((f) => !(ATTACK_ROW_FIELDS as readonly string[]).includes(f) && !['step', 'why'].includes(f))).toEqual([])
})
