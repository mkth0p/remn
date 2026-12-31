import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Story } from '../data/stories'
import type { StoryView } from '../data/storyDecisions'
import { CASE_KV_KEYS, defaultSettings, deleteCaseData, RemnDB, setDb, type Case } from '../db/schema'
import type { Subject } from './contract'
import { PANEL_STATE_KEY, loadPanelState, savePanelState } from './panelState'

vi.mock('../data/rules', () => ({ settingsForRules: (k: Case) => ({ internal_domains: k.settings.internalDomains }) }))

const DAY = 86_400_000
const T = Date.UTC(2026, 8, 1)
const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings: defaultSettings() }
const view = (id: string, host: string, findings: string[], start = T) =>
  ({ story: { id, kind: 'host', subject: { kind: 'host', id: host, label: host }, title: host, start, end: start + 1000, findings } as unknown as Story }) as StoryView
const on = (story: StoryView | null, stories: StoryView[]): Subject => ({ kase, story, stories, result: null, identities: [] })
let db: RemnDB

beforeEach(() => {
  db = new RemnDB(`panel-${Math.random()}`)
  setDb(db)
})
afterEach(async () => {
  await db.delete()
})

describe('what a panel keeps', () => {
  it('is kept per story, and apart from what it keeps for the whole case', async () => {
    const a = view('s1', 'ws-1', ['f1'])
    const b = view('s2', 'ws-2', ['f2'])
    await savePanelState('investigator', on(a, [a, b]), { n: 1 })
    await savePanelState('investigator', on(null, [a, b]), { n: 3 })
    expect((await loadPanelState<{ n: number }>('investigator', on(a, [a, b])))?.value).toEqual({ n: 1 })
    expect(await loadPanelState('investigator', on(b, [a, b]))).toBeNull()
    expect((await loadPanelState('investigator', on(null, [a, b])))?.value).toEqual({ n: 3 })
    expect(await loadPanelState('control-replay', on(a, [a, b]))).toBeNull()
  })

  it('follows its story into a new build, and never goes to another story of the same host', async () => {
    const first = view('s1', 'ws-1', ['f1', 'f2'])
    await savePanelState('case-to-rule', on(first, [first]), 'kept')
    const again = view('s9', 'ws-1', ['f1', 'f2', 'f3'])
    const later = view('s10', 'ws-1', ['f7'], T + DAY)
    const stories = [later, again]
    expect((await loadPanelState('case-to-rule', on(again, stories)))?.value).toBe('kept')
    expect(await loadPanelState('case-to-rule', on(later, stories))).toBeNull()
    await savePanelState('case-to-rule', on(again, stories), 'new')
    expect((await db.kv.get(PANEL_STATE_KEY('case-to-rule', 1)))?.value).toMatchObject({ entries: [{ value: 'new' }] })
    await savePanelState('case-to-rule', on(again, stories), null)
    expect(await loadPanelState('case-to-rule', on(again, stories))).toBeNull()
  })

  it('says why it may no longer hold once the evidence changed', async () => {
    const a = view('s1', 'ws-1', ['f1'])
    await savePanelState('investigator', on(a, [a]), 1)
    expect((await loadPanelState('investigator', on(a, [a])))?.stale).toEqual([])
    await db.evidence.add({ caseId: 1, name: 'late.evtx', status: 'done', count: 3 } as never)
    expect((await loadPanelState('investigator', on(a, [a])))?.stale).toHaveLength(1)
  })

  it('travels in the case bundle and goes with the case', async () => {
    const a = view('s1', 'ws-1', ['f1'])
    await savePanelState('investigator', on(a, [a]), 1)
    expect(CASE_KV_KEYS(1)).toContain(PANEL_STATE_KEY('investigator', 1))
    await deleteCaseData(db, 1)
    expect(await db.kv.get(PANEL_STATE_KEY('investigator', 1))).toBeUndefined()
  })
})
