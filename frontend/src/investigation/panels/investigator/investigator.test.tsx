// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { apiPost } from '../../../api/client'
import type { Story } from '../../../data/stories'
import { defaultSettings, RemnDB, setDb, type Case } from '../../../db/schema'
import type { PanelProps } from '../../contract'
import { loadPanelState } from '../../panelState'
import type { Investigation } from './model'
import Panel from './Panel'
import { status } from './status'

vi.mock('../../../data/rules', () => ({ settingsForRules: () => ({ internal_domains: [] }) }))
vi.mock('../../../api/client', async (real) => ({ ...(await real<typeof import('../../../api/client')>()), apiPost: vi.fn() }))

const T = Date.UTC(2026, 8, 1)
const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings: defaultSettings() }
const story = {
  id: 's1',
  kind: 'host',
  subject: { kind: 'host', id: 'ws-1', label: 'ws-1' },
  title: 'ws-1',
  start: T,
  end: T,
  findings: ['f1'],
  steps: [{ refs: ['event:7', 'mail:2'] }],
} as unknown as Story

const check = (id: string, result: string, text: string, refs: number[], over = {}) => ({ id, result, text, refs, count: refs.length, covers: [], question: null, setAside: null, ...over })
const planned = {
  id: 'q1',
  matter: 'm1',
  ask: 'Did ana do this on WS-1?',
  separates: ['intruder', 'staff'],
  aspect: null,
  sources: [],
  scope: 'host',
  host: 'ws-1',
  account: 'ana',
  from: T,
  to: T,
  look: {},
  reason: 'ask',
  ifFound: 'The intruder falls.',
  ifNot: 'It was not a colleague.',
  refs: [7],
}
const logs = { ...planned, id: 'q2', ask: 'Which programs ran on WS-1?', aspect: 'programs', sources: ['sysmon', 'prefetch'], reason: 'not-recorded', refs: [] }
/** What the server answers: two explanations left, until the analyst says who did it. */
const reply = (answers: Record<string, { value: string }>) => {
  const yes = answers.q1?.value === 'yes'
  return {
    version: 1,
    matters: [
      {
        id: 'm1',
        kind: 'who',
        ask: 'Who is behind the flagged activity on WS-1?',
        host: 'ws-1',
        account: 'ana',
        start: T,
        end: T,
        outcome: yes ? 'answered' : 'unsettled',
        survivor: yes ? 'staff' : null,
        why: yes ? 'The others are contradicted.' : '2 explanations fit the evidence as it is.',
        refs: [7],
        records: 1,
        rivals: [
          { id: 'intruder', claim: 'An intruder', stands: !yes, checks: yes ? [check('c0', 'contradicts', 'The analyst records that it was planned.', [7], { question: 'q1' })] : [] },
          { id: 'staff', claim: 'Someone who works here', stands: true, checks: [check('c1', 'for', 'Someone was at a prompt.', [7, 8])] },
          { id: 'software', claim: 'Software by itself', stands: false, checks: [check('c2', 'contradicts', 'A command was typed.', [8], { setAside: answers.c2 ? 'a script' : null })] },
        ],
      },
    ],
    questions: yes ? [] : [planned, logs],
    stats: { matters: 1, answered: yes ? 1 : 0, unsettled: yes ? 0 : 1, cut: 0, records: 2 },
  }
}

let db: RemnDB
let props: PanelProps
beforeEach(async () => {
  db = new RemnDB(`investigator-${Math.random()}`)
  setDb(db)
  await db.evidence.add({ id: 3, caseId: 1, name: 'Security.evtx', sha256: 'ab'.repeat(32), status: 'done', count: 3 } as never)
  await db.events.bulkAdd([
    { id: 7, caseId: 1, evidenceId: 3, ts: T, eventId: 4688, channel: 'Security', provider: 'P', computer: 'WS-1', recordId: 70, data: { Odd: 'kept' }, raw: '<x/>' },
    { id: 8, caseId: 1, evidenceId: 3, ts: T + 1, eventId: 4688, channel: 'Security', provider: 'P', computer: 'WS-1', recordId: 80, data: { Odd: 'context' } },
  ] as never)
  await db.findings.add({ caseId: 1, ruleId: 'r', title: 'r', severity: 'high', source: 'events', refs: [7], ts: T, key: 'f1', status: 'new', entities: {}, count: 1 } as never)
  vi.mocked(apiPost).mockImplementation(async (_path, body) => reply((body as { answers: Record<string, { value: string }> }).answers) as never)
  const view = { story } as never
  props = { kase, story: view, stories: [view], result: null, identities: [], openRecord: vi.fn(), goTo: vi.fn(), has: () => true, handoff: null, changed: vi.fn() }
})
afterEach(async () => {
  cleanup()
  vi.mocked(apiPost).mockReset()
  await db.delete()
})
const ready = () => screen.findByRole('heading', { name: 'Who is behind the flagged activity on WS-1?' })

describe('the explanations', () => {
  it('are tested on opening, with the flagged records whole and the story as the scope', async () => {
    render(<Panel {...props} />)
    await ready()
    const [path, body] = vi.mocked(apiPost).mock.calls[0] as [string, Record<string, never>]
    expect(path).toBe('/api/investigation/investigate')
    expect(body.scope).toEqual([7])
    const events = body.events as { id: number; data?: Record<string, string>; raw?: string }[]
    expect(events.find((e) => e.id === 7)).toMatchObject({ data: { Odd: 'kept' } })
    expect(events.find((e) => e.id === 7)?.raw).toBeUndefined()
    expect(body.coverage).toMatchObject({ logs: [{ source: 'Security', count: 2 }] })
  })

  it('link each sentence to its record, by a citation that outlives the row', async () => {
    render(<Panel {...props} />)
    await ready()
    fireEvent.click(screen.getByRole('button', { name: 'Someone was at a prompt.' }))
    expect(props.openRecord).toHaveBeenCalledWith(expect.objectContaining({ source: 'events', rowId: 7, recordKey: expect.any(String) }))
    fireEvent.click(screen.getByRole('button', { name: /^Record 2/ }))
    expect(props.openRecord).toHaveBeenLastCalledWith(expect.objectContaining({ rowId: 8 }))
  })

  it('are settled by what the analyst answers, which can be taken back', async () => {
    render(<Panel {...props} />)
    await ready()
    expect(await status(props)).toMatchObject({ state: 'review', line: '1 not settled', next: [{ text: 'Answer: Did ana do this on WS-1?', rank: 2 }] })
    fireEvent.change(screen.getByLabelText('Who said so, or how you know'), { target: { value: 'change 4411' } })
    fireEvent.click(screen.getByRole('button', { name: 'Yes' }))
    await screen.findByText('the answer')
    expect(vi.mocked(apiPost).mock.lastCall?.[1]).toMatchObject({ answers: { q1: { value: 'yes', note: 'change 4411' } } })
    expect(await status(props)).toMatchObject({ state: 'done', line: '1 answered' })
    fireEvent.click(screen.getByText('An intruder'))
    fireEvent.click(screen.getByRole('button', { name: 'Take the answer back' }))
    await screen.findByText('What would settle it')
    expect(vi.mocked(apiPost).mock.lastCall?.[1]).toMatchObject({ answers: {} })
  })

  it('leave out a check the analyst sets aside, with a reason', async () => {
    render(<Panel {...props} />)
    await ready()
    fireEvent.click(screen.getByText('Software by itself'))
    const row = screen.getByRole('button', { name: 'A command was typed.' }).closest('li')!
    fireEvent.click(within(row).getByRole('button', { name: 'Set aside' }))
    expect(within(row).getByRole('button', { name: 'Set aside' })).toHaveProperty('disabled', true)
    fireEvent.change(within(row).getByLabelText('Why it does not count'), { target: { value: 'a script' } })
    fireEvent.click(within(row).getByRole('button', { name: 'Set aside' }))
    await screen.findByText(/Set aside: a script/)
    expect(vi.mocked(apiPost).mock.lastCall?.[1]).toMatchObject({ answers: { c2: { value: 'aside', note: 'a script' } } })
  })

  it('hand a question the logs would answer to the missing evidence', async () => {
    render(<Panel {...props} />)
    await ready()
    fireEvent.click(screen.getByRole('button', { name: 'Request it' }))
    expect(props.goTo).toHaveBeenCalledWith('evidence-requests', expect.objectContaining({ text: logs.ask, sources: ['sysmon', 'prefetch'], hosts: ['ws-1'], period: { from: T, to: T } }))
    // and leave them where that part reads them
    const kept = await loadPanelState<Investigation>('investigator', props)
    expect(kept?.value.questions.map((q) => [q.id, q.cites.length])).toEqual([
      ['q1', 1],
      ['q2', 0],
    ])
  })

  it('are kept, and tested again only when asked', async () => {
    const first = render(<Panel {...props} />)
    await ready()
    await waitFor(() => expect(props.changed).toHaveBeenCalled())
    first.unmount()
    render(<Panel {...props} />)
    await ready()
    expect(apiPost).toHaveBeenCalledTimes(1)
    fireEvent.click(screen.getByRole('button', { name: 'Test again' }))
    await waitFor(() => expect(apiPost).toHaveBeenCalledTimes(2))
  })

  it('say why they could not be tested', async () => {
    vi.mocked(apiPost).mockRejectedValue(new Error('the server is away'))
    render(<Panel {...props} />)
    expect((await screen.findByRole('alert')).textContent).toContain('the server is away')
    expect(await status(props)).toMatchObject({ state: 'none' })
  })
})
