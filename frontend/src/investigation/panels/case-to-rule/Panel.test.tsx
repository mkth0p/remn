// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import type { AttackRules, Proposal } from '../../../data/attackRules'
import type { StoryView } from '../../../data/storyDecisions'
import type { PanelProps } from '../../contract'

const data = vi.hoisted(() => ({
  loadAttackRules: vi.fn(),
  buildAttackRules: vi.fn(),
  approveProposal: vi.fn(),
  rejectProposal: vi.fn(),
  reopenProposal: vi.fn(),
  retestProposal: vi.fn(),
  stillOn: vi.fn(async () => true),
}))
vi.mock('../../../data/attackRules', async (load) => ({ ...(await load<object>()), ...data }))
const ask = vi.hoisted(() => ({ confirmAction: vi.fn() }))
vi.mock('../../../components/confirm', async (load) => ({ ...(await load<object>()), ...ask }))

import Panel from './Panel'

const cite = { source: 'events', label: 'the record cited' } as unknown as Proposal['cites'][number]
const proposal = (more: Partial<Proposal> = {}): Proposal => ({
  id: 'case-1',
  kind: 'record',
  why: 'missed',
  title: 'vssadmin.exe started by w3wp.exe',
  severity: 'high',
  yaml: 'id: case-1',
  attack: [],
  tests: {
    problems: [],
    variations: [
      { id: 'original', group: 'original', label: 'As recorded', caught: 1, of: 1, seen: true },
      { id: 'a', group: 'elsewhere', label: 'Another host', caught: 1, of: 1, seen: true },
      { id: 'b', group: 'hidden', label: 'The program renamed', caught: 0, of: 1, seen: false },
    ],
    clean: { tested: true, of: 7, machines: 0, scope: 100, scopeMachines: 7 },
    names: [],
  },
  onCase: { findings: 1, outside: 0, dismissed: 0, cut: false, cites: [] },
  cites: [cite],
  withheld: [{ field: 'commandLine', value: 'kestrelholm', why: 'unknown' }],
  ...more,
})
const value = (...proposals: Proposal[]): AttackRules => ({ version: 1, builtAt: 1, proposals, setAside: [], detected: [], reference: null, cut: false })
const show = (verdict = 'confirmed') => {
  const story = { story: { id: 's1', steps: [] }, call: verdict ? { verdict } : undefined, steps: new Map() } as unknown as StoryView
  const props = {
    kase: { id: 1 },
    story,
    stories: [story],
    result: null,
    identities: [],
    openRecord: vi.fn(),
    goTo: vi.fn(),
    has: () => false,
    handoff: null,
    changed: vi.fn(),
  } as unknown as PanelProps
  render(<Panel {...props} />)
  return props
}

beforeEach(() => {
  for (const f of Object.values(data)) f.mockReset()
  data.stillOn.mockResolvedValue(true)
  ask.confirmAction.mockReset()
})
afterEach(cleanup)

it('offers nothing to search until the story is confirmed', async () => {
  data.loadAttackRules.mockResolvedValue(null)
  show('')
  await screen.findByText(/only from an attack you confirmed/)
  expect(screen.queryByRole('button', { name: 'Look for rules' })).toBeNull()
})

it('searches when asked, shows the tests, and turns a rule on only when told to', async () => {
  data.loadAttackRules.mockResolvedValue(null)
  data.buildAttackRules.mockResolvedValue(value(proposal()))
  const props = show()
  fireEvent.click(await screen.findByRole('button', { name: 'Look for rules' }))
  const card = await screen.findByRole('article', { name: 'vssadmin.exe started by w3wp.exe' })
  expect(card.textContent).toContain('1 of 2 ways seen')
  expect(card.textContent).toContain('Not seen: the program renamed.')
  expect(card.textContent).toContain('Never fires')
  expect(card.textContent).toContain('Only the attack')
  expect(data.approveProposal).not.toHaveBeenCalled()
  fireEvent.click(within(card).getByText('the record cited'))
  expect(props.openRecord).toHaveBeenCalledWith(cite)
  data.approveProposal.mockResolvedValue(value(proposal({ decision: { what: 'approved', at: 1, scope: 'every' } })))
  fireEvent.click(within(card).getByRole('button', { name: 'Turn on in every case' }))
  await screen.findByText('on in every case')
  expect(ask.confirmAction).not.toHaveBeenCalled()
  expect(data.approveProposal.mock.calls[0][2]).toBe('every')
  expect(props.changed).toHaveBeenCalledTimes(2)
})

it('asks before turning on a rule that failed a test, and does not when refused', async () => {
  const p = proposal()
  p.tests.problems = [{ code: 'clean', text: 'it could fire on 2 of the 7 clean machines' }]
  data.loadAttackRules.mockResolvedValue({ value: value(p), stale: [] })
  ask.confirmAction.mockResolvedValue(false)
  show()
  fireEvent.click(await screen.findByRole('button', { name: 'This case only' }))
  await waitFor(() => expect(ask.confirmAction).toHaveBeenCalled())
  expect(ask.confirmAction.mock.calls[0][0]).toContain('2 of the 7 clean machines')
  expect(data.approveProposal).not.toHaveBeenCalled()
})

it('does not offer every case to a rule that names the client', async () => {
  const p = proposal()
  p.tests.problems = [{ code: 'names', text: 'it holds norvane, which only this case has' }]
  data.loadAttackRules.mockResolvedValue({ value: value(p), stale: [] })
  show()
  expect(((await screen.findByRole('button', { name: 'Turn on in every case' })) as HTMLButtonElement).disabled).toBe(true)
  expect((screen.getByRole('button', { name: 'This case only' }) as HTMLButtonElement).disabled).toBe(false)
})

it('keeps the edited text when its test fails', async () => {
  data.loadAttackRules.mockResolvedValue({ value: value(proposal()), stale: [] })
  data.retestProposal.mockRejectedValue(new Error('one rule at a time'))
  show()
  fireEvent.click(await screen.findByRole('button', { name: 'Edit' }))
  fireEvent.change(screen.getByRole('textbox'), { target: { value: 'id: a\n---\nid: b' } })
  fireEvent.click(screen.getByRole('button', { name: 'Test and keep' }))
  expect((await screen.findByRole('alert')).textContent).toBe('one rule at a time')
  expect((screen.getByRole('textbox') as HTMLTextAreaElement).value).toContain('id: b')
})
