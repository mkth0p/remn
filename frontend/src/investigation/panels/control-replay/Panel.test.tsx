// @vitest-environment jsdom
import 'fake-indexeddb/auto'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { loadPrintedReplays } from '../../../data/controls/report'
import type { Reading } from '../../../data/controls/load'
import { storyInputs, type Story } from '../../../data/stories'
import type { StoryView } from '../../../data/storyDecisions'
import { RemnDB, setDb, type Case } from '../../../db/schema'
import type { PanelProps } from '../../contract'
import panel from './index'
import Panel from './Panel'

const T0 = Date.UTC(2026, 8, 1, 8)
const kase = { id: 1, name: 'c', createdAt: 0, updatedAt: 0, storage: 'browser', settings: { internalDomains: [] } } as unknown as Case
const step = (id: number, min: number, title: string) => ({
  id: `event:${id}`,
  refs: [`event:${id}`],
  source: 'events',
  ts: T0 + min * 60_000,
  tsEnd: T0 + min * 60_000,
  count: 1,
  title,
  host: null,
  ip: '203.0.113.9',
  origin: 'cloud',
  phase: 'initial-access',
  findings: [{ ruleId: 'r', title: 'r', severity: 'high', key: `r|${id}` }],
  tie: { kind: 'flag', basis: '', confidence: 'strong' },
  accounts: [],
  hops: [],
  notes: [],
})
const story = {
  id: 's1',
  kind: 'person',
  title: 'alice@contoso.example',
  subject: { kind: 'person', id: 'id:a', label: 'alice@contoso.example', org: null },
  start: T0,
  end: T0,
  steps: [step(1, 0, 'Sign-in of alice'), step(2, 5, 'Mail read')],
  lineage: { sessions: [], hops: [], processes: [] },
  attackerAddresses: ['203.0.113.9'],
  accounts: [],
  hosts: [],
  ips: [],
  findings: [],
} as unknown as Story
const view = { story, base: story, key: null, part: 'story', steps: new Map(), lostSteps: [], out: [], merged: [], sources: [] } as unknown as StoryView
const answer: Omit<Reading, 'steps'> & { steps: unknown[] } = {
  version: 1,
  controls: [
    { id: 'mfa', group: 'identity', mitigations: ['M1032'], source: 'https://attack.mitre.org/mitigations/M1032/' },
    { id: 'lockout', group: 'identity', mitigations: ['M1036'], source: 'https://attack.mitre.org/mitigations/M1036/' },
  ],
  verdicts: [
    { control: 'mfa', step: 'event:1', effect: 'stops', why: 'mfa-single', args: {} },
    { control: 'lockout', step: 'event:1', effect: 'may', why: 'guessed', args: { n: 12 } },
  ],
  needs: [{ from: 'event:1', to: 'event:2', kind: 'address', all: false, sure: true }],
  steps: [
    { id: 'event:1', attack: true, failed: false },
    { id: 'event:2', attack: true, failed: false },
  ],
  stats: { steps: 2, read: 2, attack: 2, failed: 0, withoutRecord: 0 },
}
const props = (over: Partial<PanelProps> = {}): PanelProps => ({
  kase,
  story: view,
  stories: [view],
  result: null,
  identities: [],
  openRecord: vi.fn(),
  goTo: vi.fn(),
  has: () => false,
  handoff: null,
  changed: vi.fn(),
  ...over,
})

let db: RemnDB
beforeEach(() => {
  db = new RemnDB(`controls-${Math.random()}`)
  setDb(db)
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response(JSON.stringify(answer), { status: 200, headers: { 'content-type': 'application/json' } })),
  )
})
afterEach(async () => {
  cleanup()
  vi.unstubAllGlobals()
  await db.delete()
})

it('replays the story with a control switched on, and keeps the choice, the price and the place in the report', async () => {
  const p = props()
  const { unmount } = render(<Panel {...p} />)
  expect(await screen.findByText('Sign-in of alice', {}, { timeout: 5000 })).toBeTruthy()
  expect(screen.queryByText('not reached', { selector: '.cr-state' })).toBeNull()
  fireEvent.click(screen.getByLabelText(/Multi-factor/))
  expect(screen.getByText('stopped', { selector: '.cr-state' })).toBeTruthy()
  expect(screen.getByText('not reached', { selector: '.cr-state' })).toBeTruthy()
  expect(screen.getByText(/Falls with “Sign-in of alice”/)).toBeTruthy()

  expect(screen.getByLabelText<HTMLInputElement>(/^Cost of Multi-factor/).value).toBe('')
  fireEvent.change(screen.getByLabelText(/^Cost of Multi-factor/), { target: { value: '1200' } })
  expect(screen.getByText(/with estimates in it/)).toBeTruthy()
  fireEvent.click(screen.getByLabelText('in the report'))
  await waitFor(async () => expect(await loadPrintedReplays(1, await storyInputs(kase))).toHaveLength(1))
  expect(p.changed).toHaveBeenCalled()
  expect(await panel.status(p)).toMatchObject({ state: 'done', line: '1 control: 2 of 2 steps ended' })
  unmount()
  render(<Panel {...props()} />)
  expect((await screen.findByLabelText<HTMLInputElement>(/^Cost of Multi-factor/, {}, { timeout: 5000 })).value).toBe('1200')
})

it("asks for a reason before it takes the analyst's word, and gives the records' verdict back", async () => {
  const p = props()
  render(<Panel {...p} />)
  fireEvent.click(await screen.findByText('Sign-in of alice', {}, { timeout: 5000 }))
  fireEvent.click(screen.getByText('Open the record'))
  expect(p.openRecord).toHaveBeenCalledWith('event:1')
  const mine = screen.getByLabelText(/^Your verdict on Multi-factor/)
  fireEvent.change(mine, { target: { value: 'no' } })
  expect(screen.getByText('stops it', { selector: '.badge' })).toBeTruthy()
  fireEvent.change(screen.getByLabelText(/^Why Multi-factor/), { target: { value: 'the account was exempt' } })
  fireEvent.click(screen.getByText('Save'))
  expect(screen.getByText('Analyst: the account was exempt')).toBeTruthy()
  fireEvent.change(mine, { target: { value: '' } })
  expect(screen.getByText('stops it', { selector: '.badge' })).toBeTruthy()
})

it('switches on the shortest list, without a control that only may help', async () => {
  render(<Panel {...props()} />)
  fireEvent.click(await screen.findByText('Shortest list', {}, { timeout: 5000 }))
  const table = screen.getByRole('table')
  expect(within(table).getByText(/Multi-factor/)).toBeTruthy()
  expect(within(table).queryByText(/Lockout/)).toBeNull()
})

it('says what is missing when it cannot start', async () => {
  const { unmount } = render(<Panel {...props({ story: null })} />)
  expect(screen.getByText('Choose a story')).toBeTruthy()
  expect(await panel.status(props({ story: null }))).toEqual({ state: 'none', line: 'needs a story' })
  unmount()
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response('{"error":"down"}', { status: 500 })),
  )
  render(<Panel {...props()} />)
  expect(await screen.findByText('Try again', {}, { timeout: 5000 })).toBeTruthy()
})
