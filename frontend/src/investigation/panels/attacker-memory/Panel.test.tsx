// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { loadMemory, remember, setLink } from '../../../data/attackerMemory/store'
import { defaultSettings, RemnDB, setDb, type Case } from '../../../db/schema'
import type { PanelProps } from '../../contract'
import Panel from './Panel'
import { status } from './status'

const { apiPost } = vi.hoisted(() => ({ apiPost: vi.fn() }))
vi.mock('../../../api/client', () => ({ apiPost, apiGet: vi.fn(), API_HEADERS: {} }))
vi.mock('../../../data/source', () => ({ getSource: () => ({ facets: async () => [] }) }))

const T0 = Date.UTC(2026, 9, 5)
let db: RemnDB
let kase: Case
const openRecord = vi.fn()
const did = vi.fn<NonNullable<PanelProps['did']>>()
const props = (): PanelProps => ({ kase, story: null, stories: [], result: null, identities: [], openRecord, goTo: vi.fn(), has: () => false, handoff: null, changed: vi.fn(), did })

beforeEach(async () => {
  apiPost.mockImplementation(async (_: string, b: { values: { kind: string; value: string }[] }) => ({
    values: b.values.map((v) => ({ ...v, key: v.value, reach: 'own', why: 'a registered name' })),
    seen: [],
  }))
  db = new RemnDB(`panel-${Math.random()}`)
  setDb(db)
  const base = { createdAt: 1, updatedAt: 1, storage: 'browser' as const, settings: defaultSettings() }
  const earlier = await db.cases.add({ name: 'First client', ...base })
  const id = await db.cases.add({ name: 'Second client', ...base })
  kase = (await db.cases.get(id))!
  const day = { first: T0, last: T0 }
  await remember(
    earlier,
    [
      { kind: 'domain', value: 'kit.example', ...day },
      { kind: 'service', value: 'winhlpsvc', ...day },
    ],
    false,
  )
  const row = await db.events.add({ caseId: id, evidenceId: 1, ts: T0, eventId: 7045, serviceName: 'WinHlpSvc', query: 'kit.example' } as never)
  await db.findings.add({
    caseId: id,
    ruleId: 'r',
    key: `r|${row}`,
    title: 't',
    severity: 'high',
    source: 'events',
    ts: T0,
    entities: {},
    count: 1,
    refs: [row],
    attack: ['T1543.003'],
    status: 'escalated',
    createdAt: 1,
  })
})
afterEach(async () => {
  cleanup()
  await db.delete()
})

it('shows the earlier case, takes the decision on it and remembers this one', async () => {
  expect((await status(props())).line).toBe('not compared with 1 earlier case')
  render(<Panel {...props()} />)
  const match = await screen.findByRole('region', { name: 'Match with First client' })
  expect(match.textContent).toContain('strong link')
  expect(await status(props())).toMatchObject({ state: 'review', line: '1 earlier case to check, 1 strong' })
  fireEvent.click(within(match).getAllByRole('button', { name: 'open the record' })[0])
  expect(openRecord).toHaveBeenCalledWith(expect.stringMatching(/^event:\d+$/))

  // the decision on the first link nobody judged is asked beside the work, and can be taken back
  fireEvent.click(screen.getByRole('button', { name: 'Same attacker' }))
  await waitFor(async () => expect(await status(props())).toMatchObject({ state: 'done', line: '1 earlier case(s) linked' }))
  await waitFor(() => expect(did).toHaveBeenCalledWith('Marked the same attacker', expect.any(Function)))
  await did.mock.calls[0][1]()
  expect((await loadMemory())[0].links).toEqual({})
  await setLink((await loadMemory())[0].id, kase.id!, 'same')

  fireEvent.click(screen.getByRole('checkbox', { name: 'remember service name winhlpsvc' }))
  fireEvent.click(screen.getByRole('button', { name: 'Remember 1 trace' }))
  expect(await screen.findByRole('heading', { name: 'This attacker will be recognised' })).toBeTruthy()
  const mine = (await loadMemory()).find((r) => r.caseId === kase.id)!
  expect(mine.traits.map((t) => t.value)).toEqual(['kit.example', 'T1543.003'])
  expect(mine.keep).toBe(false)
  // one trace more is offered as an update
  fireEvent.click(screen.getByRole('checkbox', { name: 'remember service name winhlpsvc' }))
  expect(screen.getByRole('button', { name: 'Update: keep 2 traces' })).toBeTruthy()
})

it('says a trace strangers share no longer counts, and sets another attacker apart', async () => {
  render(<Panel {...props()} />)
  const match = await screen.findByRole('region', { name: 'Match with First client' })
  fireEvent.click(within(match).getAllByRole('button', { name: 'mark as shared by strangers' })[0])
  await waitFor(() => expect(screen.getByText(/with little in common/)).toBeTruthy())
  expect(screen.getByRole('region', { name: 'Match with First client' }).textContent).toContain('you said strangers share it')
})

it('says so when the server does not answer, and counts no domain', async () => {
  apiPost.mockRejectedValue(new Error('down'))
  render(<Panel {...props()} />)
  expect(await screen.findByText(/The server did not answer/)).toBeTruthy()
  expect(screen.queryByText('strong link')).toBeNull()
})
