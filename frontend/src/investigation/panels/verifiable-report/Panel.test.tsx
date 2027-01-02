// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case } from '../../../db/schema'
import type { PanelProps } from '../../contract'

vi.mock('../../../api/client', () => ({ apiPost: vi.fn(), apiGet: vi.fn(), API_HEADERS: {} }))
vi.mock('../../../data/verifiable/checker', () => ({ loadChecker: async () => 'void 0' }))
vi.mock('../../../util/export', async (orig) => ({ ...(await orig<typeof import('../../../util/export')>()), downloadBlob: vi.fn() }))
import { downloadBlob } from '../../../util/export'
import { openReport } from '../../../verify/check'
import { loadSigningKey } from '../../../data/verifiable/key'
import VerifiableReport from './Panel'
import { panelStatus } from './status'

const WAIT = { timeout: 10_000 }
const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings: defaultSettings() }
const changed = vi.fn()
const props = { kase, story: null, stories: [], result: null, identities: [], openRecord: vi.fn(), goTo: vi.fn(), has: () => false, handoff: null, changed } as PanelProps
let db: RemnDB
beforeEach(async () => {
  db = new RemnDB(`signed-${Math.random()}`)
  setDb(db)
  await db.cases.add(kase)
})
afterEach(async () => {
  cleanup()
  await db.delete()
})

it('makes a key, shows what is about to leave, saves a file whose signature holds and remembers which', async () => {
  expect(await panelStatus(props)).toMatchObject({ state: 'blocked' })
  await db.events.add({ caseId: 1, evidenceId: 1, ts: 1000, eventId: 4625, computer: 'WS-017' } as never)
  await db.findings.add({
    caseId: 1,
    ruleId: 'r',
    key: 'k',
    title: 'Failed logon',
    severity: 'high',
    source: 'events',
    ts: 1000,
    refs: [1],
    count: 1,
    attack: [],
    entities: { computer: 'WS-017' },
    status: 'escalated',
    createdAt: 1,
  } as never)
  expect(await panelStatus(props)).toMatchObject({ state: 'none' })
  render(<VerifiableReport {...props} />)
  const create = (await screen.findByText('Create a key', {}, WAIT)) as HTMLButtonElement
  expect(create.disabled).toBe(true)
  fireEvent.change(screen.getByPlaceholderText('name, organisation'), { target: { value: 'A. Analyst' } })
  fireEvent.click(create)
  await screen.findByTestId('fingerprint', {}, WAIT)
  fireEvent.click(screen.getByRole('button', { name: 'Prepare the signed file' }))
  expect((await screen.findByTestId('signed-ready', {}, WAIT)).textContent).toMatch(/1 findings.*1 quoted records/)
  expect(downloadBlob).not.toHaveBeenCalled()
  fireEvent.click(screen.getByRole('button', { name: 'Save the signed file' }))
  await screen.findByTestId('last-signed', {}, WAIT)
  const [name, blob] = vi.mocked(downloadBlob).mock.calls[0]
  expect(name).toBe('Lab-signed-report.html')
  const text = await new Promise<string>((resolve) => {
    const r = new FileReader()
    r.onload = () => resolve(String(r.result))
    r.readAsText(blob)
  })
  const opened = await openReport(text)
  expect(opened.payload?.signer.name).toBe('A. Analyst')
  expect(opened.fingerprint).toBe((await loadSigningKey())!.fingerprint)
  expect(changed).toHaveBeenCalled()
  expect(await panelStatus(props)).toMatchObject({ state: 'done' })
  // the finding is decided otherwise: the file no longer says what the case does
  await db.findings.add({
    caseId: 1,
    ruleId: 'r2',
    key: 'k2',
    title: 'x',
    severity: 'high',
    source: 'events',
    ts: 1,
    refs: [1],
    count: 1,
    attack: [],
    entities: {},
    status: 'new',
    createdAt: 2,
  } as never)
  await waitFor(async () => expect(await panelStatus(props)).toMatchObject({ state: 'stale' }), WAIT)
}, 30_000)
