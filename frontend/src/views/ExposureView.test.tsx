// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { loadAttackerInput, saveAttackerInput } from '../data/exposure/attacker'
import { loadExposureReport } from '../data/exposure/report'
import { answer, attackerInput, writeTestCase } from '../data/exposure/testCase'
import { RemnDB, setDb, type Case } from '../db/schema'
import { useStore } from '../state/store'

vi.mock('../util/export', async (orig) => ({ ...(await orig<typeof import('../util/export')>()), downloadBlob: vi.fn(), exportCsv: vi.fn() }))

import { downloadBlob, exportCsv } from '../util/export'
import { ExposureView } from './ExposureView'

const WAIT = { timeout: 10_000 }
let db: RemnDB
let kase: Case
beforeEach(async () => {
  db = new RemnDB(`exposureview-${Math.random()}`)
  setDb(db)
  kase = await writeTestCase()
  useStore.setState({ currentCase: kase, view: 'exposure', focusId: null })
})
afterEach(async () => {
  cleanup()
  await db.delete()
})

it('lists the sources, takes the attribution and answers for each mailbox', async () => {
  render(<ExposureView />)
  const attacker = answer.attacker.addresses[0]
  const picks = await screen.findAllByLabelText(`whose is ${attacker}`, {}, WAIT)
  // nothing is decided for the analyst, and nothing is worked out before they do
  for (const s of await screen.findAllByLabelText(/^whose is/)) expect((s as HTMLSelectElement).value).toBe('undecided')
  const go = screen.getByText('work out the exposure') as HTMLButtonElement
  expect(go.disabled).toBe(true)
  fireEvent.change(picks[0], { target: { value: 'attacker' } })
  fireEvent.click(screen.getByText(/undecided as the owner's/))
  expect(go.disabled).toBe(false)
  fireEvent.click(go)
  const alice = await screen.findByLabelText('alice@contoso.example', {}, WAIT)
  expect(within(alice).getByText('messages reached')).toBeTruthy()
  expect(within(screen.getByLabelText('carol@contoso.example')).getByText('unknown')).toBeTruthy()
  expect((await loadAttackerInput(kase.id!)).addresses).toEqual([attacker])
  await waitFor(async () => expect((await loadExposureReport(kase.id!))?.printed).toBe(true), WAIT)
})

it('counts personal data without showing any, and exports the list and the draft', async () => {
  await saveAttackerInput(kase.id!, attackerInput())
  render(<ExposureView />)
  await waitFor(async () => expect(await loadExposureReport(kase.id!)).toBeTruthy(), WAIT)
  fireEvent.click(screen.getByText('Personal data'))
  const row = (await screen.findByText('Bank account numbers', {}, WAIT)).closest('tr')!
  expect([...row.querySelectorAll('td')].slice(1, 5).map((c) => c.textContent)).toEqual(answer.personalData.bank.map(String))
  expect(document.body.textContent).not.toMatch(/FR\d{2}[ \d]{10}/)
  fireEvent.click(screen.getByText('messages (CSV)'))
  expect(vi.mocked(exportCsv).mock.calls[0][0]).toBe('x-exposed-messages.csv')
  await waitFor(() => expect((screen.getByText('article 33 draft') as HTMLButtonElement).disabled).toBe(false), WAIT)
  fireEvent.click(screen.getByText('article 33 draft'))
  await waitFor(() => expect(vi.mocked(downloadBlob).mock.calls[0]?.[0]).toBe('x-article-33.md'), WAIT)
  // a changed attribution marks the figures out of date, and the draft waits for new ones
  fireEvent.click(screen.getByText('Attribution'))
  fireEvent.change((await screen.findAllByLabelText(/^whose is/))[0], { target: { value: 'undecided' } })
  expect(await screen.findByText('Attribution (changed)', {}, WAIT)).toBeTruthy()
  expect((screen.getByText('article 33 draft') as HTMLButtonElement).disabled).toBe(true)
})

it('takes the stolen sessions of the Sessions page when the analyst adds them, and works nothing out before that', async () => {
  const [attacker] = answer.attacker.addresses
  const session = {
    id: 's1',
    sessionId: 'stolen-sid',
    user: 'alice@contoso.example',
    verdict: 'attacker',
    howLabel: 'used by someone else',
    start: 1,
    since: 1,
    until: 2,
    places: [
      { role: 'owner', ips: ['192.0.2.200'], ipCount: 1 },
      { role: 'attacker', ips: [attacker], ipCount: 1 },
    ],
    steps: [],
  }
  await db.kv.put({ key: `sessions-${kase.id}`, value: { sessions: [session], quiet: [], stats: {}, limits: [] } })
  render(<ExposureView />)
  const add = await screen.findByText("add the 1 stolen as the attacker's", {}, WAIT)
  expect((screen.getByText('work out the exposure') as HTMLButtonElement).disabled).toBe(true)
  expect((await loadAttackerInput(kase.id!)).addresses).toEqual([])
  fireEvent.click(add)
  expect(await screen.findByText('added')).toBeTruthy()
  await waitFor(() => expect((screen.getByText('work out the exposure') as HTMLButtonElement).disabled).toBe(false), WAIT)
  fireEvent.click(screen.getByText('work out the exposure'))
  await screen.findByLabelText('alice@contoso.example', {}, WAIT)
  // the owner's id stays out: the session was theirs before it was stolen
  expect(await loadAttackerInput(kase.id!)).toMatchObject({ addresses: [attacker], sessions: [] })
})
