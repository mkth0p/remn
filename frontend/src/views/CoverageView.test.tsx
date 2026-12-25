// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case, type EventRow } from '../db/schema'
import { useStore } from '../state/store'
import { CoverageView } from './CoverageView'

let db: RemnDB
const kase: Case = { id: 1, name: 'Coverage', createdAt: 1, updatedAt: 1, storage: 'browser', settings: defaultSettings() }
const T0 = Date.UTC(2026, 3, 1)
const H = 3_600_000

beforeEach(async () => {
  db = new RemnDB(`coverage-view-${Math.random()}`)
  setDb(db)
  await db.cases.add(kase)
  useStore.setState({ currentCase: kase, jobs: [] })
})
afterEach(async () => {
  cleanup()
  await db.delete()
  setDb(null)
})

describe('Coverage page', () => {
  it('says so when there is nothing to map', async () => {
    render(<CoverageView />)
    expect(await screen.findByText('No evidence to map yet')).toBeTruthy()
  })

  it('shows the limits, what to collect and why a cell says what it says, and holds them to the period set', async () => {
    await db.events.bulkAdd(
      Array.from(
        { length: 24 },
        (_, i) => ({ caseId: 1, evidenceId: 1, ts: T0 + i * H, channel: 'Security', provider: 'Microsoft-Windows-Security-Auditing', computer: 'WS01', eventId: 4624 }) as EventRow,
      ),
    )
    render(<CoverageView />)
    expect((await screen.findAllByText(/Which programs ran on WS01 cannot be told from the evidence/)).length).toBe(1)
    expect(screen.getByText(/^To turn on on WS01: Audit Policy: "Process Creation"/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'WS01, which programs ran: not recorded' }))
    expect(screen.getByRole('status').textContent).toMatch(/The Security log holds no event 4688: they were not being recorded; not in the case: Sysmon log/)

    fireEvent.change(screen.getByLabelText('period start, UTC'), { target: { value: '2026-03-20' } })
    fireEvent.change(screen.getByLabelText('period end, UTC'), { target: { value: '2026-04-01 20:00' } })
    fireEvent.click(screen.getByText('set the period'))
    await waitFor(() => expect(screen.getByText(/The period examined starts at 2026-03-20 00:00:00Z, but the records of who logged on, from where and when start later/)).toBeTruthy())
    expect((await db.kv.get('coverage-period-1'))?.value).toEqual({ from: Date.UTC(2026, 2, 20), to: Date.UTC(2026, 3, 1, 20) })
  })
})
