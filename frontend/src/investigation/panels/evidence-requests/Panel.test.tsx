// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { loadRequests } from '../../../data/requests/requests'
import { defaultSettings, RemnDB, setDb, type Case, type EventRow, type Evidence } from '../../../db/schema'
import { useStore } from '../../../state/store'
import type { PanelProps } from '../../contract'
import Panel from './Panel'
import { status } from './status'

const written = vi.hoisted(() => [] as { name: string; blob: Blob }[])
vi.mock('../../../util/export', async (original) => ({ ...(await original<object>()), downloadBlob: (name: string, blob: Blob) => written.push({ name, blob }) }))

let db: RemnDB
const kase: Case = { id: 1, name: 'Missing', createdAt: 1, updatedAt: 1, storage: 'browser', settings: defaultSettings() }
const T0 = Date.UTC(2026, 3, 1)
const H = 3_600_000
const changed = vi.fn()
const props = (more: Partial<PanelProps> = {}): PanelProps => ({
  kase,
  story: null,
  stories: [],
  result: null,
  identities: [],
  openRecord: () => undefined,
  goTo: () => undefined,
  has: () => false,
  handoff: null,
  changed,
  ...more,
})
const rows = (computer: string, more: Partial<EventRow> = {}) =>
  Array.from({ length: 24 }, (_, i) => ({ caseId: 1, evidenceId: 1, ts: T0 + i * H, channel: 'Security', computer, eventId: 4624, ...more }) as EventRow)

beforeEach(async () => {
  written.length = 0
  db = new RemnDB(`requests-panel-${Math.random()}`)
  setDb(db)
  await db.cases.add(kase)
  useStore.setState({ currentCase: kase, jobs: [] })
})
afterEach(async () => {
  cleanup()
  await db.delete()
  setDb(null)
})

describe('Missing evidence', () => {
  it('has nothing to work from in an empty case', async () => {
    render(<Panel {...props()} />)
    expect(await screen.findByText('No evidence to start from')).toBeTruthy()
    expect((await status(props())).state).toBe('none')
  })

  it('writes a script for the hosts left ticked, then says what came back and what it changed', async () => {
    await db.events.bulkAdd([...rows('WS01'), ...rows('WS02')])
    const view = render(<Panel {...props()} />)
    fireEvent.click(await screen.findByLabelText('everything on WS02'))
    fireEvent.click(screen.getByText('write the script for 1 Windows host(s)'))
    await waitFor(() => expect(written).toHaveLength(1))
    const script = await written[0].blob.text()
    expect(written[0].name).toMatch(/^remn-collect-windows-r\d{8}-[0-9a-f]{6}\.ps1$/)
    expect(script).toContain("Host = 'WS01'; Source = 'sysmon'")
    expect(script).not.toContain("'WS02'")
    expect(await screen.findByText('Run it from an elevated prompt on WS01:')).toBeTruthy()
    expect(changed).toHaveBeenCalled()
    expect(await status(props())).toMatchObject({ state: 'review', line: '0 of 1 package back' })

    const [request] = await loadRequests(kase)
    await db.events.bulkAdd(rows('WS01', { channel: 'Microsoft-Windows-Sysmon/Operational', eventId: 1, processName: 'cmd.exe', commandLine: 'cmd' }))
    await db.evidence.add({
      caseId: 1,
      name: 'back.zip',
      kind: 'package',
      status: 'done',
      stats: {
        requests: [
          {
            id: request.id,
            host: 'WS01',
            collectedAt: '2026-04-03T00:00:00Z',
            items: [
              { source: 'sysmon', outcome: 'collected', spans: [['', '']] },
              { source: 'srum', outcome: 'locked', spans: [['', '']] },
            ],
          },
        ],
      },
    } as unknown as Evidence)
    view.unmount()
    render(<Panel {...props()} />)
    expect(await screen.findByText('all back')).toBeTruthy()
    expect(screen.getByText('What it changed').parentElement!.textContent).toContain('WS01, which programs ran: not recorded, now recorded')
    expect(screen.getByText('locked by Windows')).toBeTruthy()
    expect(await status(props())).toMatchObject({ state: 'done' })
  })

  it('shows what another part asks for, with its sentence beside the evidence that would answer', async () => {
    await db.events.bulkAdd(rows('WS01'))
    const text = 'Which program on WS01 opened the connection at 02:14?'
    render(<Panel {...props({ handoff: { from: 'investigator', text, hosts: ['WS01'], sources: ['sysmon'], period: { from: T0, to: T0 + H } } })} />)
    expect(await screen.findAllByText(text)).toHaveLength(2)
  })

  it("says a question of the investigator's once, and that it can be collected when the log held was not recording it", async () => {
    // the Unified Audit Log of that time is in the case, without the operation that would answer
    await db.events.bulkAdd(rows('', { channel: 'M365 UAL', category: 'M365 Entra', eventId: null as never, action: 'Update user.', user: 'ana@corp.example' }))
    const ask = 'Did these accounts log on from 203.0.113.67 in the days before?'
    const question = {
      id: 'q1',
      matter: 'm1',
      ask,
      separates: [],
      aspect: null,
      sources: ['ual-entra'],
      scope: 'tenant',
      host: null,
      account: null,
      from: T0,
      to: T0 + H,
      reason: 'not-recorded',
      cites: [],
    }
    await db.kv.put({ key: 'investigation-investigator-1', value: { version: 1, entries: [{ value: { questions: [{ ...question, look: { operations: ['UserLoggedIn'] } }] } }] } })
    render(<Panel {...props({ handoff: { from: 'investigator', text: ask, sources: ['ual-entra'], period: { from: T0, to: T0 + H } } })} />)
    expect(await screen.findAllByText(ask)).toHaveLength(2)
    expect(screen.queryByText(/The case holds these records for that time already/)).toBeNull()
  })
})
