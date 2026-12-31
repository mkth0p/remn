// @vitest-environment jsdom
import { act, cleanup, render, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case, type Finding } from '../../db/schema'
import { useStore } from '../../state/store'

vi.mock('../../api/client', () => ({ apiPost: vi.fn(), apiGet: vi.fn(), API_HEADERS: {} }))
import { ReportView } from '../ReportView'
import { buildReportHtml } from '../../data/reportHtml'
import { reportDocumentXml } from '../../data/reportDocx'
import { saveAttackerInput } from '../../data/exposure/attacker'
import { loadExposure } from '../../data/exposure/load'
import { saveExposureReport } from '../../data/exposure/report'
import { scanMessages } from '../../data/exposure/scan'
import { getSource } from '../../data/source'
import { emptyPlan } from '../../data/controls/replay'
import { savePanelState } from '../../investigation/panelState'
import { headlessReport } from './headless'

const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings: defaultSettings() }
let db: RemnDB

beforeEach(async () => {
  db = new RemnDB(`headless-${Math.random()}`)
  setDb(db)
  // one instant for both: the report prints when it was made
  vi.spyOn(Date, 'now').mockReturnValue(Date.UTC(2026, 0, 2, 3, 4, 5))
  useStore.setState({ currentCase: kase, view: 'report', rulesVersion: 0, aiStatus: { reachable: false, checkedAt: 0 } })
  await db.cases.add(kase)
  await db.evidence.add({
    caseId: 1,
    name: 'Security.evtx',
    kind: 'evtx',
    format: 'evtx',
    count: 3,
    status: 'done',
    integrity: 'verified',
    size: 9,
    addedAt: 1,
    sha256Client: 'ab'.repeat(32),
  } as never)
  await db.events.add({ caseId: 1, evidenceId: 1, ts: 1000, eventId: 4625, computer: 'WS-017', targetUser: 'jdoe' } as never)
  await db.facets.bulkAdd([
    { caseId: 1, source: 'events', field: 'computer', value: 'WS-017', count: 1 },
    { caseId: 1, source: 'events', field: 'targetUser', value: 'jdoe', count: 1 },
  ] as never)
  await db.findings.bulkAdd(
    (['critical', 'medium', 'info'] as const).map(
      (severity, i) =>
        ({
          caseId: 1,
          ruleId: `r-${i}`,
          title: `Finding ${i}`,
          description: 'Why it matters',
          severity,
          source: 'events',
          key: `k${i}`,
          count: 1,
          refs: [1],
          attack: ['T1110'],
          tags: [],
          entities: { targetUser: 'jdoe' },
          ts: 1000 + i,
          createdAt: 1,
          status: 'new',
        }) as unknown as Finding,
    ),
  )
  await db.caseNotes.add({ caseId: 1, kind: 'note', text: 'Seen with the client', createdAt: 2, updatedAt: 2 } as never)
})
afterEach(async () => {
  cleanup()
  vi.restoreAllMocks()
  await db.delete()
})

it('writes the report the Report page writes', async () => {
  await act(async () => {
    render(<ReportView />)
  })
  const page = () => (document.querySelector('iframe[title="report preview"]') as HTMLIFrameElement).getAttribute('srcdoc') ?? ''
  const headless = buildReportHtml(await headlessReport(kase))
  expect(headless).toContain('Finding 0')
  await waitFor(() => expect(page()).toBe(headless), { timeout: 8000 })
}, 30_000)

it('and in the language asked for, without changing the settings of the case', async () => {
  const html = buildReportHtml(await headlessReport(kase, { language: 'fr', minSeverity: 'critical' }))
  expect(html).toContain('<html lang="fr"')
  expect(html).not.toContain('Finding 1')
  expect(await db.kv.get('report-settings-1')).toBeUndefined()
})

it('with what the case adds to it: the mailbox exposure and the coverage of the evidence', async () => {
  await db.events.add({
    caseId: 1,
    evidenceId: 1,
    ts: 5000,
    provider: 'Microsoft 365 Unified Audit Log',
    channel: 'M365 Exchange',
    operation: 'Send',
    user: 'jdoe@contoso.example',
    targetUser: 'jdoe@contoso.example',
    ipAddress: '203.0.113.9',
    data: { MailboxOwnerUPN: 'jdoe@contoso.example', 'Item.InternetMessageId': '<m1@contoso.example>' },
  } as never)
  const input = { sessions: [], addresses: ['203.0.113.9'], apps: [], ownerSessions: [], ownerAddresses: [] }
  await saveAttackerInput(1, input)
  const exposure = await loadExposure(kase, input)
  await saveExposureReport(1, input, exposure, await scanMessages(getSource(kase), exposure.messages, new Map()), true)
  await act(async () => {
    render(<ReportView />)
  })
  const page = () => (document.querySelector('iframe[title="report preview"]') as HTMLIFrameElement).getAttribute('srcdoc') ?? ''
  const data = await headlessReport(kase)
  expect(data.exposure?.result).toBeTruthy()
  expect(data.coverage).toBeTruthy()
  const headless = buildReportHtml(data)
  expect(headless).toContain('ailbox exposure')
  await waitFor(() => expect(page()).toBe(headless), { timeout: 8000 })
}, 30_000)

it('and with the replay of an attack that the analyst left in the report', async () => {
  const step = { id: 'event:1', ts: 1000, title: 'Sign-in of jdoe', host: null, phase: null, attack: true, failed: false, keys: [] }
  const reading = {
    version: 1,
    controls: [{ id: 'mfa', group: 'identity', mitigations: ['M1032'], source: '' }],
    verdicts: [{ control: 'mfa', step: 'event:1', effect: 'stops', why: 'mfa-single', args: {} }],
    needs: [],
    steps: [step],
    stats: { steps: 1, read: 1, attack: 1, failed: 0, withoutRecord: 0 },
  }
  const kept = (printed: boolean) => ({ plan: { ...emptyPlan(), on: ['mfa'], printed }, reading, title: 'jdoe', readAt: 1 })
  const subject = { kase, story: null, stories: [], result: null, identities: [] }
  await savePanelState('control-replay', subject, kept(false))
  expect(buildReportHtml(await headlessReport(kase))).not.toContain('What would have stopped it')
  await savePanelState('control-replay', subject, kept(true))
  await act(async () => {
    render(<ReportView />)
  })
  const page = () => (document.querySelector('iframe[title="report preview"]') as HTMLIFrameElement).getAttribute('srcdoc') ?? ''
  const headless = buildReportHtml(await headlessReport(kase))
  expect(headless).toContain('What would have stopped it')
  expect(reportDocumentXml(await headlessReport(kase))).toContain('What would have stopped it')
  expect(headless).toContain('The record says one factor was enough for this sign-in.')
  await waitFor(() => expect(page()).toBe(headless), { timeout: 8000 })
}, 30_000)
