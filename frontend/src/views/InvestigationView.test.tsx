// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Story, StoryResult } from '../data/stories'
import { defaultSettings, RemnDB, setDb, type Case } from '../db/schema'
import type { PanelProps, PanelStatus, Subject } from '../investigation/contract'
import { SUBJECT_KEY } from '../investigation/useSubject'
import { useStore } from '../state/store'

const T = Date.UTC(2026, 8, 1)
const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings: defaultSettings() }
const story = (id: string, host: string, over: Partial<Story> = {}) =>
  ({
    id,
    kind: 'host',
    subject: { kind: 'host', id: host, label: host, org: null },
    title: host,
    headline: `what happened on ${host}`,
    summary: '',
    start: T,
    end: T + 1000,
    severity: 'high',
    score: 50,
    confidence: 'high',
    phases: [],
    steps: [],
    records: 1,
    hosts: [host],
    accounts: [],
    ips: [],
    attackerAddresses: [],
    chains: [],
    findings: [`f-${host}`],
    campaigns: [],
    gaps: [],
    lineage: { sessions: [], hops: [], processes: [] },
    ...over,
  }) as Story
const step = {
  id: 'event:7',
  refs: ['event:7'],
  source: 'events',
  ts: T,
  tsEnd: T,
  count: 1,
  title: 'a program ran',
  host: 'ws-1',
  findings: [{}],
  tie: { kind: 'flag' },
  notes: [],
  accounts: [],
  hops: [],
} as never
const result = {
  version: 1,
  stories: [story('s1', 'ws-1', { steps: [step], gaps: ['No process log of ws-1.'] }), story('s2', 'ws-2')],
  campaigns: [],
  chains: { chains: [] },
  identities: [],
  hosts: [],
  unstoried: [],
  stats: {},
} as unknown as StoryResult

const status = vi.fn<(s: Subject) => Promise<PanelStatus>>()
vi.mock('../data/rules', () => ({ settingsForRules: () => ({}), loadRules: async () => [] }))
vi.mock('../data/stories', async (real) => ({ ...(await real<typeof import('../data/stories')>()), loadStories: async () => result, storiesStaleness: () => [] }))
vi.mock('../investigation/registry', async (real) => {
  const Request = (p: PanelProps) => (
    <div>
      <p>asked: {p.handoff?.text ?? 'nothing'}</p>
      <p>{p.story ? `on ${p.story.story.title}` : 'on the whole case'}</p>
      <button onClick={() => p.openRecord('event:404')}>open a record</button>
      <button onClick={p.changed}>save</button>
      <button onClick={() => p.goTo('investigator')}>to the explanations</button>
    </div>
  )
  const Broken = () => {
    throw new Error('no explanation')
  }
  return {
    ...(await real<typeof import('../investigation/registry')>()),
    PANELS: [
      { id: 'investigator', load: async () => ({ default: Broken }), status: async () => Promise.reject(new Error('unreadable')) },
      { id: 'evidence-requests', load: async () => ({ default: Request }), status: (s: Subject) => status(s) },
    ],
  }
})

import { InvestigationView } from './InvestigationView'

let db: RemnDB
beforeEach(async () => {
  db = new RemnDB(`investigation-${Math.random()}`)
  setDb(db)
  await db.evidence.add({ caseId: 1, name: 'a.evtx', status: 'done', count: 1, addedAt: 1 } as never)
  await db.kv.put({ key: 'ruleDiags-1', value: { ts: 5 } })
  await db.events.add({ id: 7, caseId: 1, evidenceId: 1, ts: T, eventId: 4688, summary: 'cmd.exe started', data: {} } as never)
  status.mockReset().mockImplementation(async (s) => ({ state: 'review', line: `2 for ${s.story?.story.title ?? 'the case'}`, next: [{ rank: 1, text: 'Run the script on ws-1' }] }))
  useStore.setState({ currentCase: kase, view: 'investigation', focusPanel: null, focusChain: null })
})
afterEach(async () => {
  cleanup()
  vi.restoreAllMocks()
  await db.delete()
})
const part = (name: string) => within(screen.getByRole('navigation')).getByText(name)
const picker = () => screen.getByLabelText<HTMLSelectElement>('Story under investigation')

describe('the Investigation area', () => {
  it('opens on the first story, with what to do next from the case and the panels', async () => {
    render(<InvestigationView />)
    expect(await screen.findByText('2 for ws-1')).toBeTruthy()
    await waitFor(() => expect([...document.querySelectorAll('.inv-next b')].map((b) => b.textContent)).toEqual(['Run the script on ws-1', 'Decide whether this story is an incident']))
    // a panel that cannot say where it stands says so, and the others still do
    expect(screen.getByText('status not read')).toBeTruthy()
    fireEvent.click(screen.getByText('Run the script on ws-1'))
    expect(await screen.findByText('on ws-1')).toBeTruthy()
  })

  it('sends a gap to the panel that requests evidence, and forgets it once the analyst leaves', async () => {
    render(<InvestigationView />)
    expect(await screen.findByText('No process log of ws-1.')).toBeTruthy()
    fireEvent.click(screen.getAllByText('Request it')[0])
    expect(await screen.findByText('asked: No process log of ws-1.')).toBeTruthy()
    fireEvent.click(part('Overview'))
    fireEvent.click(part('Missing evidence'))
    expect(await screen.findByText('asked: nothing')).toBeTruthy()
  })

  it('shows a cited record beside the panel, and says when it is gone', async () => {
    render(<InvestigationView />)
    fireEvent.click(await screen.findByText('a program ran'))
    const pane = await screen.findByLabelText('Cited record')
    expect(pane.textContent).toContain('cmd.exe started')
    fireEvent.click(part('Missing evidence'))
    fireEvent.click(await screen.findByText('open a record'))
    expect(await screen.findByText(/no longer in the case/)).toBeTruthy()
  })

  it('keeps the story chosen for the next visit, and gives its panels the new one', async () => {
    const { unmount } = render(<InvestigationView />)
    await screen.findByText('2 for ws-1')
    fireEvent.change(picker(), { target: { value: 's2' } })
    expect(await screen.findByText('2 for ws-2')).toBeTruthy()
    await waitFor(async () => expect((await db.kv.get(SUBJECT_KEY(1)))?.value).toMatchObject({ anchor: { subject: ['host:ws-2'] } }))
    unmount()
    render(<InvestigationView />)
    await screen.findByText('2 for ws-2')
    fireEvent.change(picker(), { target: { value: '' } })
    expect(await screen.findByText('2 for the case')).toBeTruthy()
  })

  it('opens the story and the panel another page or the address asked for', async () => {
    useStore.setState({ focusChain: 's2', focusPanel: 'evidence-requests' })
    render(<InvestigationView />)
    expect(await screen.findByText('on ws-2')).toBeTruthy()
    expect(useStore.getState().focusPanel).toBeNull()
  })

  it('reads the statuses again when a panel saved, and keeps the area when a panel fails', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined)
    render(<InvestigationView />)
    fireEvent.click(await screen.findByText('2 for ws-1'))
    status.mockResolvedValue({ state: 'done', line: 'all collected' })
    await act(async () => fireEvent.click(await screen.findByText('save')))
    expect(await screen.findByText('all collected')).toBeTruthy()
    fireEvent.click(screen.getByText('to the explanations'))
    expect(await screen.findByText('The Explanations panel failed')).toBeTruthy()
    fireEvent.click(part('Missing evidence'))
    expect(await screen.findByText('on ws-1')).toBeTruthy()
  })
})
