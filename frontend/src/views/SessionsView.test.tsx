// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it } from 'vitest'
import type { M365Session, SessionResult, SessionStep } from '../data/sessions'
import { defaultSettings, RemnDB, setDb, type Case } from '../db/schema'
import { useStore } from '../state/store'
import { SessionsView } from './SessionsView'

const WAIT = { timeout: 8000 }
const T0 = Date.UTC(2026, 8, 14, 9, 0)
const SID = '6694abd0-131d-5ba3-9f40-147d117bd141'
const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings: defaultSettings() }

const step = (over: Partial<SessionStep>): SessionStep => ({
  ts: T0,
  end: T0,
  count: 1,
  rows: [7],
  kind: 'signin',
  operation: 'SignIn',
  act: 'sign-in',
  by: 'attacker',
  place: 0,
  ip: '203.0.113.9',
  app: '',
  summary: 'Sign-in ok',
  link: { on: 'session', strength: 'strong', field: 'data.sessionId', value: SID, to: null, toField: '', note: '' },
  ...over,
})
const session: M365Session = {
  id: SID,
  sessionId: SID,
  user: 'alice@contoso.com',
  verdict: 'attacker',
  certainty: 'high',
  how: 'replay',
  howLabel: 'used by someone else',
  start: T0 - 1000,
  end: T0 + 5000,
  records: 4,
  service: 0,
  evidence: [1],
  places: [
    {
      network: { asn: 212238, name: 'CDNEXT', kind: 'hosting', basis: 'listed', label: 'AS212238 CDNEXT' },
      role: 'attacker',
      ips: ['203.0.113.9'],
      ipCount: 1,
      country: 'NL',
      city: '',
      os: 'linux',
      browsers: ['chrome'],
      userAgent: '',
      first: T0,
      last: T0 + 5000,
      records: 3,
      signIns: 1,
      usual: '',
      points: 9,
      reasons: [{ code: 'other-system', points: 3, text: 'the same session on linux, after windows', rows: [6, 7], corroborates: true }],
    },
  ],
  since: T0,
  until: T0 + 5000,
  tokens: [],
  acts: { 'sign-in': 1, 'mail-read': 2 },
  links: { session: 1, token: 1 },
  rowIds: [7, 8, 9],
  rowCount: 3,
  followed: 0,
  steps: [
    step({ by: 'owner', ts: T0 - 1000, rows: [6], summary: 'the owner signs in' }),
    step({}),
    step({
      ts: T0 + 5000,
      rows: [8, 9],
      count: 2,
      act: 'mail-read',
      operation: 'MailItemsAccessed',
      summary: 'mail read',
      link: { on: 'token', strength: 'strong', field: 'data.AppAccessContext.UniqueTokenId', value: 'yY8FfRDl', to: 7, toField: 'data.uniqueTokenIdentifier', note: '' },
    }),
  ],
  stepsCut: 0,
}
const result = (sessions: M365Session[]): SessionResult => ({
  version: 1,
  sessions,
  quiet: [],
  stats: { rows: 4, signIns: 2, signInsWithSession: 2, audits: 2, auditsWithSession: 0, sessions: 1, attacker: sessions.length, suspect: 0, quiet: 0, unlinked: 0 },
  limits: ['Two records state no address.'],
  inputs: '',
})

let db: RemnDB
beforeEach(() => {
  db = new RemnDB(`sessionsview-${Math.random()}`)
  setDb(db)
  useStore.setState({ currentCase: kase, view: 'sessions', focusId: null, eventsFilter: {} })
})
afterEach(async () => {
  cleanup()
  await db.delete()
})

it('shows what the stolen session did, and the identifier each record rests on', async () => {
  await db.kv.put({ key: 'sessions-1', value: result([session]) })
  render(<SessionsView />)
  expect((await screen.findAllByText('alice@contoso.com', {}, WAIT)).length).toBeGreaterThan(0)
  expect(screen.getByText('AS212238 CDNEXT')).toBeTruthy()
  expect(screen.getByText(/the same session on linux, after windows/)).toBeTruthy()
  expect(screen.getByText('Two records state no address.')).toBeTruthy()
  // the owner's own records are left out until asked for
  expect(screen.queryByText('the owner signs in')).toBeNull()
  fireEvent.click(screen.getByLabelText("with the owner's own records"))
  expect(screen.getByText('the owner signs in')).toBeTruthy()

  fireEvent.click(screen.getByText('mail read', { selector: 'b' }))
  expect(screen.getByText('data.AppAccessContext.UniqueTokenId')).toBeTruthy()
  fireEvent.click(screen.getByText(/record 7, data.uniqueTokenIdentifier/))
  expect(useStore.getState().view).toBe('events')
})

it('opens the records of a session together', async () => {
  await db.kv.put({ key: 'sessions-1', value: result([session]) })
  render(<SessionsView />)
  fireEvent.click(await screen.findByText(/Open the 3 record/, {}, WAIT))
  expect(useStore.getState().eventsFilter.conditions).toEqual([{ field: 'id', op: 'in', value: [7, 8, 9] }])
})

it('says that nothing was read, and that nothing was found, as two different things', async () => {
  const { unmount } = render(<SessionsView />)
  expect(await screen.findByText('No session read', {}, WAIT)).toBeTruthy()
  unmount()
  await db.kv.put({ key: 'sessions-1', value: result([]) })
  render(<SessionsView />)
  expect(await screen.findByText(/No session shows signs of someone else/, {}, WAIT)).toBeTruthy()
})
