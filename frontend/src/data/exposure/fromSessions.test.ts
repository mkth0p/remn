import { expect, it } from 'vitest'
import type { M365Session, SessionPlace } from '../sessions'
import { emptyInput } from './attacker'
import { addSources, isAdded, sessionSources } from './fromSessions'

const place = (role: SessionPlace['role'], ips: string[], ipCount = ips.length) => ({ role, ips, ipCount }) as SessionPlace
const session = (over: Partial<M365Session>) => ({ id: 'x', sessionId: 'sid', user: 'alice@contoso.example', verdict: 'attacker', start: 1, places: [], steps: [], ...over }) as M365Session

it('hands over the id of a session only the intruder used, and only the addresses of one the owner used too', () => {
  const [proxy, stolen] = sessionSources([
    session({ id: 'a', sessionId: 'sid-a', places: [place('relay', ['203.0.113.1']), place('attacker', ['203.0.113.2'])] }),
    session({ id: 'b', sessionId: 'sid-b', start: 2, places: [place('owner', ['192.0.2.1']), place('attacker', ['203.0.113.3'])] }),
  ])
  expect([proxy.sessions, proxy.addresses]).toEqual([['sid-a'], ['203.0.113.1', '203.0.113.2']])
  expect([stolen.sessions, stolen.addresses]).toEqual([[], ['203.0.113.3']])
})

it('leaves out an address an owner used in any session, and says what the reading did not list', () => {
  const [s] = sessionSources(
    [
      session({
        places: [place('attacker', ['198.51.100.1', '198.51.100.2'], 5)],
        steps: [
          { by: 'attacker', ip: '198.51.100.3' },
          { by: 'owner', ip: '192.0.2.9' },
        ] as never,
      }),
    ],
    [session({ id: 'q', verdict: 'none', places: [place('owner', ['198.51.100.2'])] })],
  )
  expect(s).toMatchObject({ addresses: ['198.51.100.1', '198.51.100.3'], shared: ['198.51.100.2'], unlisted: 2 })
})

it('lists the stolen before those to check, and keeps what the analyst decided', () => {
  const sources = sessionSources([
    session({ id: 'c', sessionId: 'sid-c', verdict: 'suspect', places: [place('suspect', ['203.0.113.7'])] }),
    session({ id: 'd', sessionId: 'sid-d', start: 9, places: [place('attacker', ['203.0.113.8', '203.0.113.9'])] }),
    session({ id: 'e', verdict: 'none' }),
  ])
  expect(sources.map((s) => s.session.id)).toEqual(['d', 'c'])
  const input = { ...emptyInput(), addresses: ['203.0.113.9'], ownerAddresses: ['203.0.113.8'] }
  expect(isAdded(input, sources[0])).toBe(false)
  const next = addSources(input, [sources[0]])
  expect(next).toMatchObject({ sessions: ['sid-d'], addresses: ['203.0.113.9'], ownerAddresses: ['203.0.113.8'] })
  expect(isAdded(next, sources[0])).toBe(true)
  expect(isAdded(next, sources[1])).toBe(false)
})
