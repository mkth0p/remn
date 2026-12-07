import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case, type EventRow } from '../db/schema'
import type { ChatChunk, ChatTurnParams } from './transport'

/**
 * An investigation through the pseudonym gateway, against a model that only knows what it was
 * sent: it asks for rows by the pseudonyms of the question, and answers with those of the result.
 * The tools run for real on an IndexedDB case that holds the real names.
 */
const wire: ChatTurnParams[] = []
const model = (p: ChatTurnParams): { text?: string; calls?: { name: string; arguments: Record<string, unknown> }[] } => {
  const result = [...p.messages].reverse().find((m) => m.role === 'tool')
  if (!result) {
    const user = /[a-z]--user-[0-9a-f]+/.exec(p.messages[0].content)![0]
    return { calls: [{ name: 'search_events', arguments: { filter: { conditions: [{ field: 'targetUser', op: 'eq', value: user }] } } }] }
  }
  const rows = JSON.parse(/\n(\{.*\})\n/s.exec(result.content)![1]).rows as { ref: string; targetUser: string; ipAddress: string; computer: string }[]
  return { text: `The account ${rows[0].targetUser} failed to log on to ${rows[0].computer} from ${rows[0].ipAddress} [${rows[0].ref}] [${rows[1].ref}].` }
}

vi.mock('./transport', async () => {
  const { PseudonymTransport } = await import('./gateway')
  const inner = {
    kind: 'claude' as const,
    endpoint: 'scripted',
    chatTurn: async (p: ChatTurnParams, on: (c: ChatChunk) => void) => {
      wire.push(JSON.parse(JSON.stringify(p)))
      const t = model(p)
      // in pieces of five characters: a pseudonym is cut between two of them
      if (t.text) for (let i = 0; i < t.text.length; i += 5) on({ type: 'token', content: t.text.slice(i, i + 5) })
      if (t.calls) on({ type: 'tool_calls', calls: t.calls })
      on({ type: 'done', model: 'scripted', stats: {} })
    },
    queryJson: async () => ({ query: null, raw: '', model: 'scripted' }),
    listModels: async () => [],
    capabilities: async () => [],
    ping: async () => ({ reachable: true }),
  }
  const transport = new PseudonymTransport(inner)
  return { contextWindow: () => 32768, getTransport: () => transport }
})
vi.mock('./meta', async (orig) => ({ ...(await orig<typeof import('./meta')>()), fetchAiMeta: () => Promise.reject(new Error('offline')) }))

const { runAgent } = await import('./chat')
const { SeenSet } = await import('./evidence')
const { resetShields } = await import('./gateway')
const { loadLedger } = await import('./ledger')
const { useStore } = await import('../state/store')

let db: RemnDB
const kase = { id: 1, name: 'ACME intrusion', settings: { ...defaultSettings(), internalDomains: ['acme-corp.fr'] }, storage: 'browser', createdAt: 1, updatedAt: 1 } as Case
beforeEach(async () => {
  db = new RemnDB(`agent-gw-${Math.random()}`)
  setDb(db)
  await db.cases.add(kase)
  await db.evidence.add({ caseId: 1, name: 'PAR-DC01-Security.evtx', size: 1, kind: 'evtx', integrity: 'verified', addedAt: 1, status: 'done', count: 3 })
  await db.events.bulkAdd(
    [1, 2, 3].map(
      (id) =>
        ({
          id,
          caseId: 1,
          evidenceId: 1,
          ts: id,
          eventId: 4625,
          computer: 'PAR-DC01.acme-corp.fr',
          targetUser: id === 3 ? 'hmartin' : 'jdupont',
          targetDomain: 'ACME',
          ipAddress: '10.20.30.41',
        }) as EventRow,
    ),
  )
  useStore.setState({ currentCase: kase, aiConfig: { ...useStore.getState().aiConfig, transport: 'claude', pseudonyms: 'auto' } })
  resetShields()
  wire.length = 0
})
afterEach(async () => {
  db.close()
  await db.delete()
})

describe('an investigation through the pseudonym gateway', () => {
  it('runs the tools on the real case, checks the answer against the real rows, and sends no real name', async () => {
    const seen = new SeenSet()
    const msgs = await runAgent([{ role: 'user', content: 'What happened to ACME\\jdupont (jean.dupont@acme-corp.fr)?' }], kase, { mode: 'analyst', tools: true, maxIterations: 4, agent: { seen } })
    // the model asked for a pseudonym; the tool was run with the account, and found its two rows
    const call = msgs.find((m) => m.tool_calls?.length)!.tool_calls![0]
    expect(call.arguments).toEqual({ filter: { conditions: [{ field: 'targetUser', op: 'eq', value: 'jdupont' }] } })
    const result = msgs.find((m) => m.role === 'tool')!
    expect(result.content).toContain('"targetUser":"jdupont"')
    expect([...result.refs!].sort()).toEqual(['ev:1', 'ev:2'])
    // the analyst reads real names, and each cited sentence holds the values of its real rows
    const final = msgs[msgs.length - 1]
    expect(final.content).toMatch(/^The account jdupont failed to log on to PAR-DC01\.acme-corp\.fr from 10\.20\.30\.41 \[ev:[12]\] \[ev:[12]\]\.$/)
    expect(final).toMatchObject({ final: true, cites: { verified: 2, unverified: [], sentences: 1, holding: 1, unsupported: [] } })
    // two turns left, neither with a name of the case
    expect(wire).toHaveLength(2)
    for (const p of wire) expect(JSON.stringify(p)).not.toMatch(/dupont|jean|acme|PAR-DC01|10\.20\.30/i)
    expect(wire[1].messages.find((m) => m.role === 'tool')!.content).toMatch(/"targetUser":"j--user-[0-9a-f]{6}"/)
    // its own earlier call goes back to it as it wrote it
    expect(wire[1].messages[1].tool_calls![0].arguments).toEqual({ filter: { conditions: [{ field: 'targetUser', op: 'eq', value: /[a-z]--user-[0-9a-f]+/.exec(wire[0].messages[0].content)![0] }] } })
    const ledger = await loadLedger(1)
    expect(JSON.parse(String(ledger.find((e) => e.kind === 'run')!.data))).toMatchObject({ transport: 'claude', pseudonyms: true })
  })
})
