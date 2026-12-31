import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { resetShields } from '../ai/gateway'
import type { AiMeta } from '../ai/meta'
import { defaultSettings, RemnDB, setDb, type Case } from '../db/schema'
import { useStore } from '../state/store'

const params = (properties: Record<string, unknown>, required: string[] = []) => ({ type: 'object', properties, required })
const ANY = {}
const TOOLS: [string, Record<string, unknown>][] = [
  ['get_case_summary', params({})],
  ['search_events', params({ filter: ANY, limit: ANY, fields: ANY }, ['filter'])],
  ['get_event', params({ id: ANY }, ['id'])],
  ['regex_test', params({ pattern: ANY, flags: ANY, sample: ANY, source: ANY, field: ANY, limit: ANY }, ['pattern'])],
  ['lookup_ioc', params({ kind: ANY, value: ANY })],
  ['sql', params({ sql: ANY })],
  ['propose_note', params({ kind: ANY, text: ANY, at: ANY, cites: ANY }, ['kind', 'text', 'cites'])],
  ['remember', params({ text: ANY })],
]
vi.mock('../ai/meta', async (orig) => ({
  ...(await orig<typeof import('../ai/meta')>()),
  fetchAiMeta: async () =>
    ({
      prompts: { analyst: 'You are the analyst.\nData model: rows.' },
      tools: TOOLS.map(([name, parameters]) => ({ type: 'function', function: { name, description: name, parameters } })),
    }) as unknown as AiMeta,
}))

import { McpCase, McpServer, misread, serve } from './mcp'

const SECRET = /dupont|jean|acme|PAR-DC01|FILESRV01/i
let db: RemnDB
let kase: Case

beforeEach(async () => {
  db = new RemnDB(`mcp-${Math.random()}`)
  setDb(db)
  kase = {
    id: 1,
    name: 'ACME exfiltration',
    createdAt: 1,
    updatedAt: 1,
    storage: 'browser',
    // lookups allowed in the case: an outside agent is not offered them all the same
    settings: { ...defaultSettings(), internalDomains: ['acme-corp.fr'], networkAllowed: true },
  }
  await db.cases.add(kase)
  await db.evidence.add({ caseId: 1, name: 'dc01.evtx', kind: 'evtx', count: 2, status: 'done', size: 1, addedAt: 1 } as never)
  await db.events.bulkAdd([
    { caseId: 1, evidenceId: 1, ts: 1000, eventId: 4624, computer: 'PAR-DC01.acme-corp.fr', targetUser: 'jdupont', userId: 'jean.dupont@acme-corp.fr' },
    { caseId: 1, evidenceId: 1, ts: 2000, eventId: 4688, computer: 'PAR-DC01.acme-corp.fr', targetUser: 'svc-backup', commandLine: 'copy \\\\FILESRV01.acme-corp.fr\\hr\\jean.dupont.pst' },
  ] as never)
  await db.facets.bulkAdd([
    { caseId: 1, source: 'events', field: 'computer', value: 'PAR-DC01.acme-corp.fr', count: 2 },
    { caseId: 1, source: 'events', field: 'targetUser', value: 'jdupont', count: 1 },
  ] as never)
  useStore.setState({ currentCase: kase })
  resetShields()
})
afterEach(async () => {
  await db.delete()
})

const META = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {} }
type Answer = {
  result?: Record<string, unknown> & { content?: { text: string }[]; isError?: boolean; tools?: { name: string; annotations: { readOnlyHint: boolean } }[] }
  error?: { code: number; message: string; data?: unknown }
}

async function open(o: Partial<Parameters<typeof McpCase.open>[1]> = {}) {
  const served = await McpCase.open(kase, { pseudonyms: true, proposals: false, ...o })
  const server = new McpServer(served, '1.0')
  let id = 0
  const ask = async (method: string, p: Record<string, unknown> = {}) => (await server.handle({ jsonrpc: '2.0', id: ++id, method, params: p })) as Answer
  const call = async (name: string, args: Record<string, unknown> = {}) => ask('tools/call', { name, arguments: args })
  const text = async (name: string, args: Record<string, unknown> = {}) => (await call(name, args)).result!.content![0].text
  return { served, server, ask, call, text }
}

describe('what an outside agent is offered', () => {
  it('is reading only, with nothing that goes to a third party, and no SQL while names are replaced', async () => {
    const { ask, call } = await open()
    const { tools } = (await ask('tools/list')).result!
    expect(tools!.map((t) => t.name)).toEqual(['get_case_summary', 'search_events', 'get_event', 'regex_test'])
    expect(tools!.every((t) => t.annotations.readOnlyHint)).toBe(true)
    // a tool not offered is refused by name too
    for (const name of ['lookup_ioc', 'sql', 'propose_note', 'remember', 'delete_case']) expect((await call(name)).error?.code).toBe(-32602)
  })

  it('takes proposals only when asked to, and they change nothing', async () => {
    const { ask, text } = await open({ proposals: true })
    const names = (await ask('tools/list')).result!.tools!
    expect(names.filter((t) => !t.annotations.readOnlyHint).map((t) => t.name)).toEqual(['propose_note'])
    const before = await db.caseNotes.count()
    const user = /"targetUser":"([^"]+)"/.exec(await text('get_event', { id: 'ev:1' }))![1]
    expect(await text('propose_note', { kind: 'note', text: `${user} signed in`, cites: ['ev:1'] })).toContain('queued')
    expect(await db.caseNotes.count()).toBe(before)
    const inbox = JSON.stringify((await db.kv.toArray()).filter((r) => r.key.startsWith('ai-inbox')))
    // the analyst reads it in real names
    expect(inbox).toContain('jdupont signed in')
  })
})

describe('pseudonyms', () => {
  it('stand for every name of a result, and are understood in a call', async () => {
    const { ask, text } = await open()
    const rows = await text('search_events', { filter: {} })
    expect(rows).not.toMatch(SECRET)
    expect(await text('get_event', { id: 'ev:2' })).not.toMatch(SECRET)
    expect(await text('get_case_summary')).not.toMatch(SECRET)
    expect(JSON.stringify(await ask('server/discover'))).not.toMatch(SECRET)
    const user = /"targetUser":"([^"]+)"/.exec(await text('get_event', { id: 'ev:1' }))![1]
    const found = await text('search_events', { filter: { conditions: [{ field: 'targetUser', op: 'eq', value: user }] } })
    expect(found).toContain('"total":1')
    expect(found).toContain('ev:1')
  })

  it('are not spelt out by a pattern run on a sample', async () => {
    const { text } = await open()
    const user = /"targetUser":"([^"]+)"/.exec(await text('get_event', { id: 'ev:1' }))![1]
    const out = JSON.parse(/\n(\{.*\})\n/s.exec(await text('regex_test', { pattern: '.', sample: user }))![1]) as { matches: string[] }
    expect(out.matches.join('')).toBe(user.slice(0, out.matches.length))
  })

  it('are off only on request, and SQL comes with real names', async () => {
    const { text } = await open({ pseudonyms: false })
    expect(await text('get_event', { id: 'ev:1' })).toContain('jdupont')
  })

  it('hold back a result the gateway cannot clear, without saying what was in it', async () => {
    const { served, call } = await open()
    const shield = (served as unknown as { shield: { verify: () => never } }).shield
    shield.verify = () => {
      throw new Error('1 name(s) could not be replaced: jdupont')
    }
    vi.spyOn(process.stderr, 'write').mockReturnValue(true)
    const { result } = await call('get_event', { id: 'ev:1' })
    vi.restoreAllMocks()
    expect(result!.isError).toBe(true)
    expect(result!.content![0].text).not.toMatch(SECRET)
    expect(result!.content![0].text).toContain('held this result back')
  })
})

describe('the protocol', () => {
  it('answers a client of the current revision, request by request', async () => {
    const { ask } = await open()
    const d = (await ask('server/discover', { _meta: META })).result!
    expect(d).toMatchObject({ resultType: 'complete', capabilities: { tools: {} }, cacheScope: 'private', _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'remn' } } })
    expect(d.supportedVersions).toContain('2026-07-28')
    expect((await ask('tools/list', { _meta: META })).result).toMatchObject({ resultType: 'complete', cacheScope: 'private' })
    expect((await ask('tools/call', { _meta: META, name: 'get_case_summary' })).result).toMatchObject({ resultType: 'complete', isError: false })
    const old = { ...META, 'io.modelcontextprotocol/protocolVersion': '2031-01-01' }
    expect((await ask('tools/list', { _meta: old })).error).toMatchObject({ code: -32022, data: { requested: '2031-01-01' } })
  })

  it('answers a client that opens with initialize, in the revision it asks for when it is known', async () => {
    const { ask, server } = await open()
    expect((await ask('initialize', { protocolVersion: '2025-06-18' })).result).toMatchObject({ protocolVersion: '2025-06-18', serverInfo: { name: 'remn' } })
    expect((await ask('initialize', { protocolVersion: '1999-01-01' })).result).toMatchObject({ protocolVersion: '2025-11-25' })
    expect(await server.handle({ jsonrpc: '2.0', method: 'notifications/initialized' })).toBeNull()
    expect((await ask('ping')).result).toEqual({})
    expect((await ask('tools/list')).result).not.toHaveProperty('resultType')
    expect((await ask('resources/list')).error?.code).toBe(-32601)
  })

  it('says nothing to a request that was cancelled', async () => {
    const { server } = await open()
    const first = server.handle({ jsonrpc: '2.0', id: 'a', method: 'tools/call', params: { name: 'get_case_summary' } })
    const second = server.handle({ jsonrpc: '2.0', id: 'b', method: 'tools/call', params: { name: 'get_case_summary' } })
    await server.handle({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'b' } })
    expect(await first).toMatchObject({ id: 'a' })
    expect(await second).toBeNull()
  })

  it('reads one message per line, wherever the pipe cuts them, and answers what is not one', async () => {
    const { server } = await open()
    const bytes = Buffer.from(`{"jsonrpc":"2.0","id":"é","method":"ping"}\nnot json\n\n{"jsonrpc":"2.0","id":2,"method":"ping"}`)
    const out: string[] = []
    const busy: unknown[][] = []
    await serve(
      server,
      (async function* () {
        for (let i = 0; i < bytes.length; i += 7) yield bytes.subarray(i, i + 7)
      })(),
      (line) => void out.push(line),
      (ids) => void busy.push(ids),
    )
    const answers = out.map((l) => JSON.parse(l) as { id: unknown; error?: { code: number } })
    expect(answers.map((a) => a.id).sort()).toEqual([2, null, 'é'].sort())
    expect(answers.find((a) => a.id === null)?.error?.code).toBe(-32700)
    expect(busy).toContainEqual(['é'])
    expect(busy[busy.length - 1]).toEqual([])
  })
})

describe('a call the tools would read as another one', () => {
  const schema = params({ filter: ANY, limit: ANY }, ['filter'])
  it('is refused with what is right', () => {
    expect(misread(schema, { filter: { field: 'targetUser', op: 'eq', value: 'x' } })).toContain('"conditions"')
    expect(misread(schema, { fitler: {} })).toContain('the arguments are filter, limit')
    expect(misread(schema, { filter: { conditions: { field: 'x' } } })).toContain('list')
    expect(misread(params({ id: ANY }, ['id']), {})).toContain('"id" is needed')
  })
  it('and a right one passes', () => {
    expect(misread(schema, {})).toBeNull()
    expect(misread(schema, { filter: { conditions: [{ field: 'eventId', op: 'eq', value: 4624 }], logic: 'and', timeRange: { from: 1 } }, limit: 5 })).toBeNull()
  })
})
