import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { CASE_KV_KEYS, defaultSettings, deleteCaseData, RemnDB, setDb, type Case } from '../db/schema'
import { useStore } from '../state/store'
import { wrapEvidence } from './evidence'
import { outbound, PseudonymTransport, pseudonymsOn, regions, resetShields, rewriteJson, shieldFor, vaultReader } from './gateway'
import { composeSystem, type AiMeta } from './meta'
import type { AiTransport, ChatChunk, ChatTurnParams } from './transport'

let db: RemnDB
let kase: Case
const SECRET = /dupont|jean|acme|PAR-DC01|FILESRV01|10\.20\.30|lefebvre|pierre|atlas/i

/** A model that answers with the names it was sent, a few characters at a time. */
class Echo implements AiTransport {
  readonly kind = 'claude' as const
  readonly endpoint = 'test'
  sent: ChatTurnParams[] = []
  asked: { question: string; context: Record<string, unknown> }[] = []
  reply: (p: ChatTurnParams) => ChatChunk[] = () => []
  async chatTurn(p: ChatTurnParams, onChunk: (c: ChatChunk) => void): Promise<void> {
    this.sent.push(p)
    for (const c of this.reply(p)) onChunk(c)
    onChunk({ type: 'done', model: 'echo', stats: {} })
  }
  async queryJson(question: string, context: Record<string, unknown>) {
    this.asked.push({ question, context })
    const user = /user-[0-9a-f]+|[a-z]--user-[0-9a-f]+/.exec(question)?.[0]
    return { query: { targetUser: user, ip: /10\.\d+\.\d+\.\d+/.exec(question)?.[0] }, raw: `{"targetUser":"${user}"}`, model: 'echo' }
  }
  async listModels() {
    return []
  }
  async capabilities() {
    return []
  }
  async ping() {
    return { reachable: true }
  }
}

const ROW = {
  ref: 'ev:1',
  computer: 'PAR-DC01.corp.acme-corp.fr',
  targetUser: 'jdupont',
  userId: 'jean.dupont@acme-corp.fr',
  targetDomain: 'ACME',
  ipAddress: '10.20.30.41',
  commandLine: 'cmd /c echo line1\njdupont\t> \\\\FILESRV01\\share\\x',
  description: 'Jean Dupont',
}

function turn(extra: Partial<ChatTurnParams> = {}): ChatTurnParams {
  return {
    mode: 'analyst',
    tools: true,
    messages: [
      { role: 'user', content: 'What did jdupont do on PAR-DC01?' },
      { role: 'assistant', content: '', tool_calls: [{ id: 'c1', name: 'search_events', arguments: { filter: { user: 'jdupont' } } }] },
      { role: 'tool', tool_name: 'search_events', tool_call_id: 'c1', content: wrapEvidence('search_events', JSON.stringify({ rows: [ROW], total: 1 }), []) },
    ],
    context: {
      now: '2026-12-06T00:00:00Z',
      caseSettings: { internalDomains: ['acme-corp.fr'], vipNames: ['Pierre Lefebvre'], internalIps: ['10.20.0.0/16'] },
      memory: 'Plan:\n- [done] look at jdupont',
    },
    ...extra,
  }
}

async function run(t: PseudonymTransport, p: ChatTurnParams): Promise<{ text: string; thinking: string; calls: Record<string, unknown>[]; error?: string }> {
  const out = { text: '', thinking: '', calls: [] as Record<string, unknown>[], error: undefined as string | undefined }
  await t.chatTurn(p, (c) => {
    if (c.type === 'token') out.text += c.content
    else if (c.type === 'thinking') out.thinking += c.content
    else if (c.type === 'tool_calls') out.calls.push(...c.calls.map((x) => x.arguments))
    else if (c.type === 'error') out.error = c.error
  })
  return out
}

beforeEach(async () => {
  db = new RemnDB(`gw-${Math.random()}`)
  setDb(db)
  kase = {
    id: 1,
    name: 'ACME exfiltration',
    analyst: 'Claire Martin',
    createdAt: 1,
    updatedAt: 1,
    storage: 'browser',
    settings: { ...defaultSettings(), internalDomains: ['acme-corp.fr'], vipNames: ['Pierre Lefebvre'] },
  }
  await db.cases.add(kase)
  useStore.setState({ currentCase: kase, aiConfig: { ...useStore.getState().aiConfig, transport: 'claude', pseudonyms: 'auto', pseudonymExternal: false, pseudonymStrict: false } })
  resetShields()
})
afterEach(async () => {
  await db.delete()
  setDb(null)
})

describe('pseudonym gateway', () => {
  it('is on by default only for a model outside the organisation', () => {
    expect(pseudonymsOn({ transport: 'claude' })).toBe(true)
    for (const transport of ['browser', 'openai', 'server'] as const) {
      expect(pseudonymsOn({ transport })).toBe(false)
      expect(pseudonymsOn({ transport, pseudonyms: 'on' })).toBe(true)
    }
    expect(pseudonymsOn({ transport: 'claude', pseudonyms: 'off' })).toBe(false)
  })

  it('sends no name of the case, and gives the answer and the tool calls back in real names', async () => {
    const inner = new Echo()
    inner.reply = (p) => {
      const row = JSON.parse(/\n(\{.*\})\n/s.exec(p.messages[2].content)![1]).rows[0]
      const answer = `The account ${row.targetUser} (${row.description}) logged on to ${row.computer} from ${row.ipAddress}. [ev:1]`
      const chunks: ChatChunk[] = [{ type: 'thinking', content: `checking ${row.targetDomain}\\${row.targetUser}` }]
      for (let i = 0; i < answer.length; i += 3) chunks.push({ type: 'token', content: answer.slice(i, i + 3) })
      chunks.push({
        type: 'tool_calls',
        calls: [{ name: 'search_events', arguments: { filter: { user: row.targetUser, ip: `${String(row.ipAddress).split('.').slice(0, 3).join('.')}.0/24`, q: row.computer.split('.')[0] } } }],
      })
      return chunks
    }
    const got = await run(new PseudonymTransport(inner), turn())
    const wire = inner.sent[0]
    expect(JSON.stringify(wire)).not.toMatch(SECRET)
    // one name, one pseudonym: in the question, the earlier tool call, the result and the working memory
    const row = JSON.parse(/\n(\{.*\})\n/s.exec(wire.messages[2].content)![1]).rows[0]
    expect(row.targetUser).toMatch(/^j--user-[0-9a-f]{6}$/)
    expect(wire.messages[0].content).toBe(`What did ${row.targetUser} do on ${row.computer.split('.')[0]}?`)
    expect(wire.messages[1].tool_calls![0].arguments).toEqual({ filter: { user: row.targetUser } })
    expect(wire.context.memory).toBe(`Plan:\n- [done] look at ${row.targetUser}`)
    expect(row.ref).toBe('ev:1')
    // a name behind an escape is a name: "\njdupont" was a line break, then the account
    expect(row.commandLine).toBe(`cmd /c echo line1\n${row.targetUser}\t> \\\\${/FILE-SRV-[0-9A-F]{6}/.exec(row.commandLine)![0]}\\share\\x`)
    expect((wire.context.caseSettings as { internalDomains: string[] }).internalDomains[0]).toMatch(/^org-[0-9a-f]{6}-corp\.fr$/)
    expect(String(wire.context.pseudonyms)).toContain('pseudonyms')
    expect(got.text).toBe('The account jdupont (Jean Dupont) logged on to PAR-DC01.corp.acme-corp.fr from 10.20.30.41. [ev:1]')
    expect(got.thinking).toBe('checking ACME\\jdupont')
    expect(got.calls).toEqual([{ filter: { user: 'jdupont', ip: '10.20.30.0/24', q: 'PAR-DC01' } }])
    expect(useStore.getState().aiShield?.names).toBeGreaterThan(5)
  })

  it('tells the model how to read the pseudonyms, in the system message', () => {
    const meta = { prompts: { analyst: 'You are.' }, schemaDoc: '' } as unknown as AiMeta
    const system = composeSystem('analyst', { pseudonyms: 'user-… is an account', memory: 'Plan' }, meta)
    expect(system).toContain('Pseudonyms: user-… is an account')
    expect(system.indexOf('Pseudonyms:')).toBeLessThan(system.indexOf('Working memory'))
  })

  it('rewrites a result that was cut in the middle of a string', async () => {
    const inner = new Echo()
    const whole = JSON.stringify({ rows: [ROW, { ...ROW, ref: 'ev:2', commandLine: 'type C:\\Users\\jdupont\\notes.txt\njdupont again and PAR-DC01 once more' }] })
    for (const cut of [whole.length - 3, whole.lastIndexOf('njdupont again') + 4, whole.lastIndexOf('\\\\Users') + 1, whole.lastIndexOf('PAR-DC01 once') + 20]) {
      const content = wrapEvidence('search_events', `${whole.slice(0, cut)}…[truncated ${whole.length - cut} chars]`, [])
      const p = turn()
      p.messages[2] = { ...p.messages[2], content }
      await run(new PseudonymTransport(inner), p)
      const sent = inner.sent.at(-1)!.messages[2].content
      expect(sent, String(cut)).not.toMatch(SECRET)
      expect(sent).toMatch(/…\[truncated \d+ chars\]\n<\/evidence>$/)
    }
  })

  it('keeps a case its key and its map in this browser only, and gives a name the same pseudonym in a later session', async () => {
    const inner = new Echo()
    await run(new PseudonymTransport(inner), turn())
    const first = inner.sent[0].messages[0].content
    const vault = (await db.kv.get('ai-vault-1'))?.value as { key: number[]; entries: { original: string }[] }
    expect(vault.key).toHaveLength(32)
    expect(vault.entries.some((e) => e.original === 'dupont')).toBe(true)
    // not among the keys a case bundle carries
    expect(CASE_KV_KEYS(1)).not.toContain('ai-vault-1')
    resetShields()
    // a later session that is only asked a question, with no tool result to learn the names from
    await run(new PseudonymTransport(inner), { ...turn(), messages: [turn().messages[0]], context: {} })
    expect(inner.sent[1].messages[0].content).toBe(first)
    // another case has another key
    const other = { ...kase, id: 2 }
    await db.cases.add(other)
    useStore.setState({ currentCase: other })
    await run(new PseudonymTransport(inner), turn())
    expect(inner.sent[2].messages[0].content).not.toBe(first)
    expect(inner.sent[2].messages[0].content).not.toMatch(SECRET)
    await deleteCaseData(db, 1)
    expect(await db.kv.get('ai-vault-1')).toBeUndefined()
  })

  it('replaces the words the analyst listed, wherever they are written', async () => {
    const shield = await shieldFor(kase)
    await shield.setTerms(['Projet Atlas', 'Atlas'])
    const inner = new Echo()
    await run(new PseudonymTransport(inner), { ...turn(), messages: [{ role: 'user', content: 'Find the files of Projet Atlas, also atlas_export.zip and ATLASv2' }] })
    expect(inner.sent[0].messages[0].content).toMatch(/^Find the files of Term-[0-9a-f]{6}, also term-[0-9a-f]{6}_export\.zip and TERM-[0-9A-F]{6}--v2$/)
    resetShields()
    expect((await shieldFor(kase)).terms).toEqual(['Projet Atlas', 'Atlas'])
  })

  it('replaces internet indicators too when asked', async () => {
    const inner = new Echo()
    const p = turn()
    p.messages.push({
      role: 'tool',
      tool_name: 'search_mails',
      content: wrapEvidence('search_mails', JSON.stringify({ rows: [{ ref: 'mail:1', fromDomain: 'evil-invoices.com', originIp: '185.220.101.4' }] }), []),
    })
    await run(new PseudonymTransport(inner), p)
    expect(inner.sent[0].messages[3].content).toContain('evil-invoices.com')
    expect(inner.sent[0].messages[3].content).toContain('185.220.101.4')
    useStore.setState({ aiConfig: { ...useStore.getState().aiConfig, pseudonymExternal: true } })
    await run(new PseudonymTransport(inner), p)
    expect(inner.sent[1].messages[3].content).not.toMatch(/evil-invoices|185\.220/)
    expect(inner.sent[1].messages[3].content).toMatch(/198\.1[89]\.\d+\.\d+/)
    expect(String(inner.sent[1].context.pseudonyms)).toContain('198.18.0.0/15')
  })

  it('reads what is about to leave a second time, replaces a name the first reading missed, and sends nothing it cannot replace', async () => {
    const shield = await shieldFor(kase)
    const p = turn()
    outbound(shield, p)
    // the first reading fails on one text
    const text = shield.a.text.bind(shield.a)
    shield.a.text = (s: string, ...rest: []) => (s.startsWith('What did') ? s : text(s, ...rest))
    shield.a.version++
    const wire = outbound(shield, p)
    expect(wire.messages[0].content).not.toMatch(SECRET)
    expect(shield.stats.caught).toBe(2)
    // and when the second reading cannot replace either, the turn stays here
    const leftovers = shield.a.leftovers.bind(shield.a)
    shield.a.leftovers = (s: string) => ({ ...leftovers(s), plain: ['jdupont'], text: s })
    const inner = new Echo()
    const got = await run(new PseudonymTransport(inner), p)
    expect(inner.sent).toHaveLength(0)
    expect(got.error).toMatch(/nothing was sent/)
  })

  it('rewrites a question put to "ask" and reads the filter back', async () => {
    const inner = new Echo()
    await run(new PseudonymTransport(inner), turn())
    const res = await new PseudonymTransport(inner).queryJson('logons of jdupont from 10.20.30.41', { now: 'x', facets: { targetUser: ['jdupont', 'Administrator'] } })
    expect(JSON.stringify(inner.asked[0])).not.toMatch(SECRET)
    expect((inner.asked[0].context.facets as { targetUser: string[] }).targetUser[1]).toBe('Administrator')
    expect(res.query).toEqual({ targetUser: 'jdupont', ip: '10.20.30.41' })
    expect(res.raw).toBe('{"targetUser":"jdupont"}')
  })

  it('reads back a pseudonym the model wrote with another hyphen or escaped, and lists what it made up', async () => {
    const inner = new Echo()
    inner.reply = (p) => {
      const row = JSON.parse(/\n(\{.*\})\n/s.exec(p.messages[2].content)![1]).rows[0]
      const user = String(row.targetUser)
      const odd = user.replace(/-/g, '‑')
      const escaped = user.replace(/-/g, '\\-')
      return [{ type: 'token', content: `**${odd}** and ${escaped} worked with user-0000aa and host-12ab.` }]
    }
    const got = await run(new PseudonymTransport(inner), turn())
    expect(got.text).toBe('**jdupont** and jdupont worked with user-0000aa and host-12ab.')
    // what no map knows is listed with the turn; a token cut short is not taken for one
    expect(useStore.getState().aiShield?.unread).toEqual(['user-0000aa'])
    const shield = await shieldFor(kase)
    expect(shield.log).toHaveLength(1)
    expect(shield.log[0]).toMatchObject({ messages: 3, caught: 0, unread: ['user-0000aa'] })
    expect(shield.lastSent[0].real).toBe('What did jdupont do on PAR-DC01?')
    expect(shield.lastSent[0].sent).not.toMatch(SECRET)
    // the figures of the turn stay with the case; its texts do not
    await shield.save()
    const stored = JSON.stringify((await db.kv.get('ai-vault-1'))!.value)
    expect(stored).toContain('"unread":["user-0000aa"]')
    expect(stored).not.toContain('What did')
  })

  it('leaves in clear a word the analyst says is no name, and hides it again when taken off the list', async () => {
    const shield = await shieldFor(kase)
    const text = 'Corp network of acme-corp.fr; the account jdupont is in Paris.'
    shield.learn(text)
    for (const account of ['jdupont', 'paris']) shield.a.learnField('targetuser', account)
    shield.a.finish()
    expect(shield.out(text)).not.toMatch(/paris|jdupont|acme/i)
    await shield.setKeep(['Paris'])
    const kept = shield.out(text)
    expect(kept).toContain('is in Paris.')
    expect(kept).not.toMatch(/jdupont|acme/i)
    // a later session keeps the list
    resetShields()
    const again = await shieldFor(kase)
    expect(again.keep).toEqual(['paris'])
    again.a.learnField('targetuser', 'paris')
    again.a.finish()
    expect(again.out(text)).toBe(kept)
    await again.setKeep([])
    again.a.learnField('targetuser', 'paris')
    again.a.finish()
    expect(again.out(text)).not.toMatch(/paris/i)
  })

  it('reads only names back in a text written outside a turn', async () => {
    expect(await vaultReader(1)).toBeNull()
    const shield = await shieldFor(kase)
    const sent = outbound(shield, turn())
    await shield.save(true)
    const row = JSON.parse(/\n(\{.*\})\n/s.exec(sent.messages[2].content)![1]).rows[0]
    const reader = (await vaultReader(1))!
    expect(reader.names.text(`${row.targetUser} on ${String(row.computer).split('.')[0]}`)).toBe('jdupont on PAR-DC01')
    // an address written as one may be a real one: it is left as it is, and known as a pseudonym of this case
    expect(reader.names.text(`from ${row.ipAddress} and 10.20.30.41`)).toBe(`from ${row.ipAddress} and 10.20.30.41`)
    expect(reader.numbers.get(row.ipAddress)).toBe('10.20.30.41')
    expect(reader.numbers.has('10.20.30.41')).toBe(false)
  })

  it('reads JSON string by string and the rest as text', () => {
    expect(regions('{"a":1}')).toEqual([{ text: '{"a":1}', json: true }])
    expect(regions('ask <evidence tool="x">\n{"a":1}\n</evidence> then ```json\n[1]``` end').map((r) => r.json)).toEqual([false, true, false, true, false])
    expect(regions('plain "C:\\temp\\new" text')).toEqual([{ text: 'plain "C:\\temp\\new" text', json: false }])
    const up = (s: string) => s.toUpperCase()
    expect(rewriteJson('{"k":"a\\nb","n":1,"u":"\\u00e9"}', up)).toBe('{"K":"A\\nB","N":1,"U":"É"}')
    expect(rewriteJson('{"k":"abc\\nde', up)).toBe('{"K":"ABC\\nDE')
    expect(rewriteJson('{"k":"abc\\', up)).toBe('{"K":"ABC')
  })
})
