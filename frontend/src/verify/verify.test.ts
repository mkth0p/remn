// @vitest-environment node
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case, type Finding } from '../db/schema'

vi.mock('../api/client', () => ({ apiPost: vi.fn(), apiGet: vi.fn(), API_HEADERS: {} }))
import { buildPayload, buildSignedReport } from '../data/verifiable/build'
import { readFile, writeFile, type Payload } from '../data/verifiable/format'
import { createSigningKey, forgetSigningKey, importSigningKey, loadSigningKey, type SigningKey } from '../data/verifiable/key'
import { derToRaw, fingerprintOf, rawToDer, sameFingerprint, sign, spaced, verify } from '../data/verifiable/signature'
import { writeCaseBundle } from '../data/caseBundle'
import { bytesSource, readEvtx } from '../parsers/evtx/readEvtx'
import { EvtxDecoder } from '../parsers/evtx/decoder'
import { checkClaims, openReport } from './check'
import { checkFile, compareMessage, csvRows, headersOf, readMessages, readText, sha256Of, timesIn, zipMembers } from './evidence'
import { byHand } from './words'

const LOG = readFileSync(path.join(__dirname, '../../../tests/fixtures/evtx/lab-Defender.evtx'))
const decoder = () => EvtxDecoder.load(readFileSync(path.join(__dirname, '../parsers/evtx/evtx.wasm')))
const file = (bytes: BlobPart, name: string) => new File([bytes], name)
const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings: { ...defaultSettings(), adminAccounts: ['a-secret-admin'] } }
const EML =
  'From: Accounts <billing@supplier.example>\r\nTo: ann.lee@client.example\r\nSubject: =?utf-8?q?R=C3=A9f=C3=A9rence?=\r\n =?utf-8?q?_12?=\r\nDate: Mon, 01 Sep 2025 09:00:00 +0200\r\nMessage-ID: <1@supplier.example>\r\n\r\nPay today.\r\n'

let db: RemnDB
let key: SigningKey
let hit: Record<string, unknown>
beforeEach(async () => {
  db = new RemnDB(`verify-${Math.random()}`)
  setDb(db)
  await db.cases.add(kase)
  const sha = await sha256Of(new Blob([LOG]))
  await db.evidence.bulkAdd([
    { caseId: 1, name: 'Defender.evtx', kind: 'evtx', format: 'evtx', count: 1, status: 'done', integrity: 'verified', size: LOG.length, addedAt: 1, sha256Client: sha },
    { caseId: 1, name: 'mail.eml', kind: 'mail', format: 'eml', count: 1, status: 'done', integrity: 'verified', size: EML.length, addedAt: 1, sha256Client: await sha256Of(new Blob([EML])) },
  ] as never)
  const rows = []
  for await (const r of readEvtx(bytesSource(new Uint8Array(LOG)), await decoder(), { sourceFile: 'Defender.evtx' })) rows.push(r)
  hit = rows.find((r) => r.eventId === 1116)! as never
  expect(hit).toBeTruthy()
  await db.events.bulkAdd(rows.slice(0, 40).map((r) => ({ ...r, caseId: 1, evidenceId: 1 })) as never)
  if (!(await db.events.toArray()).some((r) => r.recordId === hit.recordId)) await db.events.add({ ...hit, caseId: 1, evidenceId: 1 } as never)
  hit = (await db.events.toArray()).find((r) => r.recordId === hit.recordId) as never
  await db.mails.add({
    caseId: 1,
    evidenceId: 2,
    sourceIndex: 0,
    subject: 'Référence 12',
    date: Date.UTC(2025, 8, 1, 7),
    fromName: 'Accounts',
    fromAddr: 'billing@supplier.example',
    to: [{ name: '', addr: 'ann.lee@client.example', domain: 'client.example' }],
    cc: [],
    messageId: '<1@supplier.example>',
    flags: ['urgent'],
    risk: 60,
    attachments: [],
  } as never)
  await db.mailBodies.add({ mailId: 1, caseId: 1, bodyText: 'Pay today.', bodyHtml: null, headersText: null, visibleText: null })
  const finding = (f: Partial<Finding>) => ({ caseId: 1, severity: 'high', count: 1, attack: [], tags: [], entities: {}, createdAt: 1, status: 'escalated', ...f })
  await db.customRules.bulkAdd([
    { caseId: 1, ruleId: 'own-detected', enabled: true, updatedAt: 1, yaml: 'id: own-detected\ntitle: Threat found\nseverity: high\nsource: events\nwhere:\n  eventId: 1116\nentities: [computer]\n' },
    {
      caseId: 1,
      ruleId: 'own-pay',
      enabled: true,
      updatedAt: 1,
      yaml: 'id: own-pay\ntitle: Asks for a payment\nseverity: high\nsource: mails\nwhere:\n  bodyText|contains: pay today\nentities: [fromAddr]\n',
    },
  ])
  await db.findings.bulkAdd([
    finding({
      ruleId: 'own-detected',
      key: 'k1',
      title: 'Threat found',
      source: 'events',
      ts: hit.ts as number,
      refs: [hit.id as number],
      entities: { computer: String(hit.computer) },
      notes: `Seen on ${String(hit.computer)} from 192.0.2.77`,
      notesBy: 'analyst',
    }),
    finding({ ruleId: 'own-pay', key: 'k2', title: 'Asks for a payment', source: 'mails', ts: Date.UTC(2025, 8, 1, 7), refs: [1], entities: { fromAddr: 'billing@supplier.example' } }),
  ] as never)
  key = await createSigningKey('A. Analyst')
})
afterEach(async () => {
  await db.delete()
})

const build = (bodies = false) => buildSignedReport(kase, key, 'void 0</script><b>', { bodies })
/** the payload changed and signed again, as someone with a key of their own can */
async function forge(p: Payload, change: (p: Payload) => void): Promise<Payload> {
  const copy = structuredClone(p)
  change(copy)
  return copy
}
const claim = (p: Payload, title: string) => p.claims.find((c) => 'title' in c && c.title === title)!

describe('the signature', () => {
  it('holds for the file as written, and names the key that signed it', async () => {
    const { html, payload } = await build()
    const o = await openReport(html)
    expect(o.payload).toEqual(JSON.parse(JSON.stringify(payload)))
    expect(o.fingerprint).toBe(key.fingerprint)
    expect(o.payload!.signer).toEqual({ name: 'A. Analyst', keyFingerprint: key.fingerprint })
    // nothing in the file gives the key away, and the page's script ends where it should
    expect(html).not.toMatch(/PRIVATE KEY|"d":/)
    expect(html.match(/<\/script>/g)).toHaveLength(4)
  })

  it('fails when one character of the content, the signature or the key changes, and nothing is then shown', async () => {
    const { html } = await build()
    const env = await readFile(html)
    const at = env.payload.length >> 1
    const other = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
    const otherKey = new Uint8Array(await crypto.subtle.exportKey('spki', other.publicKey))
    for (const change of [{ payload: env.payload.with(at, env.payload[at] ^ 1) }, { signature: env.signature.with(20, env.signature[20] ^ 1) }, { publicKey: otherKey }]) {
      const o = await openReport(await writeFile({ ...env, ...change } as typeof env, 'void 0', 'x', 'en'))
      expect(o.payload).toBeNull()
    }
  })

  it('refuses a file that holds two contents, and one that is no report', async () => {
    const { html } = await build()
    const part = /<script type="application\/octet-stream" id="remn-payload">[^<]*<\/script>/.exec(html)![0]
    await expect(openReport(html.replace(part, part + part))).rejects.toThrow(/2 parts/)
    await expect(openReport('<html></html>')).rejects.toThrow(/not a signed report/)
  })

  it('keeps DER and the two numbers equal, whatever their leading bytes', () => {
    for (const first of [0, 1, 0x7f, 0x80, 0xff])
      for (const second of [0, 0x80]) {
        const raw = new Uint8Array(64).fill(9)
        raw[0] = first
        raw[32] = second
        expect(derToRaw(rawToDer(raw))).toEqual(raw)
      }
    expect(derToRaw(new Uint8Array([0x30, 3, 2, 1, 1]))).toBeNull()
    expect(derToRaw(new Uint8Array())).toBeNull()
  })

  it('compares fingerprints as people copy them', () => {
    const hex = 'ab'.repeat(32)
    expect(sameFingerprint(spaced(hex).toUpperCase(), hex)).toBe(true)
    expect(sameFingerprint(`SHA256: ${hex.match(/../g)!.join(':')}`, hex)).toBe(true)
    expect(sameFingerprint(hex.slice(0, 60), hex)).toBe(false)
    expect(sameFingerprint(`${hex.slice(0, 63)}0`, hex)).toBe(false)
  })

  const has = (cmd: string) => {
    try {
      execFileSync(cmd, [cmd === 'openssl' ? 'version' : '--version'], { stdio: 'ignore' })
      return true
    } catch {
      return false
    }
  }
  it.skipIf(process.platform === 'win32' || !has('openssl') || !has('python3'))('is checked by openssl with the commands the page prints, and takes a key openssl made', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'remn-verify-'))
    const run = (script: string) => execFileSync('sh', ['-c', script], { cwd: dir, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'] })
    run('openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key8.pem')
    key = await importSigningKey(readFileSync(path.join(dir, 'key8.pem'), 'utf-8'), 'B')
    writeFileSync(path.join(dir, 'r.html'), (await build()).html)
    const out = run(byHand('r.html'))
    expect(out).toContain('Verified OK')
    expect(out).toContain(key.fingerprint)
    expect(JSON.parse(readFileSync(path.join(dir, 'payload.json'), 'utf-8')).case.name).toBe('Lab')
    writeFileSync(path.join(dir, 'payload.json'), readFileSync(path.join(dir, 'payload.json'), 'utf-8').replace('Lab', 'Bal'))
    expect(() => run('openssl dgst -sha256 -verify key.pem -signature signature.der payload.json')).toThrow()
  })
})

describe('the signing key', () => {
  it('cannot be read back, stays out of the case bundle, and is gone once deleted', async () => {
    const kept = (await loadSigningKey())!
    await expect(crypto.subtle.exportKey('pkcs8', kept.privateKey)).rejects.toThrow()
    const bytes = new TextEncoder().encode('x')
    expect(await verify(kept.publicKey, await sign(kept.privateKey, bytes), bytes)).toBe(true)
    let bundle = ''
    await writeCaseBundle(kase, { write: async (t: string) => void (bundle += t) })
    expect(bundle).not.toContain('signing-key')
    expect(bundle).not.toContain(kept.fingerprint)
    await forgetSigningKey()
    expect(await loadSigningKey()).toBeNull()
  })

  it('says what is wrong with a key file it cannot use', async () => {
    await expect(importSigningKey('-----BEGIN ENCRYPTED PRIVATE KEY-----', 'x')).rejects.toThrow(/passphrase/)
    await expect(importSigningKey('-----BEGIN EC PRIVATE KEY-----', 'x')).rejects.toThrow(/convert/)
    await expect(importSigningKey('hello', 'x')).rejects.toThrow(/no private key/)
    await expect(importSigningKey('-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----', 'x')).rejects.toThrow(/P-256/)
    expect((await loadSigningKey())!.fingerprint).toBe(await fingerprintOf(key.publicKey))
  })
})

describe('the claims', () => {
  it('agree with the records quoted, name what they do not hold, and keep judgements apart', async () => {
    const p = await buildPayload(kase, key, { bodies: true })
    const r = checkClaims(p)
    expect(r.get(claim(p, 'Threat found').id)!.verdict).toBe('holds')
    expect(r.get(claim(p, 'Asks for a payment').id)!.verdict).toBe('holds')
    const note = p.claims.find((c) => c.kind === 'text')!
    expect(r.get(note.id)).toMatchObject({ verdict: 'absent', why: [{ kind: 'text-absent', values: ['192.0.2.77'] }] })
    const judged = p.claims.filter((c) => c.kind === 'judgement')
    expect(judged.length).toBeGreaterThan(1)
    expect(judged.every((c) => r.get(c.id)!.verdict === 'judgement')).toBe(true)
  })

  it('leave message bodies out unless asked, and say the rule was then not checked against them', async () => {
    const p = await buildPayload(kase, key, { bodies: false })
    expect(JSON.stringify(p.records)).not.toContain('Pay today')
    expect(checkClaims(p).get(claim(p, 'Asks for a payment').id)).toMatchObject({ verdict: 'partly', why: [{ kind: 'withheld', fields: ['bodyText'] }] })
    // nor the case settings no rule of the report reads
    expect(JSON.stringify(p)).not.toContain('a-secret-admin')
  })

  it('are contradicted by a record changed under them, and not borne out by one that is gone', async () => {
    const p = await buildPayload(kase, key, { bodies: false })
    const id = claim(p, 'Threat found').id
    const n = claim(p, 'Threat found').refs[0]
    const verdict = async (change: (p: Payload) => void) => checkClaims(await forge(p, change)).get(id)!
    expect((await verdict((x) => (x.records[n - 1].fields.eventId = 1117))).verdict).toBe('contradicted')
    expect((await verdict((x) => (x.records[n - 1].fields.computer = 'OTHER'))).verdict).toBe('contradicted')
    expect((await verdict((x) => (x.records[n - 1].fields.ts = 5))).verdict).toBe('contradicted')
    await db.events.delete(hit.id as number)
    const after = await buildPayload(kase, key, { bodies: false })
    expect(checkClaims(after).get(claim(after, 'Threat found').id)).toMatchObject({ verdict: 'absent', quoted: 0 })
  })
})

describe('the evidence', () => {
  const recordOf = (p: Payload) => claim(p, 'Threat found').refs[0]

  it('holds the record field for field, and shows each field changed before signing', async () => {
    const p = await buildPayload(kase, key, { bodies: false })
    const n = recordOf(p)
    const good = await checkFile(file(LOG, 'copy.evtx'), p, decoder)
    expect(good.is).toBe('Defender.evtx')
    expect(good.records.get(n)).toEqual({ state: 'same' })
    // a signer who alters a record signs it well: only the evidence says so
    const bad = await checkFile(file(LOG, 'copy.evtx'), await forge(p, (x) => (x.records[n - 1].fields.computer = 'DC-01')), decoder)
    expect(bad.records.get(n)).toMatchObject({ state: 'differs', differences: [['computer', 'DC-01', hit.computer]] })
    const made = await checkFile(file(LOG, 'copy.evtx'), await forge(p, (x) => (x.records[n - 1].fields.recordId = 999_999)), decoder)
    expect(made.records.get(n)).toEqual({ state: 'missing' })
  })

  it('is recognised by its SHA-256 alone', async () => {
    const p = await buildPayload(kase, key, { bodies: false })
    const changed = Uint8Array.from(LOG)
    changed[changed.length - 1] ^= 1
    expect(await checkFile(file(changed, 'Defender.evtx'), p, decoder)).toMatchObject({ is: null })
    expect((await checkFile(file(changed, 'Defender.evtx'), p, decoder)).records.size).toBe(0)
  })

  it('compares a message by its headers, and says what it did not compare', async () => {
    const p = await buildPayload(kase, key, { bodies: false })
    const n = claim(p, 'Asks for a payment').refs[0]
    expect((await checkFile(file(EML, 'm.eml'), p, decoder)).records.get(n)).toMatchObject({ state: 'same' })
    const bad = await forge(p, (x) => (x.records[n - 1].fields.subject = 'Other'))
    expect((await checkFile(file(EML, 'm.eml'), bad, decoder)).records.get(n)).toMatchObject({ state: 'differs', differences: [['subject', 'Other', 'Référence 12']] })
    expect(compareMessage({ ...p.records[n - 1].fields, flags: ['urgent'] }, headersOf(EML))).toMatchObject({ state: 'found', uncompared: ['flags'] })
    const box = `From a b\n${EML.replace('<1@', '<0@')}\nFrom a b\n${EML}`
    expect(readMessages(box, [{ n: 1, rec: p.records[n - 1] }]).get(1)!.state).toBe('same')
  })

  it.skipIf(process.platform === 'win32')('is found inside a .zip, whose file must be the one that was read', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'remn-zip-'))
    writeFileSync(path.join(dir, 'Defender.evtx'), LOG)
    execFileSync('python3', ['-c', 'import zipfile\nz=zipfile.ZipFile("e.zip","w",zipfile.ZIP_DEFLATED)\nz.write("Defender.evtx","C/logs/Defender.evtx")\nz.writestr("n.txt","x")\nz.close()'], {
      cwd: dir,
    })
    const zip = readFileSync(path.join(dir, 'e.zip'))
    expect((await zipMembers(new Blob([zip]))).map((m) => m.name)).toEqual(['C/logs/Defender.evtx', 'n.txt'])
    const inner = await sha256Of(new Blob([LOG]))
    const outer = await sha256Of(new Blob([zip]))
    const p = await forge(await buildPayload(kase, key, { bodies: false }), (x) => {
      x.evidence[0] = { ...x.evidence[0], name: 'e.zip', sha256: outer }
      x.files[x.records[recordOf(x) - 1].file] = { name: 'e.zip', sha256: outer, member: 'C/logs/Defender.evtx', memberSha256: inner }
    })
    const n = recordOf(p)
    expect((await checkFile(file(zip, 'e.zip'), p, decoder)).records.get(n)).toEqual({ state: 'same' })
    // the file taken out by hand is recognised too
    expect(await checkFile(file(LOG, 'x'), p, decoder)).toMatchObject({ is: 'e.zip › C/logs/Defender.evtx' })
    const other = await forge(p, (x) => (x.files[x.records[n - 1].file].memberSha256 = 'ab'.repeat(32)))
    expect(await checkFile(file(zip, 'e.zip'), other, decoder)).toMatchObject({ unread: { why: 'member-hash' } })
  })

  const cloud = (fields: Record<string, unknown>) => ({ n: 1, rec: { source: 'events' as const, file: 0, at: { kind: 'cloud' as const, what: 'ual', id: 'AA-1' }, fields } })
  it('is searched for the record of an export, as JSON, lines of JSON and CSV', () => {
    const record = { Id: 'aa-1', CreationTime: '2025-09-01T09:00:00', Operation: 'New-InboxRule', ClientIP: '203.0.113.9', UserId: 'Ann@client.example' }
    const quoted = { ts: Date.UTC(2025, 8, 1, 9), ipAddress: '203.0.113.9', operation: 'New-InboxRule', user: 'ann@client.example', data: record }
    const other = { ...record, Id: 'bb-2', ClientIP: '198.51.100.1' }
    const csv = `CreationDate,AuditData\r\n2025-09-01,"${JSON.stringify(other).replace(/"/g, '""')}"\r\n2025-09-01,"${JSON.stringify(record).replace(/"/g, '""')}"\r\n`
    for (const text of [JSON.stringify([other, record]), JSON.stringify({ value: [record] }, null, 2), `${JSON.stringify(other)}\n${JSON.stringify(record)}\n`, csv]) {
      expect(readText(text, [cloud(quoted)]).get(1)).toMatchObject({ state: 'same', absent: [] })
      expect(readText(text, [cloud({ ...quoted, ipAddress: '203.0.113.10' })]).get(1)).toMatchObject({ state: 'found', absent: ['ipAddress'] })
      expect(readText(text, [cloud({ ...quoted, ts: quoted.ts + 3_600_000 })]).get(1)).toMatchObject({ state: 'differs', absent: ['ts'] })
      expect(readText(text.replaceAll('aa-1', 'cc-3'), [cloud(quoted)]).get(1)).toEqual({ state: 'missing' })
    }
    expect(csvRows('a;b\n"x;""y""";2')).toEqual([
      ['a', 'b'],
      ['x;"y"', '2'],
    ])
  })

  it('is searched for the line of an access log', () => {
    const line = '203.0.113.9 - - [01/Sep/2025:11:00:00 +0200] "GET /up/logo.aspx?cmd=whoami HTTP/1.1" 200 12'
    const rec = {
      source: 'events' as const,
      file: 0,
      at: { kind: 'row' as const, n: 2 },
      fields: { ts: Date.UTC(2025, 8, 1, 9), ipAddress: '203.0.113.9', path: '/up/logo.aspx', data: { request: 'GET /up/logo.aspx?cmd=whoami HTTP/1.1' } },
    }
    expect(readText(`${line.replace('whoami', 'dir')}\n${line}\n`, [{ n: 1, rec }]).get(1)!.state).toBe('same')
    expect(timesIn(line)).toEqual([Date.UTC(2025, 8, 1, 9)])
  })
})
