import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import './environment'
import { resetShields, shieldFor } from '../ai/gateway'
import { defaultSettings, getDb, RemnDB, setDb, type Case } from '../db/schema'
import { readSettings, gather } from './analyze'
import { openCase, saveState, writeBundle } from './session'
import { loadVault, reveal, saveVault } from './vault'

const kase: Case = { id: 4, name: 'Lab', storage: 'browser', createdAt: 5, updatedAt: 5, settings: { ...defaultSettings(), internalDomains: ['acme-corp.fr'] } }
let dir: string

const fresh = () => setDb(new RemnDB(`session-${Math.random()}`))
beforeEach(async () => {
  dir = mkdtempSync(path.join(tmpdir(), 'remn-test-'))
  fresh()
  resetShields()
  const db = getDb()
  await db.cases.add(kase)
  await db.evidence.add({ caseId: 4, name: 'a.evtx', kind: 'evtx', count: 4500, status: 'done', size: 1, addedAt: 1 } as never)
  await db.events.bulkAdd(Array.from({ length: 4500 }, (_, i) => ({ caseId: 4, evidenceId: 1, ts: i, eventId: 4624, targetUser: `u${i}` })) as never)
  await db.kv.put({ key: 'case-notes-x', value: { list: [1, 2] } })
})
afterEach(() => rmSync(dir, { recursive: true, force: true }))

describe('a case kept in a folder', () => {
  it('comes back record for record, from the folder or the one above it', async () => {
    const before = await Promise.all(getDb().tables.map((t) => t.toArray()))
    await saveState(kase, path.join(dir, 'case'))
    if (process.platform !== 'win32') expect(statSync(path.join(dir, 'case', 'state.ndjson')).mode & 0o077).toBe(0)
    fresh()
    const { kase: back, vault } = await openCase(dir)
    expect(back).toMatchObject({ id: 4, name: 'Lab' })
    expect(vault).toBe(path.join(dir, 'case', 'pseudonyms.json'))
    expect(await Promise.all(getDb().tables.map((t) => t.toArray()))).toEqual(before)
  })

  it('is refused when it was cut short', async () => {
    await saveState(kase, dir)
    const file = path.join(dir, 'state.ndjson')
    const lines = readFileSync(file, 'utf-8').split('\n')
    writeFileSync(file, lines.filter((_, i) => i !== 50).join('\n'))
    fresh()
    await expect(openCase(dir)).rejects.toThrow('cut short')
    writeFileSync(file, '{"format":"other"}\n')
    fresh()
    await expect(openCase(dir)).rejects.toThrow('not a case folder')
  })

  it('is refused when there is none', async () => {
    await expect(openCase(dir)).rejects.toThrow('holds no case')
    await expect(openCase(path.join(dir, 'x'))).rejects.toThrow('does not exist')
  })
})

describe('the file of pseudonyms', () => {
  it('keeps each name its pseudonym from one run to the next, and reads a text back', async () => {
    const file = path.join(dir, 'p.json')
    const sent = (await shieldFor(kase)).out('jean.dupont@acme-corp.fr signed in')
    expect(sent).not.toContain('dupont')
    await (await shieldFor(kase)).save()
    await saveVault(kase, file)
    expect(await reveal(file, `Summary: ${sent}.`)).toBe('Summary: jean.dupont@acme-corp.fr signed in.')
    fresh()
    resetShields()
    await loadVault(kase, file)
    expect((await shieldFor(kase)).out('jean.dupont@acme-corp.fr signed in')).toBe(sent)
    await expect(loadVault({ ...kase, createdAt: 6 }, file)).rejects.toThrow('another case')
  })
})

describe('what analyze is given', () => {
  it('refuses a setting that does not exist or is of another kind', () => {
    const file = path.join(dir, 's.json')
    const read = (v: unknown) => {
      writeFileSync(file, JSON.stringify(v))
      return readSettings(file)
    }
    expect(read({ internalDomains: ['a.example'] })).toEqual({ internalDomains: ['a.example'] })
    expect(() => read({ internal_domains: [] })).toThrow('no case setting is called')
    expect(() => read({ internalDomains: 'a.example' })).toThrow('must be a list')
    expect(() => read([])).toThrow('one JSON object')
  })

  it('reads a folder as a dropped one, with the paths in it', async () => {
    writeFileSync(path.join(dir, 'b.evtx'), 'x')
    const [inFolder] = await gather([dir])
    expect(inFolder.webkitRelativePath).toBe(`${path.basename(dir)}/b.evtx`)
    const [alone] = await gather([path.join(dir, 'b.evtx')])
    expect(alone.webkitRelativePath ?? '').toBe('')
    expect(await alone.text()).toBe('x')
  })

  it('writes a bundle whole, or leaves none', async () => {
    await writeBundle(kase, path.join(dir, 'c.remn.ndjson'))
    expect(readFileSync(path.join(dir, 'c.remn.ndjson'), 'utf-8').split('\n').length).toBeGreaterThan(4500)
    await expect(writeBundle(kase, path.join(dir, 'none', 'c.ndjson'))).rejects.toThrow()
  })
})
