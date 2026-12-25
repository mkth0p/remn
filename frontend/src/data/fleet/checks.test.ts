import 'fake-indexeddb/auto'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { RemnDB, setDb } from '../../db/schema'
import { addCustomChecks, bundledChecks, loadChecks, parseChecks, removeCustomCheck } from './checks'

const CHECK = `
id: example-flaw
title: Example flaw
released: 2026-12-08
exposure:
  role: { en: Example role, fr: Rôle exemple }
  present:
    - { id: svc, title: Example service, where: { artifactType: service, serviceName: Example } }
  absent_when_read: service
fix:
  updates:
    - { kb: KB5000001, builds: [20348] }
traces:
  - { id: t1, title: Example trace, severity: strong, needs: temp-files, where: { artifactType: file, message|contains: bad.txt } }
`

describe('the checks REMN ships', () => {
  it('are all valid, in English and in French', () => {
    const { checks, errors } = bundledChecks()
    expect(errors).toEqual([])
    expect(checks.length).toBeGreaterThanOrEqual(3)
    for (const c of checks) {
      const texts = [
        c.role,
        c.note,
        c.ifCompromised,
        ...c.present.map((t) => t.title),
        ...c.traces.flatMap((t) => [t.title, t.explain]),
        ...c.blind.flatMap((b) => [b.title, b.effect]),
        ...c.updates.map((u) => u.confirm),
      ]
      for (const t of texts) if (t != null) expect(typeof t === 'object' && !!t.en && !!t.fr, `${c.id}: ${JSON.stringify(t)}`).toBe(true)
      // a list of updates goes stale, so a check says until when its own holds
      expect(c.knownUntil, c.id).toBeGreaterThan(c.released)
    }
  })
})

describe('a check from a text', () => {
  it('is read whole', () => {
    const { checks, errors } = parseChecks(CHECK)
    expect(errors).toEqual([])
    expect(checks[0]).toMatchObject({ id: 'example-flaw', released: Date.UTC(2026, 11, 8), restart: true, absentWhenRead: 'service', updates: [{ kb: ['KB5000001'], builds: [20348] }] })
    expect(checks[0].traces[0].needs).toEqual(['temp-files'])
  })

  it.each([
    ['a condition that matches every row', CHECK.replace('where: { artifactType: service, serviceName: Example }', 'where: {}'), /where is missing/],
    ['a trace that does not say what it reads', CHECK.replace('needs: temp-files, ', ''), /needs must name/],
    ['a kind of evidence that does not exist', CHECK.replace('needs: temp-files', 'needs: tempfiles'), /names "tempfiles"/],
    ['an operator that does not exist', CHECK.replace('message|contains', 'message|nope'), /t1/],
    ['an update that is not a number', CHECK.replace('KB5000001', 'latest'), /update numbers/],
    ['a date that is not one', CHECK.replace('2026-12-08', 'soon'), /released must be a date/],
    ['an id used twice', CHECK.replace('id: t1', 'id: svc'), /used twice/],
    ['a base that is not known', CHECK + 'traces_same_as: nothing-here\n', /not a known check/],
    ['no check at all', 'just words', /YAML mapping/],
  ])('is refused with %s', (_what, text, reason) => {
    const { checks, errors } = parseChecks(text)
    expect(checks).toEqual([])
    expect(errors.join('\n')).toMatch(reason)
  })
})

describe('checks an analyst adds', () => {
  let db: RemnDB
  beforeEach(async () => {
    db = new RemnDB(`checks-${Math.random()}`)
    setDb(db)
    await db.open()
  })
  afterEach(async () => {
    await db.delete()
    setDb(null)
  })

  it('are kept, replaced by a newer text and removed', async () => {
    expect(await addCustomChecks(CHECK)).toEqual({ added: ['example-flaw'], errors: [] })
    expect((await addCustomChecks(CHECK.replace('title: Example flaw', 'title: Renamed'))).errors).toEqual([])
    const { checks, custom } = await loadChecks()
    expect(checks.filter((c) => c.id === 'example-flaw').map((c) => c.title)).toEqual(['Renamed'])
    expect(Object.keys(custom)).toEqual(['example-flaw'])
    await removeCustomCheck('example-flaw')
    expect((await loadChecks()).checks.map((c) => c.id)).toEqual(bundledChecks().checks.map((c) => c.id))
  })

  it('cannot take the id of one REMN ships', async () => {
    const id = bundledChecks().checks[0].id
    const r = await addCustomChecks(CHECK.replace('example-flaw', id))
    expect(r.added).toEqual([])
    expect(r.errors.join()).toMatch(/give yours another/)
  })
})
