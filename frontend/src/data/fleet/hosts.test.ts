import { describe, expect, it } from 'vitest'
import type { Evidence } from '../../db/schema'
import { groupHosts, nameFromFile, packagePrefix, readUnits } from './hosts'

type Member = Record<string, unknown>
const parsed = (name: string, artifactType: string, count = 5, extra: Member = {}): Member => ({ name, status: 'parsed', artifactType, count, ...extra })
let next = 1
const evidence = (name: string, files: Member[], extra: Partial<Evidence> = {}) =>
  ({ id: next++, caseId: 1, name, kind: 'events', status: 'done', count: 10, addedAt: Date.UTC(2026, 11, 12), stats: { files }, ...extra }) as unknown as Evidence
const names = (items: Evidence[], system: Record<number, string> = {}) => {
  const units = readUnits(items)
  return groupHosts(units, new Map(units.filter((u) => system[u.evidenceId]).map((u) => [u.key, system[u.evidenceId]])), new Map())
}

describe('packages', () => {
  it.each([
    ['Processes/Processes.csv', ''],
    ['WEB01/Processes/Processes.csv', 'WEB01'],
    ['set/a.zip!/Processes/Processes.csv', 'set/a.zip!'],
    ['a.zip!/readme.txt', 'a.zip!'],
    ['set\\WEB01\\Security event log\\Security.evtx', 'set/WEB01'],
  ])('%s belongs to "%s"', (path, prefix) => expect(packagePrefix(path)).toBe(prefix))

  it('inside one archive are several hosts', () => {
    const e = evidence('set.zip', [parsed('a.zip!/Services/Services.csv', 'service'), parsed('b.zip!/Services/Services.csv', 'service')])
    expect(names([e]).map((h) => h.name)).toEqual(['a', 'b'])
  })

  it('say which of their files were not read, or only in part', () => {
    const [u] = readUnits([
      evidence('x.zip', [parsed('Processes/Processes.csv', 'process', 9, { status: 'error', reason: 'cut short' }), { name: 'Services/Services.csv', status: 'error', reason: 'damaged', count: 0 }]),
    ])
    expect(u.sources.get('process')).toMatchObject({ rows: 9, partial: 'cut short' })
    expect(u.unread).toEqual([{ kind: 'service', file: 'Services/Services.csv', reason: 'damaged' }])
  })

  it('whose import stopped are not packages read whole', () => {
    const [u] = readUnits([evidence('x.zip', [parsed('Services/Services.csv', 'service')], { status: 'error' })])
    expect(u.sources.get('service')?.partial).toMatch(/did not finish/)
  })
})

describe('hosts', () => {
  it('take the name the collection manifest gives, when no log of the package states one', () => {
    const files = [parsed('LogFiles/W3SVC1/u_ex261210.log', 'iis')]
    const [h] = names([evidence('web.zip', files, { stats: { files, context: { host: 'WEB-LAB-01' } } as never })])
    expect([h.name, h.named]).toEqual(['WEB-LAB-01', 'log'])
  })

  const one = () => [parsed('Services/Services.csv', 'service')]

  it('join the packages that name the same machine, short or in full', () => {
    const a = evidence('one.zip', one())
    const b = evidence('two.zip', [
      ...one(),
      parsed('Security event log/Security.evtx', '', 4, { artifactType: undefined, sequences: [{ channel: 'Security', computer: 'web01.north.example', count: 4 }] }),
    ])
    const hosts = names([a, b], { [a.id!]: 'WEB01' })
    expect(hosts.map((h) => [h.name, h.units.length])).toEqual([['WEB01', 2]])
  })

  it('of the same short name in two domains stay apart', () => {
    const log = (computer: string) => [parsed('Security event log/Security.evtx', '', 4, { artifactType: undefined, sequences: [{ channel: 'Security', computer, count: 4 }] })]
    expect(names([evidence('a.zip', log('web01.north.example')), evidence('b.zip', log('web01.south.example'))]).map((h) => h.name)).toEqual(['web01.north.example', 'web01.south.example'])
  })

  it('named by nothing but their files are never joined to each other', () => {
    const hosts = names([evidence('package.zip', one()), evidence('package (1).zip', one()), evidence('InvestigationPackage.zip', one()), evidence('InvestigationPackage.zip', one())])
    expect(hosts).toHaveLength(4)
    expect(new Set(hosts.map((h) => h.key)).size).toBe(4)
    expect(hosts.every((h) => h.name && h.named === 'file')).toBe(true)
  })

  it('take in a package whose file has the name another one proves', () => {
    const a = evidence('x.zip', one())
    expect(names([evidence('web01.zip', one()), a], { [a.id!]: 'WEB01' }).map((h) => [h.name, h.named, h.units.length])).toEqual([['WEB01', 'system', 2]])
  })

  it('are not made of a log forwarded from many machines', () => {
    const e = evidence('fwd.zip', [parsed('ForwardedEvents.evtx', '', 40, { artifactType: undefined, sequences: [{ channel: 'ForwardedEvents', computer: 'a', computers: 2, count: 40 }] })])
    expect(names([e])).toEqual([])
  })

  it('keep the name a browser adds a number to', () => expect(nameFromFile('SRV-01 (2).zip')).toBe('SRV-01'))
})
