import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { RemnDB, setDb, type EventRow } from '../../db/schema'
import { mergeRuns, scanCoverage, type CoverageRequest, type CoverageScan, type Run } from './scan'

/**
 * Coverage parity: the browser store must say of the same rows what the server store says. The fixture
 * (rows + what services/store/coverage.py found) is written by tools/parity_fixture.py.
 */
const FIX = resolve(__dirname, '../../../../tests/fixtures/parity')

describe('coverage parity with the server store', () => {
  const fixture = JSON.parse(readFileSync(join(FIX, 'coverage.json'), 'utf-8')) as { request: CoverageRequest; rows: EventRow[]; own: CoverageScan; events: CoverageScan }
  const events = JSON.parse(readFileSync(join(FIX, 'events.json'), 'utf-8')) as EventRow[]

  beforeAll(async () => {
    const db = new RemnDB('test-coverage-parity')
    setDb(db)
    await db.events.bulkAdd(fixture.rows.map((r) => ({ ...r, id: undefined, caseId: 1, evidenceId: 1 }) as unknown as EventRow))
    await db.events.bulkAdd(events.map((r) => ({ ...r, id: undefined, caseId: 2, evidenceId: 1 }) as unknown as EventRow))
  })
  // the two cases share one table here, so a row's id is its place in its own case
  const byPlace = (s: CoverageScan, shift: number) => ({ ...s, marks: s.marks.map((m) => ({ ...m, id: m.id - shift })) })

  it('reads the rows written for it as DuckDB does', async () => {
    expect(byPlace(await scanCoverage(1, fixture.request), 0)).toEqual(fixture.own)
  })
  it('reads the parity events as DuckDB does', async () => {
    expect(byPlace(await scanCoverage(2, fixture.request), fixture.rows.length)).toEqual(fixture.events)
  })
  it('holds what the map rests on: a silence, a clear, a boot-only 4688, a timeline that is not a log', () => {
    const own = fixture.own
    const security = own.logs.find((l) => l.host === 'srv01' && l.source === 'Security')!
    expect(security.runs).toHaveLength(2)
    expect(own.marks.filter((m) => [1102, 104, 4719].includes(m.eventId))).toHaveLength(3)
    expect(own.events.find((e) => e.host === 'srv01' && e.eventId === 4688)).toMatchObject({ count: 3, beyond: 0, first: null })
    expect(own.logs.filter((l) => l.host === '10.0.0.7').every((l) => l.source === 'Defender for Endpoint timeline')).toBe(true)
    expect(own.accounts.some((a) => a.account === 'quiet@contoso.com')).toBe(true)
  })
})

describe('merging runs', () => {
  it('keeps the longest silences, the earliest among equals, and every row', () => {
    const runs: Run[] = [
      [0, 1, 1],
      [10, 11, 1],
      [20, 21, 1],
      [100, 101, 1],
    ]
    expect(mergeRuns(runs, 3)).toEqual([
      [0, 1, 1],
      [10, 21, 2],
      [100, 101, 1],
    ])
    expect(mergeRuns(runs, 4)).toBe(runs)
  })
})
