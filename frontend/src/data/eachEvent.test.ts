import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { RemnDB, setDb, type EventRow } from '../db/schema'
import { eachEvent, inTimeOrder } from './queries'

describe('reading the events of a case', () => {
  const db = new RemnDB(`each-${Math.random()}`)
  // 25 rows, then 50 at one time, then 7 more, two to a time
  const ts = [...Array.from({ length: 25 }, (_, i) => 1000 + i), ...Array.from({ length: 50 }, () => 9000), ...Array.from({ length: 7 }, (_, i) => 9001 + (i >> 1))]
  beforeAll(async () => {
    setDb(db)
    await db.events.bulkAdd([...ts.map((t) => ({ caseId: 1, evidenceId: 1, ts: t })), { caseId: 1, evidenceId: 1 }, { caseId: 2, evidenceId: 1, ts: 9000 }] as EventRow[])
  })
  afterAll(async () => {
    await db.delete()
    setDb(null)
  })

  it('visits each dated row once, in time order, whatever the size of a read and however many share one time', async () => {
    for (const chunk of [1, 7, 20, 25, 82, 1000]) {
      const got: EventRow[] = []
      await inTimeOrder(1, -Infinity, Infinity, (r) => got.push(r), chunk)
      expect(got.map((r) => r.ts)).toEqual(ts)
      expect(new Set(got.map((r) => r.id)).size).toBe(ts.length)
    }
  })

  it('adds the rows without a time only where no time was asked for', async () => {
    const got: EventRow[] = []
    expect(await eachEvent(1, {}, undefined, (r) => got.push(r))).toBe(ts.length + 1)
    expect(got[got.length - 1].ts).toBeUndefined()
    const part: number[] = []
    await eachEvent(1, { conditions: [{ field: 'ts', op: 'gte', value: 9001 }] }, undefined, (r) => part.push(r.ts!))
    expect(part).toEqual(ts.filter((t) => t >= 9001))
  })
})
