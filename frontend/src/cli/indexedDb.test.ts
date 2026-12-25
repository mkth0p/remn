import Dexie from 'dexie'
import { describe, expect, it } from 'vitest'
import './indexedDb'

/** Every way the application walks an index, against the same rows sorted here. */
describe('cursors of the in-memory database', () => {
  const rows = Array.from({ length: 4000 }, (_, i) => ({ id: i + 1, caseId: i % 3 === 0 ? 2 : 1, at: (i * 7919) % 50, user: `u${i % 5}` }))
  const open = async () => {
    const db = new Dexie(`cursor-${Math.random()}`, { indexedDB, IDBKeyRange })
    db.version(1).stores({ rows: '++id, caseId, [caseId+at], user' })
    await db.table('rows').bulkAdd(rows)
    return db.table('rows')
  }

  it('walks the rows of one key, both ways, once each', async () => {
    const t = await open()
    const mine = rows.filter((r) => r.caseId === 1).map((r) => r.id)
    const seen: number[] = []
    await t
      .where('caseId')
      .equals(1)
      .each((r) => void seen.push(r.id))
    expect(seen).toEqual(mine)
    const back: number[] = []
    await t
      .where('caseId')
      .equals(1)
      .reverse()
      .each((r) => void back.push(r.id))
    expect(back).toEqual([...mine].reverse())
  })

  it('keeps to the range, skips what is filtered, and stops at a limit', async () => {
    const t = await open()
    const range = rows.filter((r) => r.caseId === 1 && r.at >= 10 && r.at <= 20).sort((a, b) => a.at - b.at || a.id - b.id)
    const q = () => t.where('[caseId+at]').between([1, 10], [1, 20], true, true)
    const ids: number[] = []
    await q().each((r) => void ids.push(r.id))
    expect(ids).toEqual(range.map((r) => r.id))
    expect(
      (
        await q()
          .filter((r) => r.user === 'u3')
          .toArray()
      ).map((r) => r.id),
    ).toEqual(range.filter((r) => r.user === 'u3').map((r) => r.id))
    expect((await q().reverse().offset(5).limit(7).toArray()).map((r) => r.id)).toEqual(
      [...range]
        .reverse()
        .slice(5, 12)
        .map((r) => r.id),
    )
  })

  it('goes on after rows are deleted or changed under it', async () => {
    const t = await open()
    expect(
      await t
        .where('caseId')
        .equals(1)
        .and((r) => r.at < 25)
        .delete(),
    ).toBe(rows.filter((r) => r.caseId === 1 && r.at < 25).length)
    expect(await t.where('caseId').equals(1).modify({ caseId: 3 })).toBe(rows.filter((r) => r.caseId === 1 && r.at >= 25).length)
    expect(await t.where('caseId').equals(1).count()).toBe(0)
    expect(await t.where('caseId').equals(3).count()).toBe(rows.filter((r) => r.caseId === 1 && r.at >= 25).length)
    expect(await t.where('caseId').equals(2).count()).toBe(rows.filter((r) => r.caseId === 2).length)
  })
})
