import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case } from '../db/schema'

vi.mock('../ai/chat', () => ({
  runAgent: vi.fn(async () => [{ role: 'assistant', content: '{"title": "Insider exfiltration to USB by jdoe on PC-12, Nov 2026."}', model: 'm' }]),
}))
const { cleanTitle, retitleCase } = await import('./reportSummary')

let db: RemnDB
const kase = { id: 1, name: 'Case 1', settings: defaultSettings(), storage: 'browser', createdAt: 1, updatedAt: 1 } as Case
beforeEach(async () => {
  db = new RemnDB(`retitle-${Math.random()}`)
  setDb(db)
  await db.cases.add(kase)
})
afterEach(async () => {
  db.close()
  await db.delete()
})

describe('the case title the model writes', () => {
  it('is one plain line, without quotes, markdown or a final full stop', () => {
    expect(cleanTitle('"Phishing to M365 takeover, finance, March 2026."')).toBe('Phishing to M365 takeover, finance, March 2026')
    expect(cleanTitle('## **Ransomware precursors on DC-01**\nmore text')).toBe('Ransomware precursors on DC-01')
    expect(cleanTitle('```json\n{"title": "Brute force on VPN"}\n```')).toBe('Brute force on VPN')
    expect(cleanTitle('x'.repeat(300))).toHaveLength(100)
  })

  it('renames the case and says what it replaced', async () => {
    expect(await retitleCase(kase)).toEqual({ title: 'Insider exfiltration to USB by jdoe on PC-12, Nov 2026', previous: 'Case 1' })
    expect((await db.cases.get(1))?.name).toBe('Insider exfiltration to USB by jdoe on PC-12, Nov 2026')
  })
})
