/**
 * The synthetic compromised mailbox as a browser case, for the tests: the rows the server's parsers
 * give (tools/exposure_fixture.py) and the answer written down with the plan
 * (samples/synthetic/make_exposure.py).
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { gunzipSync } from 'node:zlib'
import { defaultSettings, getDb, type Case } from '../../db/schema'
import { emptyInput, type AttackerInput } from './attacker'
import type { Way } from './exposure'

interface Fixture {
  answer: {
    attacker: { addresses: string[]; sessions: string[] }
    owner: { addresses: string[] }
    alice: Record<Way | 'notHeld' | 'never', string[]>
    answers: Record<string, string>
    personalData: Record<string, number[]>
    attachments: { total: number; unread: number }
  }
  evidence: { name: string; kind: 'evtx' | 'mail'; rows: Record<string, unknown>[] }[]
}

const fixture = JSON.parse(gunzipSync(readFileSync(join(process.cwd(), '../tests/fixtures/exposure/case.json.gz'))).toString('utf8')) as Fixture
export const answer = fixture.answer
export const ALICE = 'alice@contoso.example'
export const attackerInput = (): AttackerInput => ({ ...emptyInput(), addresses: answer.attacker.addresses, sessions: answer.attacker.sessions, ownerAddresses: answer.owner.addresses })

/** The case written to the database in use. */
export async function writeTestCase(): Promise<Case> {
  const db = getDb()
  const id = await db.cases.add({ name: 'x', createdAt: 1, updatedAt: 1, settings: defaultSettings(), storage: 'browser' })
  for (const e of fixture.evidence) {
    const evidenceId = await db.evidence.add({ caseId: id, name: e.name, size: 1, kind: e.kind, integrity: 'verified', addedAt: 1, status: 'done', count: e.rows.length })
    for (const row of e.rows) {
      if (e.kind === 'evtx') {
        await db.events.add({ ...row, caseId: id, evidenceId } as never)
        continue
      }
      const { bodyText, bodyHtml, headersText, visibleText, attachmentText, ...mail } = row as Record<string, never>
      const mailId = await db.mails.add({ ...(mail as object), caseId: id, evidenceId } as never)
      await db.mailBodies.put({ mailId, caseId: id, bodyText, bodyHtml, headersText, visibleText, attachmentText })
    }
  }
  return (await db.cases.get(id))!
}
