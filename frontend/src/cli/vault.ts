/**
 * The pseudonyms of a case served over MCP, kept in a file beside it. The application keeps them in
 * the browser's database (ai/gateway.ts, kv `ai-vault-<case>`); here they are written out after each
 * answer, so a name keeps its pseudonym from one run to the next and the user can read an agent's
 * text back (`reveal`). The file undoes the pseudonyms: it stays with the case.
 */
import { existsSync, readFileSync } from 'node:fs'
import { Pseudonymizer } from '../data/anonymize/pseudonyms'
import { Reidentifier } from '../data/anonymize/reverse'
import { getDb, type Case } from '../db/schema'
import { CliError } from './output'
import { writeText } from './session'

interface VaultFile {
  format: 'remn-cli-pseudonyms'
  version: 1
  /** the case it belongs to: names of another case would be read back wrongly */
  case: { name: string; createdAt: number }
  vault: { key: number[]; types: Record<string, never>; entries: never[] }
}

const kvKey = (kase: Case) => `ai-vault-${kase.id}`

function read(file: string): VaultFile {
  try {
    const v = JSON.parse(readFileSync(file, 'utf-8')) as VaultFile
    if (v.format === 'remn-cli-pseudonyms' && v.version === 1 && v.vault?.key?.length === 32) return v
  } catch {
    // said below
  }
  throw new CliError(`${file} is not a file of pseudonyms this version reads`)
}

export async function loadVault(kase: Case, file: string): Promise<void> {
  if (!existsSync(file)) return
  const v = read(file)
  if (v.case.name !== kase.name || v.case.createdAt !== kase.createdAt) throw new CliError(`${file} holds the pseudonyms of another case: move it away, or give the case it belongs to`)
  await getDb().kv.put({ key: kvKey(kase), value: v.vault })
}

let written = ''
export async function saveVault(kase: Case, file: string): Promise<void> {
  const vault = (await getDb().kv.get(kvKey(kase)))?.value as VaultFile['vault'] | undefined
  if (!vault) return
  const text = JSON.stringify({ format: 'remn-cli-pseudonyms', version: 1, case: { name: kase.name, createdAt: kase.createdAt }, vault } satisfies VaultFile)
  if (text === written) return
  await writeText(file, text)
  written = text
}

/** A text an agent wrote, in the case's real names. */
export async function reveal(file: string, text: string): Promise<string> {
  if (!existsSync(file)) throw new CliError(`${file} does not exist: no agent was served this case with pseudonyms`)
  const { vault } = read(file)
  const p = await Pseudonymizer.create(Uint8Array.from(vault.key))
  p.restore(vault.entries, vault.types)
  return new Reidentifier(p.used.values(), p).text(text)
}
