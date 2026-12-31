/**
 * A case opened outside the browser. What App.tsx does when the page starts (the server's health,
 * the rules, the open case) is done here, and the case comes from one of two places: a folder this
 * command line wrote (`case/` in the output of `analyze`), or a case bundle, exported from the
 * application or written by `analyze`.
 */
import { createReadStream, createWriteStream, existsSync, openAsBlob, renameSync, rmSync, statSync } from 'node:fs'
import { mkdir } from 'node:fs/promises'
import path from 'node:path'
import { createInterface } from 'node:readline'
import { finished } from 'node:stream/promises'
import { getHealth, getMeta, setApiToken } from '../api/client'
import { restoreCaseBundle, writeCaseBundle } from '../data/caseBundle'
import { refreshCounts } from '../data/ingest'
import { runEnabledRules } from '../data/findingsState'
import { buildStories, loadStories } from '../data/stories'
import { defaultSettings, getDb, type Case } from '../db/schema'
import { useStore } from '../state/store'
import { SERVER, waitForSlowAnswers } from './environment'
import { CliError, say } from './output'

const STATE = 'state.ndjson'
const FORMAT = 'remn-cli-case'

/** Connect to the launcher's server and load what every command reads. */
export async function start(quiet: boolean): Promise<void> {
  if (!SERVER) throw new CliError('start the command line with backend/remn.py, which runs the server it needs')
  setApiToken(process.env.REMN_CLI_TOKEN ?? null)
  // child processes and crash reports have no use for it
  delete process.env.REMN_CLI_TOKEN
  await waitForSlowAnswers()
  const s = useStore.getState()
  s.setHealth(await getHealth())
  s.setMeta(await getMeta())
  s.setDataNotice('acknowledged')
  let seen = 0
  useStore.subscribe((state) => {
    for (const line of state.console) {
      if (line.id <= seen) continue
      seen = line.id
      if (line.level === 'err' || line.level === 'warn' || !quiet) say(`${line.level === 'err' ? 'error: ' : line.level === 'warn' ? 'warning: ' : ''}${line.text}`)
    }
  })
}

/** Make a case the open one, as the page does. */
export async function selectCase(id: number): Promise<Case> {
  const row = await getDb().cases.get(id)
  if (!row) throw new CliError('the case could not be read')
  const kase = { ...row, settings: { ...defaultSettings(), ...row.settings } }
  useStore.getState().setCurrentCase(kase)
  await refreshCounts(kase)
  return kase
}

/** A file written whole or not at all, readable by its owner only: a case is confidential. */
async function writeWhole(file: string, fill: (write: (text: string) => Promise<void>) => Promise<void>): Promise<void> {
  const partial = `${file}.partial`
  const out = createWriteStream(partial, { mode: 0o600 })
  // a full disk ends the writes that wait for it too
  const failed = new Promise<never>((_, reject) => out.once('error', reject))
  failed.catch(() => undefined)
  try {
    await fill((text) => (out.write(text) ? Promise.resolve() : Promise.race([new Promise<void>((r) => out.once('drain', r)), failed])))
    out.end()
    await Promise.race([finished(out), failed])
    renameSync(partial, file)
  } catch (e) {
    out.destroy()
    rmSync(partial, { force: true })
    throw e
  }
}

export const writeText = (file: string, text: string): Promise<void> => writeWhole(file, (write) => write(text))

/** Keep the case in `dir`: every record of the in-memory database. The rows of a server-store case are in the DuckDB file beside it. */
export async function saveState(kase: Case, dir: string): Promise<void> {
  const db = getDb()
  await mkdir(dir, { recursive: true, mode: 0o700 })
  await writeWhole(path.join(dir, STATE), async (write) => {
    await write(`${JSON.stringify({ format: FORMAT, version: 1, database: db.verno, caseId: kase.id })}\n`)
    let records = 0
    for (const table of db.tables) {
      // in pages, by primary key, so a large case is never one array
      let page = await table.orderBy(':id').limit(2000).toArray()
      const key = table.schema.primKey.keyPath as string
      while (page.length) {
        await write(page.map((row) => `${JSON.stringify({ table: table.name, row })}\n`).join(''))
        records += page.length
        page = await table
          .where(':id')
          .above(page[page.length - 1][key])
          .limit(2000)
          .toArray()
      }
    }
    await write(`${JSON.stringify({ records })}\n`)
  })
}

async function loadState(dir: string): Promise<Case> {
  const db = getDb()
  let caseId: number | null = null
  let table = ''
  let batch: unknown[] = []
  let records = 0
  let complete = false
  const flush = async () => {
    if (batch.length) await db.table(table).bulkAdd(batch)
    batch = []
  }
  for await (const line of createInterface({ input: createReadStream(path.join(dir, STATE)), crlfDelay: Infinity })) {
    const rec = JSON.parse(line) as { table?: string; row?: unknown; records?: number }
    if (caseId === null) {
      const header = rec as { format?: string; version?: number; database?: number; caseId?: number }
      if (header.format !== FORMAT || header.version !== 1) throw new CliError(`${dir} is not a case folder of this command line`)
      if (header.database !== db.verno) throw new CliError(`${dir} was written by another version of REMN: open the case bundle beside it instead`)
      caseId = Number(header.caseId)
      continue
    }
    if (rec.table === undefined) {
      complete = rec.records === records
      break
    }
    if (rec.table !== table || batch.length >= 1000) {
      await flush()
      table = rec.table
    }
    batch.push(rec.row)
    records++
  }
  await flush()
  if (!complete) throw new CliError(`${dir} is cut short: open the case bundle beside it instead`)
  return selectCase(caseId!)
}

/** The case folder in what the user named: the folder itself, or the output folder of `analyze` that holds it. The launcher looks the same way (case_folder in backend/remn.py). */
export function caseFolder(target: string): string | null {
  return [target, path.join(target, 'case')].find((d) => existsSync(path.join(d, STATE))) ?? null
}

export interface Opened {
  kase: Case
  /** the file kept beside the case for its pseudonyms (vault.ts) */
  vault: string
}

export async function openCase(target: string): Promise<Opened> {
  if (!existsSync(target)) throw new CliError(`${target} does not exist`)
  if (statSync(target).isDirectory()) {
    const dir = caseFolder(target)
    if (!dir) throw new CliError(`${target} holds no case: give the output folder of "analyze", or a case bundle (.remn.ndjson)`)
    return { kase: await loadState(dir), vault: path.join(dir, 'pseudonyms.json') }
  }
  const file = new File([await openAsBlob(target)], path.basename(target))
  // the name comes back as it was, not marked imported: this copy is only read
  let name: string | undefined
  for await (const line of createInterface({ input: createReadStream(target), crlfDelay: Infinity })) {
    if (line.length < 1024 * 1024) name = (JSON.parse(line) as { case?: Case }).case?.name
    break
  }
  const id = await restoreCaseBundle(file, (m) => say(m), name)
  const kase = await selectCase(id)
  // a bundle carries findings and decisions but not the stories, which name row ids: they are built from the rows
  if (!(await loadStories(id)) && (await getDb().evidence.where('caseId').equals(id).count())) {
    if (!(await getDb().findings.where('caseId').equals(id).count())) await runEnabledRules(kase)
    say('building the stories')
    await buildStories(kase)
  }
  await refreshCounts(kase)
  return { kase, vault: `${target}.pseudonyms.json` }
}

export const writeBundle = (kase: Case, file: string): Promise<void> => writeWhole(file, (write) => writeCaseBundle(kase, { write }))
