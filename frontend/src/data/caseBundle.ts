import { createSHA256 } from 'hash-wasm'
import { API_HEADERS, readNdjsonBody } from '../api/client'
import { CASE_KV_KEYS, CASE_KV_PREFIXES_WITH_SUFFIX, deleteCase, getDb, newServerKey, type Case } from '../db/schema'
import { caseRows, importServerBatch, type TransferRow } from './caseTransfer'
import { browserLocks, UNLOCKED_STALE_MS, whileImporting, type Locks } from './interruptedImports'

const TABLES = [
  'evidence',
  'events',
  'mails',
  'mailBodies',
  'attachments',
  'urls',
  'findings',
  'iocs',
  'facets',
  'aiSessions',
  'aiLedger',
  'savedSearches',
  'caseNotes',
  'customRules',
  'rowMarks',
  'questionAnswers',
]
type Sink = { write: (text: string) => Promise<unknown> }
type RecordLine = { table: string; row: TransferRow }

/** A checksum covers the exact bytes of every record, including the header. */
export async function writeCaseBundle(kase: Case, sink: Sink, progress?: (message: string) => void): Promise<void> {
  const hash = await createSHA256()
  hash.init()
  const write = async (value: unknown) => {
    const line = JSON.stringify(value) + '\n'
    hash.update(line)
    await sink.write(line)
  }
  await write({ format: 'remn-case', version: 2, case: kase, exportedAt: Date.now() })
  for (const table of TABLES) {
    if (kase.storage === 'server' && ['events', 'mails', 'mailBodies', 'attachments', 'urls'].includes(table)) continue
    progress?.(`Exporting ${table}…`)
    for await (const page of caseRows(table, kase.id!)) for (const row of page) await write({ table, row })
  }
  // A custom rule is global in the browser that made it, so the case's own rows would carry none.
  // The rules the case's findings came from travel with it and arrive as rules of the imported case:
  // without them the next rule run on the other machine pruned those findings as orphans.
  const db = getDb()
  const ruleIds = new Set((await db.findings.where('caseId').equals(kase.id!).toArray()).map((f) => f.ruleId))
  for (const rule of await db.customRules.filter((r) => r.caseId === null && ruleIds.has(r.ruleId)).toArray()) await write({ table: 'customRules', row: { ...rule, caseId: kase.id } })
  await write({
    table: 'kv',
    row: {
      key: `rule-context-${kase.id}`,
      value: { disabledRules: (await db.kv.get('disabledRules'))?.value ?? [], packOverrides: (await db.kv.get('packOverrides'))?.value ?? {}, exportedAt: Date.now() },
    },
  })
  for (const key of CASE_KV_KEYS(kase.id!)) {
    // Rebuildable graph, story, session and web server references name this database's row ids: the importing case rebuilds them.
    if (key.startsWith('relationship-cache-') || key.startsWith('rule-context-') || key.startsWith('stories-') || key.startsWith('webserver-') || key.startsWith('sessions-')) continue
    const row = await db.kv.get(key)
    if (row) await write({ table: 'kv', row })
  }
  for (const prefix of CASE_KV_PREFIXES_WITH_SUFFIX(kase.id!)) for (const row of await db.kv.where('key').startsWith(prefix).toArray()) await write({ table: 'kv', row })
  if (kase.storage === 'server' && kase.serverKey) {
    progress?.('Exporting server evidence…')
    const response = await fetch(`/api/store/${kase.serverKey}/export`, { headers: API_HEADERS })
    if (!response.ok) throw new Error(`Server export failed (${response.status})`)
    await readNdjsonBody(response, (row) => write({ table: 'serverRows', row }))
  }
  await sink.write(JSON.stringify({ sha256: hash.digest('hex') }) + '\n')
}

/** Read bounded chunks. A damaged or truncated line is an error, never silently skipped. */
export async function* lines(file: Blob): AsyncGenerator<string> {
  const reader = file.stream().getReader()
  const decoder = new TextDecoder('utf-8', { fatal: true })
  let rest = ''
  try {
    for (;;) {
      const { value, done } = await reader.read()
      if (done) break
      rest += decoder.decode(value, { stream: true })
      let end: number
      while ((end = rest.indexOf('\n')) >= 0) {
        yield rest.slice(0, end + 1)
        rest = rest.slice(end + 1)
      }
      if (rest.length > 64 * 1024 * 1024) throw new Error('Case bundle record exceeds 64 MB')
    }
    rest += decoder.decode()
    if (rest) throw new Error('Truncated case bundle')
  } finally {
    reader.releaseLock()
  }
}

function validateRecord(record: RecordLine): void {
  if (![...TABLES, 'kv', 'serverRows'].includes(record.table) || !record.row || typeof record.row !== 'object') throw new Error('Invalid case bundle record')
}

/** `name` names the restored case; by default it is the original's name, marked imported. */
export async function restoreCaseBundle(file: File, progress?: (message: string) => void, name?: string): Promise<number> {
  const prefix = await file.slice(0, 200).text()
  let kase: Case
  let records: () => AsyncGenerator<RecordLine>
  const totals: Record<string, number> = {}
  if (prefix.includes('"bundle":')) {
    // Compatibility with the old single-JSON format. New exports never allocate this large string.
    const text = await file.text()
    const wrapper = JSON.parse(text)
    const hash = await createSHA256()
    hash.init()
    hash.update(text.slice(text.indexOf('"bundle":') + 9, -1))
    if (hash.digest('hex') !== wrapper.sha256 || wrapper.bundle?.format !== 'remn-case') throw new Error('Case bundle hash mismatch')
    const b = wrapper.bundle
    kase = b.case
    if (b.serverRows?.some((r: TransferRow) => r.type !== 'evidence' && r.id == null))
      throw new Error('This legacy server backup omitted row IDs. Restore with the original case available; its investigation links cannot be reconstructed safely.')
    records = async function* () {
      for (const table of [...TABLES, 'kv', 'serverRows']) for (const row of b[table] ?? []) yield { table, row }
    }
  } else {
    progress?.('Verifying the complete backup before restoring…')
    const hash = await createSHA256()
    hash.init()
    let header: { format: string; version: number; case: Case } | undefined
    let verified = false
    for await (const line of lines(file)) {
      const record = JSON.parse(line)
      if (verified) throw new Error('Unexpected data after the backup checksum')
      if (!header) {
        if (record.format !== 'remn-case' || record.version !== 2 || !record.case) throw new Error('Unsupported case bundle')
        header = record
      } else if (record.sha256) {
        if (record.sha256 !== hash.digest('hex')) throw new Error('Case bundle hash mismatch')
        verified = true
        continue
      } else {
        validateRecord(record)
        totals[record.table] = (totals[record.table] ?? 0) + 1
      }
      hash.update(line)
    }
    if (!header || !verified) throw new Error('Case bundle is incomplete: checksum missing')
    kase = header.case
    records = async function* () {
      let first = true
      for await (const line of lines(file)) {
        const record = JSON.parse(line)
        if (first) {
          first = false
          continue
        }
        if (record.sha256) break
        yield record
      }
    }
  }
  return whileImporting((lock) => restoreRecords(kase, records, progress, lock, totals, name))
}

/**
 * A restore writes its rows in batches, and the case is complete only when the last one is in. A tab
 * closed or reloaded part-way left a case with some of them, which counted as holding evidence: the
 * app opened on it instead of on the home page, and a demo case restored again beside it. So the case
 * carries the restore's Web Lock until it finishes, and at start-up a case still restoring whose lock
 * is free belongs to no live tab and is removed. Returns the names of the cases removed.
 */
export async function removeInterruptedRestores(locks: Locks | null = browserLocks(), now = Date.now()): Promise<string[]> {
  const db = getDb()
  const removed: string[] = []
  for (const c of await db.cases.filter((c) => !!c.restoring).toArray()) {
    const remove = async () => {
      // read again under the lock: a restore that finished since the list was taken is left alone
      if (!(await db.cases.get(c.id!))?.restoring) return
      await deleteCase(db, c.id!)
      if (c.serverKey) await fetch(`/api/store/${c.serverKey}`, { method: 'DELETE', headers: API_HEADERS }).catch(() => undefined)
      removed.push(c.name)
    }
    const { lock, since } = c.restoring!
    if (lock && locks) await locks.request(lock, { ifAvailable: true }, (held) => (held ? remove() : undefined))
    else if (now - since > UNLOCKED_STALE_MS) await remove()
  }
  return removed
}

/** Offset mappings are constant-size even for millions of evidence rows. */
async function restoreRecords(
  original: Case,
  records: () => AsyncGenerator<RecordLine>,
  progress?: (s: string) => void,
  lock?: string,
  totals: Record<string, number> = {},
  name?: string,
): Promise<number> {
  const db = getDb()
  const offsets: Record<string, number> = {}
  for (const name of TABLES) offsets[name] = Number((await db.table(name).orderBy(':id').last())?.id ?? 0)
  if (original.storage === 'server') offsets.events = offsets.mails = 0 // IDs are private to a fresh server store.
  const kase: Case = {
    ...original,
    id: undefined,
    name: name ?? `${original.name} (imported)`,
    // external lookups send the case's indicators to third parties: the analyst who imports the case decides
    settings: { ...original.settings, networkAllowed: false },
    serverKey: original.storage === 'server' ? newServerKey() : undefined,
    restoring: { lock, since: Date.now() },
  }
  const mapId = (table: string, id: unknown): unknown => {
    if (typeof id !== 'number') return id
    const mapped = id + (offsets[table] ?? 0)
    if (!Number.isSafeInteger(mapped) || mapped <= 0) throw new Error('Invalid or overflowing backup row ID')
    return mapped
  }
  const keyMap = new Map<string, string>()
  const mapTarget = (text: string): string => {
    if (keyMap.has(text)) return keyMap.get(text)!
    const [head, fragment] = text.split('#')
    if (keyMap.has(head)) return keyMap.get(head)! + (fragment == null ? '' : `#${fragment}`)
    return text.replace(/^(finding:|incident:mail:|mail:)(\d+)$/, (_, prefix: string, id: string) => prefix + mapId(prefix === 'finding:' ? 'findings' : 'mails', Number(id)))
  }
  // Metadata is much smaller than evidence. First collect its string-key mappings, which
  // are needed by chain reviews, notes and AI undo records regardless of export order.
  for await (const { table, row } of records()) {
    if (table === 'kv' && row.key === `finding-reviews-${original.id}`) {
      for (const [key, review] of Object.entries(row.value as Record<string, TransferRow>)) {
        const refs = review.refs as number[] | undefined
        if (review.source && refs?.length && key === `${review.ruleId}|${refs[0]}`) keyMap.set(key, `${review.ruleId}|${mapId(String(review.source), refs[0])}`)
      }
    }
    if (table === 'findings' && typeof row.key === 'string') {
      const refs = (row.refs as number[]) ?? []
      if (refs.length && row.key === `${row.ruleId}|${refs[0]}`) keyMap.set(row.key, `${row.ruleId}|${mapId(String(row.source), refs[0])}`)
    }
    if (table === 'kv' && row.key === `chains-${original.id}`) {
      for (const c of (row.value as { chains: TransferRow[] }).chains ?? []) {
        const seed = c.seed as TransferRow
        const id = mapId(String(seed.source ?? 'mails'), seed.id)
        const next = String(c.id).replace(/-\d+$/, `-${id}`)
        keyMap.set(String(c.id), next)
        keyMap.set(`chain:${c.id}`, `chain:${next}`)
        keyMap.set(`chain|${c.identity}|${seed.id}`, `chain|${c.identity}|${id}`)
      }
    }
  }
  const newId = await db.cases.add(kase)
  const remap = (value: unknown, table = '', parent = ''): unknown => {
    if (Array.isArray(value)) {
      if (['refs', 'unlink', 'unlinkedFindingIds'].includes(parent)) return value.map((id) => mapId(parent === 'refs' ? table : 'findings', id))
      return value.map((v) => remap(v, table, parent))
    }
    // a string under `findings` is a finding's key: what a story note or decision holds on to (data/stories.ts StoryAnchor)
    if (!value || typeof value !== 'object') return typeof value === 'string' && ['id', 'key', 'target', 'findings'].includes(parent) ? mapTarget(value) : value
    const row = value as TransferRow
    const source = typeof row.source === 'string' ? row.source : table
    const out: TransferRow = {}
    for (const [key, v] of Object.entries(row)) {
      const mappedKey = mapTarget(key)
      if (key === 'caseId') out[mappedKey] = newId
      else if (key === 'evidenceId') out[mappedKey] = mapId('evidence', v)
      else if (key === 'mailId') out[mappedKey] = mapId('mails', v)
      else if (key === 'rowId') out[mappedKey] = mapId(source === 'mails' ? 'mails' : 'events', v)
      else if (key === 'id' && typeof v === 'number') out[mappedKey] = mapId(parent === 'findings' || parent === 'unlinked' ? 'findings' : table || source, v)
      else if (key === 'seed' || key === 'relatedSeeds') out[mappedKey] = remap(v, String((!Array.isArray(v) && (v as TransferRow)?.source) || 'mails'), key)
      else if (key === 'steps' || key === 'link') out[mappedKey] = remap(v, '', key)
      else out[mappedKey] = remap(v, key === 'findings' || key === 'unlinked' ? 'findings' : source, key)
    }
    return out
  }
  let batch: TransferRow[] = []
  let batchTable = ''
  const done: Record<string, number> = {}
  let serverEvidence = -1
  const flush = async () => {
    if (!batch.length) return
    if (batchTable === 'serverRows') await importServerBatch(kase.serverKey!, serverEvidence, batch)
    else await db.table(batchTable).bulkAdd(batch)
    batch = []
  }
  try {
    for await (const { table, row } of records()) {
      validateRecord({ table, row })
      let mapped: TransferRow
      if (table === 'kv') {
        const key = String(row.key)
        const suffixed = CASE_KV_PREFIXES_WITH_SUFFIX(original.id!).find((p) => key.startsWith(p))
        if (suffixed) mapped = { key: key.replace(suffixed, suffixed.replace(`-${original.id}-`, `-${newId}-`)), value: remap(row.value) }
        else if (CASE_KV_KEYS(original.id!).includes(key)) mapped = { key: key.replace(/-\d+$/, `-${newId}`), value: remap(row.value) }
        else throw new Error('Backup contains a key outside this case')
      } else if (table === 'serverRows') {
        if (!kase.serverKey) throw new Error('Unexpected server data in a browser case')
        mapped = { ...row, evidenceId: mapId('evidence', row.evidenceId ?? row.id) }
        if (row.type === 'evidence') mapped.id = mapId('evidence', row.id)
      } else {
        mapped = { ...(remap(row, table) as TransferRow), caseId: newId }
      }
      const eid = Number(mapped.evidenceId ?? 0)
      if (batchTable !== table || (table === 'serverRows' && serverEvidence !== eid)) await flush()
      batchTable = table
      serverEvidence = eid
      batch.push(mapped)
      done[table] = (done[table] ?? 0) + 1
      if (batch.length >= 500) {
        await flush()
        progress?.(totals[table] ? `Restoring ${table}: ${done[table].toLocaleString('en-US')} of ${totals[table].toLocaleString('en-US')}` : `Restoring ${table}…`)
      }
    }
    await flush()
    // a bundle from before findings carried record keys: give them theirs from the rows just restored
    if (!kase.serverKey) {
      const { anchorStoredFindings } = await import('./findingAnchors')
      await anchorStoredFindings(db, [newId])
    }
    await db.cases.update(newId, { restoring: undefined })
    return newId
  } catch (error) {
    await deleteCase(db, newId)
    if (kase.serverKey) await fetch(`/api/store/${kase.serverKey}`, { method: 'DELETE', headers: API_HEADERS }).catch(() => undefined)
    throw error
  }
}
