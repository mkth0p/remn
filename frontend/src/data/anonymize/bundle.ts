import { createSHA256 } from 'hash-wasm'
import type { Case } from '../../db/schema'
import { lines } from '../caseBundle'
import { Anonymizer, trieRegex, type AnonymizeOptions } from './engine'
import { deriveKey, Pseudonymizer, type MappingEntry } from './pseudonyms'

type Sink = { write: (text: string) => Promise<unknown> }

export interface AnonymizeBundleOptions extends AnonymizeOptions {
  /** the same passphrase gives the same pseudonyms in every package; none gives a key for this package only */
  passphrase?: string
}

/** Kept on the cleared machine: what each pseudonym stands for. Never travels with the package. */
export interface AnonymizationMap {
  format: 'remn-anonymization-map'
  version: 1
  createdAt: number
  keyId: string
  caseName: string
  options: { external: boolean; dropRaw: boolean; terms: number; passphrase: boolean }
  entries: MappingEntry[]
}

export interface AnonymizeResult {
  map: AnonymizationMap
  records: number
  replaced: number
}

/**
 * A case bundle (data/caseBundle.ts, verified against its checksum first) rewritten as an anonymized
 * one that imports like any other. The first read learns the names, the second writes. The bundle's
 * header says it was anonymized and with which key (by a key id, which reveals nothing of the key).
 */
export async function anonymizeCaseBundle(file: Blob, sink: Sink, options: AnonymizeBundleOptions = {}, progress?: (message: string) => void): Promise<AnonymizeResult> {
  const p = await Pseudonymizer.create(await deriveKey(options.passphrase))
  const a = new Anonymizer(p, options)
  progress?.('Reading the case to learn its names…')
  const check = await createSHA256()
  check.init()
  let header: { format?: string; version?: number; case?: Case } | undefined
  let verified = false
  let records = 0
  for await (const line of lines(file)) {
    const record = JSON.parse(line)
    if (verified) throw new Error('Unexpected data after the backup checksum')
    if (!header) {
      if (record.format !== 'remn-case' || record.version !== 2 || !record.case) throw new Error('Not a case bundle (an export from the case bundle panel)')
      if (record.anonymized) throw new Error('This bundle is already anonymized')
      header = record
      a.learn('case', record.case)
    } else if (record.sha256) {
      if (record.sha256 !== check.digest('hex')) throw new Error('Case bundle hash mismatch')
      verified = true
      continue
    } else {
      a.learn(String(record.table), record.row)
      if (++records % 20000 === 0) progress?.(`Reading the case: ${records.toLocaleString('en-US')} records`)
    }
    check.update(line)
  }
  if (!header || !verified) throw new Error('Case bundle is incomplete: checksum missing')
  a.finish()

  const hash = await createSHA256()
  hash.init()
  const write = async (value: unknown) => {
    const line = JSON.stringify(value) + '\n'
    hash.update(line)
    await sink.write(line)
  }
  const original = header.case!
  const kase = a.rewrite('case', original as unknown as Record<string, unknown>) as unknown as Case
  kase.name = `${kase.name} (anonymized)`
  const anonymized = { at: Date.now(), keyId: p.keyId, scheme: 'remn-pseudonyms-1', external: !!options.external, dropRaw: !!options.dropRaw }
  await write({ format: 'remn-case', version: 2, case: kase, exportedAt: Date.now(), anonymized })
  let n = 0
  let first = true
  for await (const line of lines(file)) {
    if (first) {
      first = false
      continue
    }
    const record = JSON.parse(line)
    if (record.sha256) break
    await write({ table: record.table, row: a.rewrite(String(record.table), record.row) })
    if (++n % 20000 === 0) progress?.(`Anonymizing: ${n.toLocaleString('en-US')} of ${records.toLocaleString('en-US')} records`)
  }
  await sink.write(JSON.stringify({ sha256: hash.digest('hex') }) + '\n')
  const entries = [...p.used.values()].sort((x, y) => x.type.localeCompare(y.type) || x.original.localeCompare(y.original))
  return {
    records,
    replaced: entries.length,
    map: {
      format: 'remn-anonymization-map',
      version: 1,
      createdAt: Date.now(),
      keyId: p.keyId,
      caseName: original.name,
      options: { external: !!options.external, dropRaw: !!options.dropRaw, terms: options.terms?.length ?? 0, passphrase: !!options.passphrase },
      entries,
    },
  }
}

/** Pseudonyms in a text read back as the originals, with the map kept on the cleared machine. */
export function reidentify(text: string, map: Pick<AnonymizationMap, 'entries'>): string {
  // the exact pseudonym first (HOST-AB12CD was WS-0042, host-ab12cd was ws-0042), then any case of it
  const exact = new Map<string, string>()
  const loose = new Map<string, string>()
  for (const e of map.entries) {
    exact.set(e.pseudonym, e.original)
    if (!loose.has(e.pseudonym.toLowerCase())) loose.set(e.pseudonym.toLowerCase(), e.original)
  }
  const keys = [...loose.keys()]
  if (!keys.length) return text
  const pattern = `(?<![\\p{L}\\p{N}_])(?:${trieRegex(keys)})(?![\\p{L}\\p{N}_])`
  const re = new RegExp(pattern, 'giu')
  return text.replace(re, (m) => exact.get(m) ?? loose.get(m.toLowerCase()) ?? m)
}
