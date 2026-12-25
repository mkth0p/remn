/// <reference lib="webworker" />
/**
 * Ingestion worker: hashes the file (SHA-256, streaming), uploads it, parses
 * the NDJSON stream and writes rows / facets / IOCs into IndexedDB. An EVTX file can instead be
 * parsed here, in the browser, by the WebAssembly build of the server's decoder: it is then
 * never sent anywhere.
 */
import { createSHA256 } from 'hash-wasm'
import { refKey, resolveEngineRefs, type EngineFinding } from '../data/engineFindings'
import { getDb, type AttachmentRow, type DateSetting, type EventRow, type Facet, type Ioc, type IocsCapped, type MailBody, type MailRow, type UrlRow } from '../db/schema'
import { setApiToken, streamNdjson } from '../api/client'
import { iocValue, isPublicIp } from '../util/format'
import { duplicateEvidence } from '../data/duplicateEvidence'
import { loadEvtxDecoder } from '../parsers/evtx/load'
import { Stats } from '../parsers/evtx/ledger'
import { BigInteger } from '../parsers/evtx/py'
import { blobSource, readEvtx, type ByteSource } from '../parsers/evtx/readEvtx'

export interface IngestRequest {
  cmd: 'ingest'
  jobId: number
  caseId: number
  evidenceId: number
  file: File
  kind: 'evtx' | 'mail' | 'package'
  /** A completed chunked upload to parse instead of posting the file: set for large evidence. */
  uploadId?: string
  /** The digest computed during that upload, so the file is not read a second time. */
  uploadSha256?: string
  sourceName?: string
  includeRaw: boolean
  /** a triage collection: also read its $MFT and USN journal */
  readFileSystem?: boolean
  settings: { internalDomains: string[]; brands: string[]; vipNames: string[]; trustedSenders?: string[]; trustedArcSealers?: string[] }
  /** access token for remote deployments - the worker has its own api/client module instance */
  token?: string
  /** parse an EVTX file in this worker instead of uploading it (the file must start with an EVTX header) */
  parseInBrowser?: boolean
  /** the date order and time zone set for the evidence, for the Microsoft 365 and Entra exports in it */
  dates?: DateSetting
  /** the evidence a file read again replaces: it is removed once this read succeeds */
  replaces?: number
}
export interface HashRequest {
  cmd: 'hash'
  jobId: number
  file: File
}
/** Recompute facets and indicators of a case from the rows still present (after evidence removal). */
export interface RebuildRequest {
  cmd: 'rebuild'
  caseId: number
}
export type WorkerRequest = IngestRequest | HashRequest | RebuildRequest

const ctx = self as unknown as DedicatedWorkerGlobalScope
const post = (msg: Record<string, unknown>) => ctx.postMessage(msg)

const EVENT_FACETS = [
  'eventId',
  'recordKind',
  'artifactType',
  'sourceFile',
  'channel',
  'provider',
  'computer',
  'targetUser',
  'subjectUser',
  'ipAddress',
  'logonType',
  'category',
  'levelName',
  'processName',
  'serviceName',
]
const MAIL_FACETS = ['fromDomain', 'fromAddr', 'fromNameNorm', 'folder', 'originIp', 'flags', 'sourceFormat', 'attExt', 'riskBand']
// distinct values counted per field and ingest; past it the field is recorded as capped, and the
// panel says so, rather than drop late values (an attacker IP first seen late in a log) unseen
const FACET_CAP = 25_000
const BATCH = 2000

class FacetCounter {
  counts = new Map<string, Map<string, number>>()
  capped = new Set<string>()
  add(field: string, value: unknown): void {
    if (value == null || value === '') return
    const vals = Array.isArray(value) ? value : [value]
    let m = this.counts.get(field)
    if (!m) this.counts.set(field, (m = new Map()))
    for (const v of vals) {
      // long enough for any path or name these fields hold: a cut value would build a filter that matches nothing
      const s = String(v).slice(0, 1024)
      const cur = m.get(s)
      if (cur === undefined) {
        if (m.size >= FACET_CAP) {
          this.capped.add(field)
          continue
        }
        m.set(s, 1)
      } else m.set(s, cur + 1)
    }
  }
}

export class IocCounter {
  /** distinct values one import collects; past it the import is recorded as capped (a static, so a test can lower it) */
  static limit = 50_000
  map = new Map<string, Ioc>()
  capped = false
  add(caseId: number, kind: Ioc['kind'], value: string | null | undefined, source: string, ts: number | null): void {
    if (!value) return
    const v = iocValue(kind, value)
    if (!v) return
    const key = kind + ':' + v
    const cur = this.map.get(key)
    if (cur) {
      cur.count++
      if (!cur.sources.includes(source) && cur.sources.length < 8) cur.sources.push(source)
      if (ts != null) {
        cur.firstSeen = cur.firstSeen == null ? ts : Math.min(cur.firstSeen, ts)
        cur.lastSeen = cur.lastSeen == null ? ts : Math.max(cur.lastSeen, ts)
      }
    } else if (this.map.size < IocCounter.limit) {
      this.map.set(key, { caseId, kind, value: v, sources: [source], firstSeen: ts, lastSeen: ts, count: 1 })
    } else this.capped = true
  }
}

async function hashFile(file: File, onProgress?: (done: number) => void, signal?: { aborted: boolean }): Promise<string> {
  const hasher = await createSHA256()
  hasher.init()
  const chunk = 4 * 1024 * 1024
  let offset = 0
  while (offset < file.size) {
    if (signal?.aborted) throw new Error('aborted')
    const buf = await file.slice(offset, Math.min(offset + chunk, file.size)).arrayBuffer()
    hasher.update(new Uint8Array(buf))
    offset += buf.byteLength
    onProgress?.(offset)
  }
  return hasher.digest('hex')
}

async function flushFacets(caseId: number, source: 'events' | 'mails', fc: FacetCounter): Promise<void> {
  const db = getDb()
  for (const [field, m] of fc.counts) {
    const existing = await db.facets.where('[caseId+source+field]').equals([caseId, source, field]).toArray()
    const byVal = new Map(existing.map((f) => [f.value, f]))
    const puts: Facet[] = []
    for (const [value, count] of m) {
      const ex = byVal.get(value)
      if (ex) puts.push({ ...ex, count: ex.count + count })
      else puts.push({ caseId, source, field, value, count })
    }
    await db.facets.bulkPut(puts)
  }
  if (fc.capped.size) {
    const key = `facets-capped-${caseId}`
    const prev = ((await db.kv.get(key))?.value as string[] | undefined) ?? []
    await db.kv.put({ key, value: Array.from(new Set([...prev, ...[...fc.capped].map((f) => `${source}:${f}`)])) })
  }
}

async function flushIocs(caseId: number, ic: IocCounter): Promise<void> {
  const db = getDb()
  const items = Array.from(ic.map.values())
  for (let i = 0; i < items.length; i += 500) {
    const slice = items.slice(i, i + 500)
    const keys = slice.map((x) => [caseId, x.kind, x.value] as [number, string, string])
    // versions before kept no case in a URL: the same indicator stored by one is found in lower case
    const folded = slice.filter((x) => x.kind === 'url' && x.value !== x.value.toLowerCase()).map((x) => [caseId, x.kind, x.value.toLowerCase()] as [number, string, string])
    const existing = await db.iocs
      .where('[caseId+kind+value]')
      .anyOf([...keys, ...folded])
      .toArray()
    const byKey = new Map(existing.map((e) => [e.kind + ':' + e.value, e]))
    const puts: Ioc[] = slice.map((x) => {
      const ex = byKey.get(x.kind + ':' + x.value) ?? (x.kind === 'url' ? byKey.get(x.kind + ':' + x.value.toLowerCase()) : undefined)
      if (!ex) return x
      return {
        ...ex,
        count: ex.count + x.count,
        sources: Array.from(new Set([...ex.sources, ...x.sources])).slice(0, 8),
        firstSeen: ex.firstSeen == null ? x.firstSeen : x.firstSeen == null ? ex.firstSeen : Math.min(ex.firstSeen, x.firstSeen),
        lastSeen: ex.lastSeen == null ? x.lastSeen : x.lastSeen == null ? ex.lastSeen : Math.max(ex.lastSeen, x.lastSeen),
      }
    })
    await db.iocs.bulkPut(puts)
  }
}

function accumulateEvent(caseId: number, row: Record<string, unknown>, fc: FacetCounter, ic: IocCounter): void {
  for (const f of EVENT_FACETS) fc.add(f, row[f])
  const ts = typeof row.ts === 'number' ? row.ts : null
  const prov = String(row.provider ?? '')
  for (const f of ['ipAddress', 'destinationIp', 'sourceIp']) {
    const v = row[f]
    if (typeof v === 'string' && isPublicIp(v)) ic.add(caseId, 'ip', v, `event:${row.eventId}`, ts)
  }
  if (typeof row.query === 'string' && row.query.includes('.')) ic.add(caseId, 'domain', row.query, 'sysmon-dns', ts)
  if (typeof row.destinationHostname === 'string' && row.destinationHostname.includes('.')) ic.add(caseId, 'domain', row.destinationHostname, 'sysmon-net', ts)
  for (const h of hashesFromSysmon(row.hashes)) ic.add(caseId, 'hash', h, `sysmon:${row.eventId}`, ts)
  if (typeof row.url === 'string' && /^https?:\/\/(?![+*]|localhost|127\.)[a-z0-9.-]+(?::\d+)?(?:\/|$)/i.test(row.url)) ic.add(caseId, 'url', row.url, prov, ts)
}

function accumulateMail(caseId: number, m: MailRow, fc: FacetCounter, ic: IocCounter): void {
  for (const f of MAIL_FACETS) {
    if (f === 'attExt')
      fc.add(
        f,
        (m.attachments ?? []).map((a) => a.realExt || a.ext || '?'),
      )
    else if (f === 'riskBand') fc.add(f, m.risk >= 80 ? 'critical' : m.risk >= 60 ? 'high' : m.risk >= 40 ? 'medium' : m.risk >= 20 ? 'low' : 'clean')
    else fc.add(f, (m as Record<string, unknown>)[f])
  }
  const ts = m.date ?? null
  if (m.originIp && isPublicIp(m.originIp)) ic.add(caseId, 'ip', m.originIp, 'mail-origin', ts)
  if (m.fromAddr) ic.add(caseId, 'email', m.fromAddr, 'mail-from', ts)
  if (m.fromRegistrable) ic.add(caseId, 'domain', m.fromRegistrable, 'mail-from', ts)
  for (const u of m.urls ?? []) {
    if (u.scheme === 'http' || u.scheme === 'https' || !u.scheme) {
      ic.add(caseId, 'url', u.normalized || u.url, 'mail-url', ts)
      if (u.domain && !/^\d+\.\d+\.\d+\.\d+$/.test(u.domain)) ic.add(caseId, 'domain', u.domain, 'mail-url', ts)
      else if (u.domain && isPublicIp(u.domain)) ic.add(caseId, 'ip', u.domain, 'mail-url', ts)
    }
  }
  for (const a of m.attachments ?? []) if (a.sha256) ic.add(caseId, 'hash', a.sha256, 'attachment', ts)
}

/** Facets and indicators are accumulated during ingestion; after evidence removal they are recomputed
 * from the rows that remain, keeping the reputation results already obtained for surviving indicators. */
async function rebuild(caseId: number): Promise<void> {
  const db = getDb()
  const fcEvents = new FacetCounter()
  const fcMails = new FacetCounter()
  const ic = new IocCounter()
  let rows = 0
  await db.events
    .where('caseId')
    .equals(caseId)
    .each((row) => {
      accumulateEvent(caseId, row as unknown as Record<string, unknown>, fcEvents, ic)
      rows++
    })
  await db.mails
    .where('caseId')
    .equals(caseId)
    .each((m) => {
      accumulateMail(caseId, m, fcMails, ic)
      rows++
    })
  const old = await db.iocs.where('caseId').equals(caseId).toArray()
  const checked = new Map(old.filter((i) => i.checkedAt).map((i) => [i.kind + ':' + i.value, i]))
  for (const x of ic.map.values()) {
    // a URL checked by a version that kept no case is found under its lower-case form
    const o = checked.get(x.kind + ':' + x.value) ?? (x.kind === 'url' ? checked.get(x.kind + ':' + x.value.toLowerCase()) : undefined)
    if (o) Object.assign(x, { reputation: o.reputation, verdict: o.verdict, tags: o.tags, checkedAt: o.checkedAt })
  }
  await db.transaction('rw', [db.facets, db.iocs], async () => {
    await db.facets.where('caseId').equals(caseId).delete()
    await db.iocs.where('caseId').equals(caseId).delete()
  })
  await flushFacets(caseId, 'events', fcEvents)
  await flushFacets(caseId, 'mails', fcMails)
  await flushIocs(caseId, ic)
  // every indicator of the case was counted again, so what an earlier import left out is resolved or replaced
  if (ic.capped) await db.kv.put({ key: `iocs-capped-${caseId}`, value: { limit: IocCounter.limit, files: [], rebuilt: true } satisfies IocsCapped })
  else await db.kv.delete(`iocs-capped-${caseId}`)
  post({ type: 'rebuilt', rows, iocs: ic.map.size })
}

/** Record that an import stopped collecting indicators, for the Indicators page, and say so in the console. */
async function noteIocsCapped(caseId: number, file: string): Promise<void> {
  const db = getDb()
  const key = `iocs-capped-${caseId}`
  const prev = (await db.kv.get(key))?.value as IocsCapped | undefined
  await db.kv.put({ key, value: { ...prev, limit: IocCounter.limit, files: Array.from(new Set([...(prev?.files ?? []), file])) } satisfies IocsCapped })
  post({ type: 'log', level: 'warn', text: `indicators: collection stopped at ${IocCounter.limit.toLocaleString('en-US')} distinct values; later ones of this file are not in the Indicators list` })
}

function hashesFromSysmon(h: unknown): string[] {
  if (typeof h !== 'string') return []
  const out: string[] = []
  for (const part of h.split(',')) {
    const [k, v] = part.split('=')
    if (k && v && (k.trim().toUpperCase() === 'SHA256' || k.trim().toUpperCase() === 'MD5' || k.trim().toUpperCase() === 'SHA1')) out.push(v.trim())
  }
  return out
}

async function ingest(req: IngestRequest): Promise<void> {
  const db = getDb()
  const { caseId, evidenceId, file, kind } = req
  const abort = { aborted: false }
  let lastReport = 0
  // A large file was uploaded in chunks before this worker started and hashed on the way, so it
  // is neither read nor sent a second time here.
  let sha256 = req.uploadSha256 ?? ''
  if (!sha256) {
    post({ type: 'phase', phase: 'hashing' })
    sha256 = await hashFile(
      file,
      (done) => {
        const now = Date.now()
        if (now - lastReport > 150 || done === file.size) {
          lastReport = now
          post({ type: 'hash-progress', done, total: file.size })
        }
      },
      abort,
    )
  }
  post({ type: 'hash', sha256 })
  // a file read again is the file of the evidence it replaces, and is read whatever that holds
  const duplicate = req.replaces == null ? await duplicateEvidence(caseId, evidenceId, req.sourceName ?? file.name, kind, sha256) : undefined
  if (duplicate) {
    await db.evidence.delete(evidenceId)
    // an engine that was skipped then (busy, over a limit) did not look at this file: say which
    const skippedEngines = ((duplicate.stats?.engines as { engine?: string; status?: string }[] | undefined) ?? [])
      .filter((e) => e.status && e.status !== 'parsed')
      .map((e) => String(e.engine ?? 'engine'))
    post({ type: 'duplicate', evidenceId: duplicate.id, skippedEngines })
    return
  }
  await db.evidence.update(evidenceId, { sha256Client: sha256, status: req.parseInBrowser ? 'parsing' : 'uploading' })

  if (!req.parseInBrowser) post({ type: 'phase', phase: 'uploading' })
  const form = new FormData()
  if (req.uploadId) form.append('uploadId', req.uploadId)
  else form.append('file', file, file.name)
  form.append('sourceName', req.sourceName ?? file.name)
  form.append('raw', req.includeRaw ? '1' : '0')
  if (req.readFileSystem) form.append('filesystem', '1')
  // the mail reader has no dates to read this way
  if (req.dates && kind !== 'mail') form.append('dates', JSON.stringify(req.dates))
  if (kind !== 'evtx')
    form.append(
      'settings',
      JSON.stringify({
        internalDomains: req.settings.internalDomains,
        brands: req.settings.brands,
        vipNames: req.settings.vipNames,
        trustedSenders: req.settings.trustedSenders ?? [],
        trustedArcSealers: req.settings.trustedArcSealers ?? [],
      }),
    )

  const fc = new FacetCounter()
  const mailFc = new FacetCounter()
  const ic = new IocCounter()
  let batch: Record<string, unknown>[] = []
  let batchType: 'event' | 'mail' = 'event'
  let inserted = 0
  const st = { meta: null as Record<string, unknown> | null, done: null as Record<string, unknown> | null, errorMsg: null as string | null }
  let lastProgress = 0

  // Findings an engine produced on the server name their rows by record identity; the ids those
  // rows get here are only known once they are inserted, so the index is built on the way in,
  // and only when the server said an engine would run.
  const engineFindings: EngineFinding[] = []
  const engineSummaries: Record<string, unknown>[] = []
  const refIndex = new Map<string, number>()
  const wantRefs = () => Array.isArray(st.meta?.engines) && (st.meta!.engines as unknown[]).length > 0
  // cloud records the case already holds (an earlier export of the same audit or sign-in log)
  let duplicates = 0
  const flushEvents = async () => {
    if (!batch.length) return
    let rows = batch as EventRow[]
    batch = []
    const keyed = rows.filter((r) => r.recordKey)
    if (keyed.length) {
      const found = db.events.where('[caseId+recordKey]').anyOf(keyed.map((r) => [caseId, r.recordKey!]))
      // the records of the evidence a file read again replaces are not records the case keeps
      const replaces = req.replaces
      const held = new Set(((await (replaces == null ? found : found.filter((e) => e.evidenceId !== replaces)).keys()) as unknown as [number, string][]).map((k) => k[1]))
      if (held.size) {
        const before = rows.length
        rows = rows.filter((r) => !r.recordKey || !held.has(r.recordKey))
        duplicates += before - rows.length
      }
      // counted now that the row is known to be written, so a record skipped adds no facet or indicator
      for (const r of rows) if (r.recordKey) accumulateEvent(caseId, r as unknown as Record<string, unknown>, fc, ic)
      if (!rows.length) return
    }
    if (wantRefs()) {
      const ids = (await db.events.bulkAdd(rows, { allKeys: true })) as number[]
      rows.forEach((row, i) => {
        const r = row as unknown as Record<string, unknown>
        if (r.recordId != null) refIndex.set(refKey(r), ids[i])
      })
    } else {
      await db.events.bulkAdd(rows)
    }
    inserted += rows.length
  }
  const flushMails = async () => {
    if (!batch.length) return
    const rows = batch
    batch = []
    const mails: MailRow[] = []
    const bodies: Omit<MailBody, 'mailId'>[] = []
    for (const r of rows) {
      const { bodyText, bodyHtml, headersText, visibleText, attachmentText, ...rest } = r as Record<string, unknown>
      mails.push(rest as MailRow)
      bodies.push({
        caseId,
        bodyText: (bodyText as string) ?? null,
        bodyHtml: (bodyHtml as string) ?? null,
        headersText: (headersText as string) ?? null,
        visibleText: (visibleText as string) ?? null,
        ...(attachmentText ? { attachmentText: attachmentText as string } : {}),
      })
    }
    const keys = (await db.mails.bulkAdd(mails, { allKeys: true })) as number[]
    const bodyRows: MailBody[] = bodies.map((b, i) => ({ ...b, mailId: keys[i] }))
    await db.mailBodies.bulkPut(bodyRows)
    const atts: AttachmentRow[] = []
    const urls: UrlRow[] = []
    mails.forEach((m, i) => {
      const mailId = keys[i]
      for (const a of m.attachments ?? []) {
        atts.push({ ...a, details: undefined, caseId, mailId, evidenceId, mailSubject: m.subject, fromAddr: m.fromAddr, date: m.date })
      }
      for (const u of m.urls ?? []) urls.push({ ...u, caseId, mailId, evidenceId })
    })
    if (atts.length) await db.attachments.bulkAdd(atts)
    if (urls.length) await db.urls.bulkAdd(urls)
    inserted += mails.length
  }

  const onRow = async (row: Record<string, unknown>) => {
    const type = row.type
    if (type === 'meta') {
      st.meta = row
      post({ type: 'meta', meta: row })
      if (kind === 'evtx' && !req.parseInBrowser && Array.isArray(row.engines) && (row.engines as unknown[]).length === 0) {
        post({ type: 'log', level: 'info', text: 'no detection engine on this server (Hayabusa not installed); only the rules run from the browser apply' })
      }
      await db.evidence.update(evidenceId, { status: 'parsing', format: String(row.format ?? ''), sha256Server: req.parseInBrowser ? undefined : String(row.sha256 ?? '') })
      post({ type: 'phase', phase: 'parsing' })
      return
    }
    if (type === 'done') {
      st.done = row
      return
    }
    if (type === 'finding') {
      delete row.type
      engineFindings.push(row as unknown as EngineFinding)
      return
    }
    if (type === 'engine') {
      delete row.type
      engineSummaries.push(row)
      const status = String(row.status ?? '')
      post({ type: 'log', level: status === 'parsed' ? 'info' : 'warn', text: `${row.engine}: ${row.findings} finding(s) in ${row.seconds}s${row.reason ? ' - ' + row.reason : ''}` })
      return
    }
    if (type === 'error') {
      st.errorMsg = String(row.error ?? 'unknown error')
      post({ type: 'log', level: 'err', text: `server: ${st.errorMsg}` })
      return
    }
    delete row.type
    row.caseId = caseId
    row.evidenceId = evidenceId
    if (type === 'event' || type === 'mail') {
      if (batch.length && type !== batchType) {
        if (batchType === 'event') await flushEvents()
        else await flushMails()
      }
      batchType = type
    }
    if (type === 'event') {
      if (!row.recordKey) accumulateEvent(caseId, row, fc, ic)
      batch.push(row)
      if (batch.length >= BATCH) await flushEvents()
    } else if (type === 'mail') {
      accumulateMail(caseId, row as unknown as MailRow, mailFc, ic)
      batch.push(row)
      if (batch.length >= 200) await flushMails()
    }
    const now = Date.now()
    if (now - lastProgress > 200) {
      lastProgress = now
      post({ type: 'progress', rows: inserted + batch.length })
    }
  }

  try {
    if (req.parseInBrowser) st.done = await parseHere(req, onRow)
    else await streamNdjson(`/api/ingest/${kind}`, form, onRow, { onBytes: (n) => post({ type: 'bytes', bytes: n }) })
    if (!st.done) throw new Error('Ingestion stream ended before its completion record; imported rows may be partial')
    // the server counts the rows it sent; a stream that lost some on the way is not a complete import
    const emitted = Number(st.done.emitted)
    const received = inserted + duplicates + batch.length
    if (Number.isFinite(emitted) && emitted !== received && !st.errorMsg) st.errorMsg = `the server sent ${emitted} rows and ${received} arrived; the import is incomplete`
    if (batchType === 'event') await flushEvents()
    else await flushMails()
    const parsed = (st.done?.stats as Record<string, unknown> | undefined) ?? undefined
    // the repeats the server dropped in this upload and the records the case already held, as one count
    const stats = duplicates && parsed ? { ...parsed, duplicates: Number(parsed.duplicates ?? 0) + duplicates } : parsed
    post({ type: 'progress', rows: inserted })
    post({ type: 'log', level: 'info', text: 'writing facets and indicators…' })
    await flushFacets(caseId, 'events', fc)
    await flushFacets(caseId, 'mails', mailFc)
    await flushIocs(caseId, ic)
    if (ic.capped) await noteIocsCapped(caseId, req.sourceName ?? file.name)
    // parsed here: the digest of the bytes the parser read stands where the server's would
    const serverHash = req.parseInBrowser ? '' : (st.done?.sha256 as string) || (st.meta?.sha256 as string) || ''
    const parsedHash = req.parseInBrowser ? String(st.done?.sha256 ?? '') : serverHash
    const integrity = parsedHash ? (parsedHash === sha256 ? 'verified' : 'mismatch') : 'pending'
    await db.evidence.update(evidenceId, {
      parsedIn: req.parseInBrowser ? 'browser' : 'server',
      status: st.errorMsg ? 'error' : 'done',
      error: st.errorMsg ?? undefined,
      count: inserted,
      // the engine's own account of its run sits with the parser statistics, where the evidence detail shows it
      stats: engineSummaries.length ? { ...(stats ?? {}), engines: engineSummaries } : stats,
      sha256Server: serverHash || undefined,
      integrity,
      progress: 1,
    })
    if (engineFindings.length) {
      // resolved here, where the index is; stored by the main thread, which owns the case
      post({ type: 'findings', engine: String(engineFindings[0].engine ?? 'hayabusa'), findings: resolveEngineRefs(engineFindings, refIndex), summaries: engineSummaries })
    }
    post({ type: 'done', count: inserted, duplicates: Number(stats?.duplicates ?? 0), stats: stats ?? null, sha256, sha256Server: serverHash, integrity, error: st.errorMsg })
  } catch (e) {
    const msg = (e as Error).message || String(e)
    try {
      if (batchType === 'event') await flushEvents()
      else await flushMails()
    } catch {
      /* ignore */
    }
    // A truncated stream still commits the rows it received, so the facets and indicators derived
    // from them have to be written too. Without this the rows exist while the facet and IOC tables
    // hold nothing for them, and no rebuild is scheduled. Failures here must not mask the original.
    try {
      await flushFacets(caseId, 'events', fc)
      await flushFacets(caseId, 'mails', mailFc)
      await flushIocs(caseId, ic)
      if (ic.capped) await noteIocsCapped(caseId, req.sourceName ?? file.name)
    } catch {
      /* the original error is the one worth reporting */
    }
    await db.evidence.update(evidenceId, { status: 'error', error: msg, count: inserted })
    post({ type: 'error', error: msg, count: inserted })
  }
}

/** An integer past 2^53 is stored as the number the server path stores; `raw` keeps its digits. */
function storable(v: unknown): unknown {
  if (v instanceof BigInteger) return Number(v.digits)
  if (Array.isArray(v)) return v.map(storable)
  if (v && typeof v === 'object') {
    for (const k of Object.keys(v)) (v as Record<string, unknown>)[k] = storable((v as Record<string, unknown>)[k])
  }
  return v
}

/**
 * The whole file read once more, in order, into a second digest: the rows then come from exactly
 * the bytes whose SHA-256 identifies the evidence (the file on disk could change in between).
 */
function hashing(src: ByteSource, update: (b: Uint8Array) => void): ByteSource & { next: number } {
  const out = {
    size: src.size,
    next: 0,
    read: async (start: number, end: number) => {
      const b = await src.read(start, end)
      if (start !== out.next) throw new Error('the EVTX reader skipped bytes: the file cannot be verified')
      update(b)
      out.next = start + b.length
      return b
    },
  }
  return out
}

/** Parse an EVTX file here and feed its rows to onRow as the server's stream would; returns its "done" record. */
async function parseHere(req: IngestRequest, onRow: (row: Record<string, unknown>) => Promise<void>): Promise<Record<string, unknown>> {
  const name = req.sourceName ?? req.file.name
  const decoder = await loadEvtxDecoder()
  const hasher = await createSHA256()
  hasher.init()
  const src = hashing(blobSource(req.file), (b) => hasher.update(b))
  const stats = new Stats()
  await onRow({ type: 'meta', format: 'evtx', name, size: req.file.size, includeRaw: req.includeRaw, engines: [], parser: 'browser' })
  post({ type: 'log', level: 'info', text: 'parsed in this browser: the file is not uploaded; server-side engines (Hayabusa) do not run on it' })
  let emitted = 0
  let lastBytes = 0
  try {
    for await (const row of readEvtx(src, decoder, {
      sourceFile: name,
      stats,
      includeRaw: req.includeRaw,
      onBytes: (done) => {
        const now = Date.now()
        if (now - lastBytes > 200) {
          lastBytes = now
          post({ type: 'bytes', bytes: done })
        }
      },
    })) {
      await onRow({ ...(storable(row) as Record<string, unknown>), type: 'event' })
      emitted++
    }
  } catch (e) {
    // the file is not an event log the decoder reads: said as the server says it, with what was read
    stats.errors++
    await onRow({ type: 'error', error: (e as Error).message, emitted })
  }
  if (src.next < src.size)
    hasher.update(
      await req.file
        .slice(src.next)
        .arrayBuffer()
        .then((b) => new Uint8Array(b)),
    )
  const out = stats.toDict()
  out.files = [] as unknown[]
  return { type: 'done', format: 'evtx', stats: out, emitted, sha256: hasher.digest('hex'), parser: 'browser' }
}

ctx.onmessage = async (ev: MessageEvent<WorkerRequest>) => {
  const req = ev.data
  try {
    if (req.cmd === 'hash') {
      const sha256 = await hashFile(req.file, (done) => post({ type: 'hash-progress', done, total: req.file.size }))
      post({ type: 'hash', sha256, jobId: req.jobId })
    } else if (req.cmd === 'ingest') {
      if (req.token) setApiToken(req.token)
      await ingest(req)
    } else if (req.cmd === 'rebuild') {
      await rebuild(req.caseId)
    }
  } catch (e) {
    post({ type: 'error', error: (e as Error).message || String(e) })
  }
}
