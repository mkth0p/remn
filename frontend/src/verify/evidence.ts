/**
 * The quoted records against the reader's own copy of the evidence, read in the page and sent
 * nowhere. A file is recognised by its SHA-256, which the signed content states. Then each record
 * quoted from it is read again where the format allows:
 *
 * - an event log (.evtx) is decoded again and the record compared field by field;
 * - a text export or log (JSON, CSV, access logs) is searched for the record's own line or object,
 *   and the quoted values are looked for in it, since REMN renames and rewrites some of them;
 * - a message (.eml, .mbox) has its headers read again and compared;
 * - a file inside a .zip is taken out first, and its own SHA-256 checked.
 *
 * Any other format is only recognised: the page says the file is the right one, and the reader opens
 * the record with a tool of theirs.
 */
import { createSHA256 } from 'hash-wasm'
import { blobSource, readEvtx } from '../parsers/evtx/readEvtx'
import type { EvtxDecoder } from '../parsers/evtx/decoder'
import type { Payload, QuotedRecord } from '../data/verifiable/format'
import type { Row } from './check'

/**
 * same: read again, and every quoted field equal. found: it is there, with some quoted fields
 * written another way or not compared. differs: it is there and says something else. missing: the file does not hold
 * it. unread: the file is the right one, and this page does not read its format.
 */
export type RecordState = 'same' | 'found' | 'differs' | 'missing' | 'unread'
export interface RecordCheck {
  state: RecordState
  /** quoted fields the file says otherwise: name, as quoted, as read */
  differences?: [field: string, quoted: string, read: string][]
  /** quoted values not found word for word (their field names) */
  absent?: string[]
  /** quoted values looked for */
  looked?: number
  /** quoted fields this page did not compare: worked out by REMN, or held in a part of the file it does not read */
  uncompared?: string[]
}
export type Unread = 'format' | 'zip64' | 'encrypted' | 'member' | 'member-hash' | 'error'
export interface FileCheck {
  name: string
  sha256: string
  /** the evidence file it is, or the file inside one; null when the report knows no file with this SHA-256 */
  is: string | null
  records: Map<number, RecordCheck>
  /** why records of it were not read */
  unread?: { why: Unread; what: string }
}

export async function sha256Of(blob: Blob, onBytes?: (done: number) => void): Promise<string> {
  const h = await createSHA256()
  h.init()
  const step = 8 * 1024 * 1024
  for (let at = 0; at < blob.size; at += step) {
    h.update(new Uint8Array(await blob.slice(at, at + step).arrayBuffer()))
    onBytes?.(Math.min(blob.size, at + step))
  }
  return h.digest('hex')
}

type Wanted = { n: number; rec: QuotedRecord }

// ---------------------------------------------------------------------------
// event logs
// ---------------------------------------------------------------------------

const norm = (v: unknown): string => {
  if (v == null || v === '') return ''
  if (Array.isArray(v)) return JSON.stringify(v.map(norm))
  if (typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype)
    return JSON.stringify(
      Object.entries(v as Row)
        .map(([k, x]) => [k, norm(x)])
        .filter(([, x]) => x !== '')
        .sort(([a], [b]) => (a < b ? -1 : 1)),
    )
  // the decoder keeps a number past 2^53 whole, the case as text or as the nearest number
  return String(v)
}
const equal = (a: unknown, b: unknown) => {
  const [x, y] = [norm(a), norm(b)]
  if (x === y) return true
  return x !== '' && y !== '' && Number.isFinite(Number(x)) && Number(x) === Number(y)
}
const shown = (v: unknown) => (typeof v === 'string' ? v : (JSON.stringify(v) ?? '')).slice(0, 300)

export function compareEvent(quoted: Row, read: Row): RecordCheck {
  const differences: NonNullable<RecordCheck['differences']> = []
  for (const [k, v] of Object.entries(quoted)) {
    if (equal(v, read[k])) continue
    if (k === 'data' && v && typeof v === 'object') {
      const other = (read.data ?? {}) as Row
      for (const [d, x] of Object.entries(v as Row)) if (!equal(x, other[d])) differences.push([`data.${d}`, shown(x), shown(other[d])])
    } else differences.push([k, shown(v), shown(read[k])])
  }
  return differences.length ? { state: 'differs', differences } : { state: 'same' }
}

const eventKey = (id: unknown, channel: unknown, computer: unknown) => `${String(id)}|${String(channel ?? '').toLowerCase()}|${String(computer ?? '').toLowerCase()}`

async function readEventLog(blob: Blob, wanted: Wanted[], decoder: EvtxDecoder, onBytes?: (done: number) => void): Promise<Map<number, RecordCheck>> {
  const out = new Map<number, RecordCheck>(wanted.map((w) => [w.n, { state: 'missing' }]))
  const by = new Map<string, Wanted[]>()
  for (const w of wanted) {
    const f = w.rec.fields
    const k = eventKey(f.recordId, f.channel, f.computer)
    by.set(k, [...(by.get(k) ?? []), w])
  }
  // a record whose computer or channel was altered is found by its number, and shown as different
  const byNumber = new Map<string, Wanted[]>()
  for (const w of wanted) byNumber.set(String(w.rec.fields.recordId), [...(byNumber.get(String(w.rec.fields.recordId)) ?? []), w])
  for await (const row of readEvtx(blobSource(blob), decoder, { includeRaw: true, sourceFile: '', onBytes })) {
    const exact = by.get(eventKey(row.recordId, row.channel, row.computer))
    for (const w of exact ?? byNumber.get(String(row.recordId)) ?? []) {
      const now = out.get(w.n)!
      if (now.state === 'same' || (!exact && now.state === 'differs')) continue
      out.set(w.n, compareEvent(w.rec.fields, row as unknown as Row))
    }
  }
  return out
}

// ---------------------------------------------------------------------------
// text exports and logs
// ---------------------------------------------------------------------------

/** Every value of a record, by the name of its field; JSON written inside a string is opened too. */
function leaves(v: unknown, name = '', out: [string, string][] = [], depth = 0): [string, string][] {
  if (v == null || depth > 8) return out
  if (typeof v === 'string' && /^\s*[[{]/.test(v)) {
    try {
      return leaves(JSON.parse(v), name, out, depth + 1)
    } catch {
      /* a value that only starts like JSON */
    }
  }
  if (Array.isArray(v)) for (const x of v) leaves(x, name, out, depth + 1)
  else if (typeof v === 'object') for (const [k, x] of Object.entries(v)) leaves(x, name ? `${name}.${k}` : k, out, depth + 1)
  else out.push([name, String(v)])
  return out
}

export function csvRows(text: string): string[][] {
  const rows: string[][] = []
  let row: string[] = []
  let at = text.charCodeAt(0) === 0xfeff ? 1 : 0
  const comma = /^[^\n]*;/.test(text.slice(at, at + 4000)) && !/^[^\n]*,/.test(text.slice(at, at + 4000)) ? ';' : ','
  while (at < text.length) {
    let cell = ''
    if (text[at] === '"') {
      at++
      for (;;) {
        const q = text.indexOf('"', at)
        if (q < 0) {
          cell += text.slice(at)
          at = text.length
          break
        }
        cell += text.slice(at, q)
        at = q + 1
        if (text[at] !== '"') break
        cell += '"'
        at++
      }
    }
    let end = at
    while (end < text.length && text[end] !== comma && text[end] !== '\n') end++
    row.push(cell + text.slice(at, end).replace(/\r$/, ''))
    if (text[end] !== comma) {
      rows.push(row)
      row = []
    }
    at = end + 1
  }
  if (row.length) rows.push(row)
  return rows
}

/** The records of an export: its JSON objects, its CSV rows or its lines, each as the text of its values. */
export function segments(text: string): string[] {
  const start = text.replace(/^\ufeff/, '').trimStart()
  const flat = (v: unknown) =>
    leaves(v)
      .map(([, x]) => x)
      .join('\n')
      .toLowerCase()
  if (start.startsWith('[') || start.startsWith('{')) {
    try {
      const parsed = JSON.parse(start) as unknown
      const lists = Array.isArray(parsed) ? [parsed] : Object.values(parsed as Row).filter(Array.isArray)
      return (lists.length ? lists.flat() : [parsed]).map(flat)
    } catch {
      return start.split('\n').flatMap((l) => {
        try {
          return l.trim() ? [flat(JSON.parse(l))] : []
        } catch {
          return []
        }
      })
    }
  }
  const head = start.slice(0, start.indexOf('\n') < 0 ? undefined : start.indexOf('\n'))
  if (/^"?[\w .()-]+"?([,;]"?[\w .()-]+"?)+\r?$/.test(head)) return csvRows(start).slice(1).map(flat)
  return start.toLowerCase().split(/\r?\n/)
}

/** Fields of an event that only repeat others in words, or number it. */
const WORDING = new Set(['data', 'ts', 'tsIso', 'recordKey', 'recordId', 'level', 'levelName', 'provider', 'channel', 'category', 'description', 'summary', 'message', 'artifactType'])

const MONTHS = 'jan feb mar apr may jun jul aug sep oct nov dec'.split(' ')
/** The times a record states, read as UTC when it names no zone. */
export function timesIn(text: string): number[] {
  const out: number[] = []
  for (const m of text.matchAll(/(\d{4})-(\d{2})-(\d{2})[t \t](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3})\d*)?)?\s*(z|[+-]\d{2}:?\d{2})?/gi)) {
    const zone = m[8] && !/z/i.test(m[8]) ? (m[8][0] === '-' ? -1 : 1) * (Number(m[8].slice(1, 3)) * 60 + Number(m[8].slice(-2))) : 0
    out.push(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] ?? 0), Number((m[7] ?? '0').padEnd(3, '0'))) - zone * 60_000)
  }
  for (const m of text.matchAll(/(\d{2})\/([a-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})/gi))
    out.push(Date.UTC(+m[3], MONTHS.indexOf(m[2].toLowerCase()), +m[1], +m[4], +m[5], +m[6]) - (m[7] === '-' ? -1 : 1) * (+m[8] * 60 + +m[9]) * 60_000)
  return out
}

/** The values a record is looked for by: what the export itself said, kept under `data`, and who did what from where. */
const MAIN = ['ipAddress', 'user', 'operation', 'targetUser', 'subjectUser', 'computer', 'path', 'status', 'commandLine', 'image', 'query']
function quotedValues(rec: QuotedRecord): [string, string][] {
  const f = rec.fields
  const own = leaves(f.data ?? {}, 'data')
  const main = MAIN.flatMap((k) => leaves(f[k], k))
  const seen = new Set<string>()
  return [...main, ...own].filter(([, v]) => v.length >= 3 && !/^(true|false|null|none)$/i.test(v) && !seen.has(v.toLowerCase()) && !!seen.add(v.toLowerCase()))
}

export function readText(text: string, wanted: Wanted[]): Map<number, RecordCheck> {
  const all = segments(text)
  const out = new Map<number, RecordCheck>()
  for (const { n, rec } of wanted) {
    const values = quotedValues(rec)
    const id = rec.at.kind === 'cloud' ? rec.at.id.toLowerCase() : null
    let candidates = id ? all.filter((s) => s.includes(id)) : []
    // no identity of its own: the records that hold its longest value, which is the rarest
    if (!id) for (const [, v] of [...values].sort((a, b) => b[1].length - a[1].length).slice(0, 12)) if ((candidates = all.filter((s) => s.includes(v.toLowerCase()))).length) break
    const ts = typeof rec.fields.ts === 'number' ? rec.fields.ts : null
    const uncompared = Object.keys(rec.fields).filter(
      (k) => rec.fields[k] != null && !MAIN.includes(k) && !WORDING.has(k) && !values.some(([, v]) => v.toLowerCase() === String(rec.fields[k]).toLowerCase()),
    )
    let best: { check: RecordCheck; score: number } | null = null
    for (const s of candidates.slice(0, 5000)) {
      const absent = values.filter(([, v]) => !s.includes(v.toLowerCase())).map(([k]) => k)
      const times = ts == null ? [] : timesIn(s)
      const timed = times.some((t) => Math.abs(t - ts!) <= 1000)
      const score = values.length - absent.length + (timed ? 1 : 0)
      if (best && best.score >= score) continue
      // a time in the record that is not the quoted one is a difference only when none is
      if (times.length && !timed) absent.push('ts')
      best = {
        check: {
          state: !absent.length && !uncompared.length ? 'same' : absent.includes('ts') || absent.length * 2 > values.length ? 'differs' : 'found',
          absent: [...new Set(absent)],
          looked: values.length,
          uncompared,
        },
        score,
      }
    }
    out.set(n, best?.check ?? { state: 'missing' })
  }
  return out
}

// ---------------------------------------------------------------------------
// messages
// ---------------------------------------------------------------------------

function decodeWords(s: string): string {
  return s.replace(/(=\?[^?]+\?[bq]\?[^?]*\?=)\s+(?==\?)/gi, '$1').replace(/=\?([^?*]+)(?:\*[^?]*)?\?([bq])\?([^?]*)\?=/gi, (whole, charset: string, enc: string, body: string) => {
    try {
      const bin = enc.toLowerCase() === 'b' ? atob(body) : body.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
      return new TextDecoder(charset).decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)))
    } catch {
      return whole
    }
  })
}

export function headersOf(message: string): Map<string, string> {
  const end = /\r?\n\r?\n/.exec(message)
  const out = new Map<string, string>()
  for (const line of message
    .slice(0, end?.index)
    .replace(/\r?\n[ \t]+/g, ' ')
    .split(/\r?\n/)) {
    const m = /^([\w-]+):\s*(.*)$/.exec(line)
    if (m && !out.has(m[1].toLowerCase())) out.set(m[1].toLowerCase(), decodeWords(m[2]).trim())
  }
  return out
}

const flat = (s: unknown) =>
  String(s ?? '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
export function compareMessage(quoted: Row, h: Map<string, string>): RecordCheck {
  const differences: NonNullable<RecordCheck['differences']> = []
  const differ = (field: string, header: string) => differences.push([field, shown(quoted[field]), h.get(header) ?? ''])
  if (flat(quoted.subject) !== flat(h.get('subject'))) differ('subject', 'subject')
  if (quoted.fromAddr && !flat(h.get('from')).includes(flat(quoted.fromAddr))) differ('fromAddr', 'from')
  if (quoted.fromName && !flat(h.get('from')).includes(flat(quoted.fromName))) differ('fromName', 'from')
  if (quoted.messageId && flat(quoted.messageId).replace(/[<>]/g, '') !== flat(h.get('message-id')).replace(/[<>]/g, '')) differ('messageId', 'message-id')
  const date = Date.parse((h.get('date') ?? '').replace(/\([^()]*\)/g, ''))
  if (typeof quoted.date === 'number' && Number.isFinite(date) && Math.abs(date - quoted.date) > 1000) differ('date', 'date')
  for (const k of ['to', 'cc'] as const) if (Array.isArray(quoted[k]) && (quoted[k] as { addr?: string }[]).some((a) => a.addr && !flat(h.get(k)).includes(a.addr.toLowerCase()))) differ(k, k)
  const uncompared = Object.keys(quoted).filter((k) => !['subject', 'fromAddr', 'fromName', 'messageId', 'date', 'dateIso', 'to', 'cc', 'folder'].includes(k))
  return differences.length ? { state: 'differs', differences, uncompared } : { state: uncompared.length ? 'found' : 'same', uncompared }
}

export function readMessages(text: string, wanted: Wanted[]): Map<number, RecordCheck> {
  const heads = (/^From /.test(text) ? text.split(/^From [^\n]*\n/m).slice(1) : [text]).map(headersOf)
  const out = new Map<number, RecordCheck>()
  for (const { n, rec } of wanted) {
    const id = flat(rec.fields.messageId).replace(/[<>]/g, '')
    const h = (id && heads.find((x) => flat(x.get('message-id')).replace(/[<>]/g, '') === id)) || (rec.at.kind === 'message' ? heads[rec.at.n - 1] : undefined)
    out.set(n, h ? compareMessage(rec.fields, h) : { state: 'missing' })
  }
  return out
}

// ---------------------------------------------------------------------------
// archives
// ---------------------------------------------------------------------------

class Stop extends Error {
  constructor(
    readonly why: Unread,
    readonly what: string,
  ) {
    super(why)
  }
}

export interface Member {
  name: string
  method: number
  flags: number
  packed: number
  size: number
  at: number
}
/** The files of a .zip, from its directory. */
export async function zipMembers(blob: Blob): Promise<Member[]> {
  const from = Math.max(0, blob.size - 65_557)
  const tail = new DataView(await blob.slice(from).arrayBuffer())
  let end = tail.byteLength - 22
  while (end >= 0 && tail.getUint32(end, true) !== 0x06054b50) end--
  if (end < 0) throw new Stop('format', '')
  const [count, size, at] = [tail.getUint16(end + 10, true), tail.getUint32(end + 12, true), tail.getUint32(end + 16, true)]
  if (count === 0xffff || size === 0xffffffff || at === 0xffffffff) throw new Stop('zip64', '')
  const dir = new DataView(await blob.slice(at, at + size).arrayBuffer())
  const out: Member[] = []
  for (let p = 0, i = 0; i < count && p + 46 <= dir.byteLength && dir.getUint32(p, true) === 0x02014b50; i++) {
    const n = dir.getUint16(p + 28, true)
    out.push({
      name: new TextDecoder().decode(new Uint8Array(dir.buffer, p + 46, n)),
      flags: dir.getUint16(p + 8, true),
      method: dir.getUint16(p + 10, true),
      packed: dir.getUint32(p + 20, true),
      size: dir.getUint32(p + 24, true),
      at: dir.getUint32(p + 42, true),
    })
    p += 46 + n + dir.getUint16(p + 30, true) + dir.getUint16(p + 32, true)
  }
  return out
}
async function takeOut(blob: Blob, m: Member): Promise<Blob> {
  if (m.flags & 1) throw new Stop('encrypted', m.name)
  if (m.method !== 0 && m.method !== 8) throw new Stop('format', m.name)
  const local = new DataView(await blob.slice(m.at, m.at + 30).arrayBuffer())
  const start = m.at + 30 + local.getUint16(26, true) + local.getUint16(28, true)
  const packed = blob.slice(start, start + m.packed)
  return m.method === 0 ? packed : new Response(packed.stream().pipeThrough(new DecompressionStream('deflate-raw'))).blob()
}
const path = (s: string) => s.replace(/\\/g, '/').replace(/^\/+/, '').toLowerCase()
function memberNamed(all: Member[], name: string): Member | undefined {
  const wanted = path(name)
  const exact = all.filter((m) => path(m.name) === wanted)
  if (exact.length === 1) return exact[0]
  const close = all.filter((m) => path(m.name).endsWith(`/${wanted}`) || wanted.endsWith(`/${path(m.name)}`))
  return close.length === 1 ? close[0] : undefined
}

// ---------------------------------------------------------------------------
// a file of the reader's
// ---------------------------------------------------------------------------

/** A text past this is not read whole in a page. */
const MAX_TEXT = 400 * 1024 * 1024
const starts = (b: Uint8Array, ...magic: number[]) => magic.every((x, i) => b[i] === x)

async function readRecords(blob: Blob, name: string, wanted: Wanted[], decoder: () => Promise<EvtxDecoder>, onBytes?: (done: number) => void): Promise<Map<number, RecordCheck>> {
  if (!wanted.length) return new Map()
  let bytes = blob
  let head = new Uint8Array(await blob.slice(0, 4096).arrayBuffer())
  if (starts(head, 0x1f, 0x8b)) {
    bytes = await new Response(blob.stream().pipeThrough(new DecompressionStream('gzip'))).blob()
    head = new Uint8Array(await bytes.slice(0, 4096).arrayBuffer())
  }
  if (starts(head, 0x45, 0x6c, 0x66, 0x46, 0x69, 0x6c, 0x65)) return readEventLog(bytes, wanted, await decoder(), onBytes)
  const utf16 = starts(head, 0xff, 0xfe) ? 'utf-16le' : starts(head, 0xfe, 0xff) ? 'utf-16be' : null
  if (bytes.size > MAX_TEXT || (!utf16 && head.includes(0))) throw new Stop('format', name)
  const text = new TextDecoder(utf16 ?? 'utf-8').decode(await bytes.arrayBuffer())
  return new Map([
    ...readText(
      text,
      wanted.filter((w) => w.rec.source === 'events'),
    ),
    ...readMessages(
      text,
      wanted.filter((w) => w.rec.source === 'mails'),
    ),
  ])
}

/** One file the reader gives, against the records the report quotes from it. */
export async function checkFile(file: Blob & { name: string }, p: Payload, decoder: () => Promise<EvtxDecoder>, onBytes?: (done: number, total: number) => void): Promise<FileCheck> {
  const bytes = (n: number) => onBytes?.(n, file.size)
  const sha256 = await sha256Of(file, bytes)
  const upload = p.evidence.find((e) => e.sha256 === sha256)
  const inner = p.files.find((f) => f.memberSha256 === sha256)
  const out: FileCheck = { name: file.name, sha256, is: upload?.name ?? (inner ? `${inner.name} › ${inner.member}` : null), records: new Map() }
  if (!out.is) return out
  const wanted = (match: (f: Payload['files'][number]) => boolean): Wanted[] => p.records.flatMap((rec, i) => (p.files[rec.file] && match(p.files[rec.file]) ? [{ n: i + 1, rec }] : []))
  const run = async (blob: Blob, name: string, list: Wanted[]) => {
    try {
      for (const [n, r] of await readRecords(blob, name, list, decoder, bytes)) out.records.set(n, r)
    } catch (e) {
      out.unread = e instanceof Stop ? { why: e.why, what: e.what } : { why: 'error', what: (e as Error).message }
      for (const w of list) if (!out.records.has(w.n)) out.records.set(w.n, { state: 'unread' })
    }
  }
  if (!upload) {
    await run(
      file,
      file.name,
      wanted((f) => f.memberSha256 === sha256),
    )
    return out
  }
  const here = wanted((f) => f.sha256 === sha256)
  const zipped = starts(new Uint8Array(await file.slice(0, 4).arrayBuffer()), 0x50, 0x4b)
  if (!zipped) {
    await run(file, file.name, here)
    return out
  }
  let members: Member[] = []
  try {
    members = await zipMembers(file)
  } catch (e) {
    out.unread = { why: e instanceof Stop ? e.why : 'error', what: file.name }
  }
  for (const [at, f] of p.files.entries()) {
    const list = here.filter((w) => w.rec.file === at)
    if (!list.length) continue
    const stop = (why: Unread) => {
      out.unread ??= { why, what: f.member ?? f.name }
      for (const w of list) out.records.set(w.n, { state: 'unread' })
    }
    const m = f.member ? memberNamed(members, f.member) : undefined
    if (!m) {
      stop('member')
      continue
    }
    try {
      const blob = await takeOut(file, m)
      if (f.memberSha256 && (await sha256Of(blob)) !== f.memberSha256) stop('member-hash')
      else await run(blob, f.member!, list)
    } catch (e) {
      stop(e instanceof Stop ? e.why : 'error')
    }
  }
  return out
}
