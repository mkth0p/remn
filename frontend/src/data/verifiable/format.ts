/**
 * The signed report file: what is signed, and how the file holds it (docs/verifiable-report.md).
 *
 * What is signed is the exact bytes of one JSON text, the payload. The file is an HTML page that
 * carries the payload (gzip, base64), the signature (ECDSA P-256 with SHA-256, DER, base64) and the
 * public key (SubjectPublicKeyInfo, base64), then the page that checks them (src/verify). That page
 * is not signed: it says so, and the file can be read by a checker obtained elsewhere or by openssl.
 */
import type { Rule } from '../../rules/engine'
import type { SettingsLike } from '../../rules/filter'
import type { Evidence, Severity } from '../../db/schema'
import type { TextAbout } from '../claims'
import type { RecordPlace } from '../recordKeys'
import type { ReportLanguage } from '../reportText'

export const FORMAT = 'remn-verifiable-report'
export const VERSION = 1

/** A file a quoted record was read from: an evidence file, or a file inside one. */
export interface QuotedFile {
  /** the evidence file, and its SHA-256 */
  name: string
  sha256: string | null
  /** the file inside it, and its own SHA-256 when it was taken at import */
  member?: string
  memberSha256?: string
}

/** A record as the case holds it. Its number in the claims is its place in the list, from 1. */
export interface QuotedRecord {
  source: 'events' | 'mails'
  /** index into files */
  file: number
  at: RecordPlace
  fields: Record<string, unknown>
  /** fields the case holds and this file leaves out on purpose */
  withheld?: string[]
}

/** Something a story or a chain says happened, with the record it starts at. */
export interface QuotedStep {
  title: string
  ts: number | null
  host?: string
  ip?: string
  /** 0: the record is no longer in the case */
  ref: number
}

interface ClaimBase {
  id: string
  /** the records it rests on, by number; 0 stands for one that is no longer in the case */
  refs: number[]
  /** how many it cites in the case, when more than are quoted */
  cited: number
}
export interface FindingClaim extends ClaimBase {
  kind: 'finding'
  title: string
  description?: string
  severity: Severity
  /** the analyst's decision */
  status: string
  ruleId: string
  source: 'events' | 'mails'
  ts: number | null
  entities: Record<string, string>
}
export interface TextClaim extends ClaimBase {
  kind: 'text'
  about: TextAbout | { kind: 'answer'; title: string } | { kind: 'timeline'; ts: number }
  text: string
  by?: 'analyst' | 'ai'
}
export interface SequenceClaim extends ClaimBase {
  kind: 'sequence'
  about: 'story' | 'chain'
  title: string
  steps: QuotedStep[]
}
/** A decision or a conclusion: a person's reading, which no check can settle. */
export interface JudgementClaim extends ClaimBase {
  kind: 'judgement'
  title: string
  decision: string
  text?: string
  by?: 'analyst' | 'ai'
  /** the claims it rests on */
  claims: string[]
}
export type SignedClaim = FindingClaim | TextClaim | SequenceClaim | JudgementClaim

export interface Payload {
  format: typeof FORMAT
  version: number
  /** when it was made, by the clock of the machine that made it */
  createdAt: string
  tool: { name: string; build: string }
  /** as the signer wrote it; only the key is proven */
  signer: { name: string; keyFingerprint: string }
  case: { name: string; analyst?: string }
  language: ReportLanguage
  report: { status: 'draft' | 'final'; html: string }
  evidence: (Pick<Evidence, 'name' | 'size' | 'kind'> & { sha256: string | null; complete: boolean })[]
  files: QuotedFile[]
  records: QuotedRecord[]
  /** the rules the findings name, as they were run, and the case settings those rules read */
  rules: Record<string, Rule>
  settings: SettingsLike
  claims: SignedClaim[]
}

export interface Envelope {
  /** the signed bytes */
  payload: Uint8Array<ArrayBuffer>
  /** DER */
  signature: Uint8Array<ArrayBuffer>
  /** SubjectPublicKeyInfo, DER */
  publicKey: Uint8Array<ArrayBuffer>
}

export function toBase64(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(bin)
}
export function fromBase64(text: string): Uint8Array<ArrayBuffer> {
  const bin = atob(text)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}
export const toHex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')

/** A payload past this is not opened: a small file can be made to unpack without end. */
export const MAX_PAYLOAD = 256 * 1024 * 1024

async function gzip(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await new Response(new Response(bytes).body!.pipeThrough(new CompressionStream('gzip'))).arrayBuffer())
}
export async function gunzip(bytes: Uint8Array<ArrayBuffer>, max = MAX_PAYLOAD): Promise<Uint8Array<ArrayBuffer>> {
  const reader = new Response(bytes).body!.pipeThrough(new DecompressionStream('gzip')).getReader()
  const parts: Uint8Array[] = []
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    size += value.length
    if (size > max) {
      await reader.cancel()
      throw new Error('the signed content is larger than this page opens')
    }
    parts.push(value)
  }
  const out = new Uint8Array(size)
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

const PARTS = ['payload', 'signature', 'key'] as const
const DATA_TYPE = 'application/octet-stream'

const escape = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

/**
 * The file. Its policy lets the page run its own script and nothing else, and reach no address: the
 * evidence a reader opens in it stays in it.
 */
export async function writeFile(env: Envelope, checker: string, title: string, language: ReportLanguage): Promise<string> {
  // the script stands in the page as text: it must not end its own element, and a page's line ends are always \n
  const script = checker
    .replace(/\r\n?/g, '\n')
    .replace(/<\/script/gi, '<\\/script')
    .replace(/<!--/g, '<\\!--')
  const hash = toBase64(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(script))))
  const data = { payload: toBase64(await gzip(env.payload)), signature: toBase64(env.signature), key: toBase64(env.publicKey) }
  const csp = `default-src 'none'; script-src 'sha256-${hash}' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'`
  return `<!DOCTYPE html>
<html lang="${language}">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)}</title>
</head>
<body>
<div id="checker"></div>
<noscript>This file checks itself with a script, which this browser does not run. The signature can be checked with openssl.</noscript>
${PARTS.map((p) => `<script type="${DATA_TYPE}" id="remn-${p}">${data[p]}</script>`).join('\n')}
<script>${script}</script>
</body>
</html>
`
}

export class NotAReport extends Error {}

/** The signed parts of a file, read as text: nothing in it runs. */
export async function readFile(html: string): Promise<Envelope> {
  const parts = [...html.matchAll(/<script type="application\/octet-stream" id="remn-([a-z]+)">([A-Za-z0-9+/=]+)<\/script>/g)]
  const part = (name: string) => {
    const found = parts.filter((m) => m[1] === name)
    // two payloads in one file: a reader could be shown one while the other is the one signed
    if (found.length !== 1) throw new NotAReport(found.length ? `the file holds ${found.length} parts named ${name}` : 'not a signed report')
    return fromBase64(found[0][2])
  }
  const [packed, signature, publicKey] = PARTS.map(part)
  return { payload: await gunzip(packed), signature, publicKey }
}

export function parsePayload(bytes: Uint8Array): Payload {
  const p = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as Payload
  if (p?.format !== FORMAT) throw new NotAReport('not a signed report')
  if (p.version !== VERSION) throw new NotAReport(`written in version ${String(p.version)} of the format, which this page does not read: open it in a newer checker`)
  for (const k of ['evidence', 'files', 'records', 'claims'] as const) if (!Array.isArray(p[k])) throw new NotAReport(`the signed content has no list of ${k}`)
  return p
}
