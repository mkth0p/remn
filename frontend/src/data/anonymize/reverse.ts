import { base64Text, textBase64, trieRegex } from './engine'
import { caseForm, inForm, type MappingEntry, type Pseudonymizer } from './pseudonyms'

const WORD_TYPES = new Set(['user', 'host', 'label', 'person', 'term', 'id', 'lookalike', 'form'])
const BASE64 = /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])/g
/** a hyphen as a model may write it back: escaped for Markdown, or a typographic one */
const HYPHEN = '(?:\\\\?[-\u2010-\u2013\u2212])'
const ODD_HYPHEN = /\\-|[\u2010-\u2013\u2212]/g
const SHAPED = /(?<![\p{L}\p{N}_-])(?:user|host|org|name|term|id)-[0-9a-f]{6,64}(?:-(?:lookalike|form)-[0-9a-f]{2,8})?(?![\p{L}\p{N}_])/giu

/**
 * What is written as a pseudonym is (user-4be2c1, org-3fa9c2-lookalike-7c) in a text: after a
 * reading back, the ones no map knows, which a model made up or cut short.
 */
export function pseudonymShaped(text: string): string[] {
  if (text.length < 9) return []
  SHAPED.lastIndex = 0
  return [...new Set([...text.matchAll(SHAPED)].map((m) => m[0].toLowerCase()))]
}

const alnum = (ch: string | undefined) => !!ch && /[\p{L}\p{N}]/u.test(ch)

/**
 * A case's pseudonyms for a text written outside a turn (a report's summary, a note): its names,
 * which are read back, and its numbers (an address, a SID), which are only pointed out, since a
 * pseudonymized one looks like a real one and such a text may hold both.
 */
export interface WrittenReader {
  names: Reidentifier
  /** pseudonym to what it stands for */
  numbers: Map<string, string>
}

/**
 * Pseudonyms read back as what they stand for, from what was replaced (a bundle's map, or a case's
 * vault). A word token is found wherever it is written, in any case (HOST-AB12CD was WS-0042,
 * host-ab12cd is ws-0042), with or without the `--` that marks what was written against it. With
 * the key at hand (`p`), a private address or a SID the reader built from pseudonyms is computed
 * back as well: 10.44.7.0/24 from two of its hosts, a domain SID with another RID.
 */
export class Reidentifier {
  private words = new Map<string, { exact: Map<string, string>; first: string }>()
  private exact = new Map<string, string>()
  private loose = new Map<string, string>()
  private sidBases = new Map<string, string>()
  private pattern: RegExp | null = null
  readonly size: number
  /** how many names this reader put back so far */
  hits = 0

  constructor(
    entries: Iterable<MappingEntry>,
    private p?: Pseudonymizer,
  ) {
    let n = 0
    for (const e of entries) {
      n++
      const key = e.pseudonym.toLowerCase()
      if (WORD_TYPES.has(e.type)) {
        let w = this.words.get(key)
        if (!w) this.words.set(key, (w = { exact: new Map(), first: e.original }))
        if (!w.exact.has(e.pseudonym)) w.exact.set(e.pseudonym, e.original)
        continue
      }
      if (e.type === 'sid') {
        const from = /^S-1-5-21-(\d+-\d+-\d+)/i.exec(e.pseudonym)
        const to = /^S-1-5-21-(\d+-\d+-\d+)/i.exec(e.original)
        if (from && to) this.sidBases.set(from[1], to[1])
      }
      if (e.type === 'ip' && p && /^\d+\.\d+\.\d+\.\d+$/.test(e.pseudonym)) continue
      this.exact.set(e.pseudonym, e.original)
      if (!this.loose.has(key)) this.loose.set(key, e.original)
    }
    this.size = n
  }

  private build(): RegExp {
    const parts: string[] = []
    const words = trieRegex(this.words.keys(), false, HYPHEN)
    if (words) parts.push(`(?<w>(?:${HYPHEN}{2})?(?:${words})(?:${HYPHEN}{2})?)`)
    parts.push(`(?<sid>(?<![\\p{L}\\p{N}_])S-1-5-21-(?<base>\\d+-\\d+-\\d+)(?<rid>-\\d+)?(?![\\d-]))`)
    if (this.p) parts.push(`(?<ip4>(?<![\\p{L}\\p{N}_.])(?:\\d{1,3}\\.){3}\\d{1,3}(?![\\p{N}_]|\\.\\d))`)
    const exact = trieRegex(this.loose.keys())
    if (exact) parts.push(`(?<x>(?<![\\p{L}\\p{N}])(?:${exact})(?![\\p{L}\\p{N}]))`)
    return new RegExp(parts.join('|'), 'giu')
  }

  text(s: string, depth = 0): string {
    if (s.length < 3) return s
    if (depth < 2 && s.length >= 24) {
      BASE64.lastIndex = 0
      s = s.replace(BASE64, (m) => {
        const decoded = base64Text(m)
        if (!decoded) return m
        const inner = this.text(decoded.text, depth + 1)
        return inner === decoded.text ? m : textBase64(inner, decoded.wide, m.endsWith('=') || m.length % 4 === 0)
      })
    }
    this.pattern ??= this.build()
    this.pattern.lastIndex = 0
    return s.replace(this.pattern, (...args) => {
      const m = args[0] as string
      const g = args[args.length - 1] as Record<string, string | undefined>
      const str = args[args.length - 2] as string
      const at = args[args.length - 3] as number
      if (g.w !== undefined) {
        // `--` is the mark of what was written against the name, only where something is
        const plain = m.replace(ODD_HYPHEN, '-')
        const lead = plain.startsWith('--')
        const trail = plain.endsWith('--') && plain.length > 4
        const core = plain.slice(lead ? 2 : 0, trail ? plain.length - 2 : plain.length)
        const w = this.words.get(core.toLowerCase())
        if (!w) return m
        const original = w.exact.get(core) ?? inForm(caseForm(core), w.first.toLowerCase())
        this.hits++
        return (lead && !alnum(str[at - 1]) ? '--' : '') + original + (trail && !alnum(str[at + m.length]) ? '--' : '')
      }
      if (g.sid !== undefined) {
        const whole = this.exact.get(m) ?? this.loose.get(m.toLowerCase())
        if (whole) return whole
        const base = this.p?.sidBases.get(g.base!) ?? this.sidBases.get(g.base!)
        return base ? `${m.slice(0, 9)}${base}${g.rid ?? ''}` : m
      }
      if (g.ip4 !== undefined) return m.split('.').every((o) => Number(o) <= 255) ? this.p!.unipv4(m) : m
      return this.exact.get(m) ?? this.loose.get(m.toLowerCase()) ?? m
    })
  }

  /** Every string of a value read back, and the keys of its maps (a tool call's arguments). */
  value(v: unknown, depth = 0): unknown {
    if (typeof v === 'string') return this.text(v)
    if (Array.isArray(v)) return v.map((x) => this.value(x, depth + 1))
    if (v && typeof v === 'object' && depth < 64) {
      const out: Record<string, unknown> = {}
      for (const [k, x] of Object.entries(v)) out[this.text(k)] = this.value(x, depth + 1)
      return out
    }
    return v
  }
}

/**
 * A text that arrives in pieces (a model's answer as it is written) read back as it comes. A
 * pseudonym may be cut between two pieces, so what follows the last white space is held until the
 * next piece or the end; a space inside a telephone number is not a place to cut.
 */
export class StreamReidentifier {
  private held = ''
  constructor(private r: Reidentifier) {}

  push(piece: string): string {
    this.held += piece
    const b = this.held
    let cut = -1
    for (let i = b.length - 1; i >= 0; i--) {
      const c = b[i]
      if (c === '\n') cut = i + 1
      else if (c === ' ' || c === '\t') {
        const before = b[i - 1]
        const after = b[i + 1]
        const digit = (x: string | undefined) => x !== undefined && /[\d)+]/.test(x)
        if (digit(before) && (after === undefined || /[\d(]/.test(after))) continue
        cut = i + 1
      } else continue
      break
    }
    // one unbroken run longer than any pseudonym: let most of it go
    if (cut < 0 && b.length > 4096) cut = b.length - 256
    if (cut <= 0) return ''
    this.held = b.slice(cut)
    return this.r.text(b.slice(0, cut))
  }

  flush(): string {
    const out = this.r.text(this.held)
    this.held = ''
    return out
  }
}
