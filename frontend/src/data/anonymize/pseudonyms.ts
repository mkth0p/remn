import { createHMAC, createSHA256, pbkdf2 } from 'hash-wasm'

/**
 * Keyed, deterministic pseudonyms. The same key gives the same pseudonym for the same value in every
 * package anonymized with it, so two packages of one investigation still line up; without the key a
 * pseudonym says nothing of the value (HMAC-SHA256). Addresses keep their structure: a private IPv4
 * address stays in its private range and keeps its subnets (each octet is permuted under a key that
 * depends on the octets before it, so two hosts of one /24 stay in one /24), a domain SID keeps its
 * RID (500 is still the built-in administrator), a MAC keeps its vendor prefix.
 *
 * A word's pseudonym is a prefix that says what it is and a tail that depends on the word alone:
 * the surname in a display name (Name-4be2c1), the account made from it (user-4be2c1) and the
 * mailbox (user-9a01f3.user-4be2c1@...) show the same tail, so what the names share is still read.
 */
export type WordType = 'user' | 'host' | 'label' | 'person' | 'term' | 'id' | 'lookalike'
export type EntityType = WordType | 'form' | 'guid' | 'ip' | 'sid' | 'mac' | 'phone' | 'iban'

export interface MappingEntry {
  type: EntityType
  original: string
  pseudonym: string
}

const SALT = 'remn-anonymize-v1'
type Hmac = Awaited<ReturnType<typeof createHMAC>>

/** A random key, or one derived from a passphrase so that later packages map the same way. */
export async function deriveKey(passphrase?: string): Promise<Uint8Array> {
  if (!passphrase) return crypto.getRandomValues(new Uint8Array(32))
  return pbkdf2({ password: passphrase.normalize('NFC'), salt: SALT, iterations: 600_000, hashLength: 32, hashFunction: createSHA256(), outputType: 'binary' })
}

const PREFIX: Record<string, string> = { user: 'user-', host: 'host-', label: 'org-', person: 'name-', term: 'term-', id: 'id-', lookalike: 'org-' }

/** The key of a word: Hélène, HELENE and helene are one name. */
export function fold(word: string): string {
  return word.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().trim()
}

export type CaseForm = 'upper' | 'capital' | 'lower'

/** How a name is written: ACME, Acme, or anything else. */
export function caseForm(text: string): CaseForm {
  if (!/\p{L}/u.test(text)) return 'lower'
  if (text === text.toUpperCase() && text !== text.toLowerCase()) return 'upper'
  const first = /\p{L}/u.exec(text)![0]
  return first === first.toUpperCase() && first !== first.toLowerCase() ? 'capital' : 'lower'
}

export function inForm(form: CaseForm, text: string): string {
  if (form === 'upper') return text.toUpperCase()
  if (form === 'capital') return text.replace(/\p{L}/u, (c) => c.toUpperCase())
  return text
}

/** Written as the original was (ACME, Acme, acme), so NetBIOS names, computer names and people's names read as they did. */
export function likeCase(original: string, pseudonym: string): string {
  return inForm(caseForm(original), pseudonym)
}

export class Pseudonymizer {
  /** type + normalized original -> pseudonym, and back, to keep pseudonyms unique */
  private forward = new Map<string, string>()
  private taken = new Map<string, string>()
  private perms = new Map<string, Uint8Array>()
  private inverse = new Map<string, Uint8Array>()
  /** what a word was first replaced as (an account, a computer, a company): it keeps that reading from then on */
  readonly types = new Map<string, WordType>()
  /** pseudonym domain part of a SID -> the real one, for a SID read back with another RID */
  readonly sidBases = new Map<string, string>()
  /** everything replaced, for the mapping file that stays on the cleared machine */
  readonly used = new Map<string, MappingEntry>()

  private constructor(
    private hmac: Hmac,
    readonly keyId: string,
  ) {}

  static async create(key: Uint8Array): Promise<Pseudonymizer> {
    const hmac = await createHMAC(createSHA256(), key)
    hmac.init()
    hmac.update('key-id')
    return new Pseudonymizer(hmac, (hmac.digest('hex') as string).slice(0, 12))
  }

  bytes(text: string): Uint8Array {
    this.hmac.init()
    this.hmac.update(text)
    return this.hmac.digest('binary') as Uint8Array
  }

  hex(text: string): string {
    return [...this.bytes(text)].map((b) => b.toString(16).padStart(2, '0')).join('')
  }

  record(type: EntityType, original: string, pseudonym: string): void {
    if (original !== pseudonym) {
      const k = `${type}\u0000${original}`
      if (!this.used.has(k)) this.used.set(k, { type, original, pseudonym })
    }
  }

  /**
   * A word pseudonym: user-3fa9c2, host-3fa9c2, org-3fa9c2, name-3fa9c2. The tail is the word's alone,
   * whatever it names, and unique to it; `prefix` replaces the type's own (a computer's role: dc-3fa9c2).
   */
  token(type: WordType, word: string, prefix?: string): string {
    const key = fold(word)
    const pre = prefix ?? PREFIX[type]
    const k = `${pre}\u0000${key}`
    const known = this.forward.get(k)
    if (known) return known
    const h = this.hex(`w\u0000${key}`)
    for (let n = 6; ; n += 2) {
      const tail = h.slice(0, Math.min(n, 64)) + (n > 64 ? String(n) : '')
      const owner = this.taken.get(`w\u0000${tail}`)
      if (!owner || owner === key) {
        this.taken.set(`w\u0000${tail}`, key)
        this.forward.set(k, pre + tail)
        return pre + tail
      }
    }
  }

  /**
   * A name that imitates one of the organisation's: org-3fa9c2-lookalike-7c says which (`base` is
   * that name's own pseudonym) and is its own name.
   */
  lookalike(base: string | undefined, word: string, mark = 'lookalike'): string | null {
    const key = fold(word)
    const k = `lk\u0000${key}`
    const known = this.forward.get(k)
    if (known) return known
    if (!base) return null
    const h = this.hex(k)
    for (let n = 2; ; n += 2) {
      const p = `${base}-${mark}-${h.slice(0, n)}`
      const owner = this.taken.get(`lk\u0000${p}`)
      if (!owner || owner === key) {
        this.taken.set(`lk\u0000${p}`, key)
        this.forward.set(k, p)
        return p
      }
    }
  }

  /** What was replaced before (a case's vault), so that a later session gives every name the pseudonym it had. */
  restore(entries: MappingEntry[], types?: Record<string, WordType>): void {
    for (const [word, type] of Object.entries(types ?? {})) this.types.set(word, type)
    for (const e of entries) {
      this.used.set(`${e.type}\u0000${e.original}`, e)
      const p = e.pseudonym.toLowerCase()
      const key = fold(e.original)
      if (e.type === 'lookalike' || e.type === 'form') {
        this.forward.set(`lk\u0000${key}`, p)
        this.taken.set(`lk\u0000${p}`, key)
      } else if (e.type === 'ip') this.taken.set(`ip\u0000${e.pseudonym}`, e.original)
      else if (e.type in PREFIX) {
        const tail = p.slice(p.lastIndexOf('-') + 1)
        this.forward.set(`${p.slice(0, p.length - tail.length)}\u0000${key}`, p)
        this.taken.set(`w\u0000${tail}`, key)
      }
    }
  }

  /** A keyed permutation of 0..255 for one prefix, with 0 and 255 fixed (network and broadcast). */
  private perm(prefix: string): Uint8Array {
    let p = this.perms.get(prefix)
    if (p) return p
    p = new Uint8Array(256)
    for (let i = 0; i < 256; i++) p[i] = i
    let stream = this.bytes(`perm\u0000${prefix}`)
    let at = 0
    const next = () => {
      if (at + 2 > stream.length) {
        stream = this.bytes(`perm\u0000${prefix}\u0000${stream[0]}${stream[1]}${at}`)
        at = 0
      }
      const v = (stream[at] << 8) | stream[at + 1]
      at += 2
      return v
    }
    // Fisher-Yates over 1..254
    for (let i = 254; i > 1; i--) {
      const j = 1 + (next() % i)
      ;[p[i], p[j]] = [p[j], p[i]]
    }
    this.perms.set(prefix, p)
    return p
  }

  private permuteFrom(octets: number[], keep: number): number[] {
    const out = octets.slice(0, keep)
    for (let i = keep; i < 4; i++) out.push(this.perm(`v4\u0000${octets.slice(0, i).join('.')}`)[octets[i]])
    return out
  }

  private unperm(prefix: string): Uint8Array {
    let inv = this.inverse.get(prefix)
    if (!inv) {
      const p = this.perm(prefix)
      inv = new Uint8Array(256)
      for (let i = 0; i < 256; i++) inv[p[i]] = i
      this.inverse.set(prefix, inv)
    }
    return inv
  }

  /**
   * The address a pseudonym stands for. A private one is computed, so an address or a subnet the
   * reader built from pseudonyms (10.44.7.0/24 from two of its hosts) reads back too; an internet
   * one is looked up among those replaced.
   */
  unipv4(text: string): string {
    const o = text.split('.').map(Number)
    const [a, b] = o
    if (a === 198 && (b === 18 || b === 19)) return this.taken.get(`ip\u0000${text}`) ?? text
    const keep = a === 10 ? 1 : (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) ? 2 : 0
    if (!keep) return text
    const real = o.slice(0, keep)
    for (let i = keep; i < 4; i++) real.push(this.unperm(`v4\u0000${real.join('.')}`)[o[i]])
    return real.join('.')
  }

  /**
   * An IPv4 address. Loopback, unspecified, broadcast, multicast and the documentation ranges are kept.
   * Private ranges keep their network and their subnets; an internet address is replaced only when
   * `external` is set, by one in 198.18.0.0/15 (benchmark space: remn reads it as an internet address).
   */
  ipv4(text: string, external: boolean): string {
    const o = text.split('.').map(Number)
    const [a, b] = o
    if (a === 0 || a === 127 || a >= 224 || (a === 192 && b === 0) || (a === 198 && (b === 51 || b === 18 || b === 19)) || (a === 203 && b === 0 && o[2] === 113)) return text
    let out: number[] | null = null
    if (a === 10) out = this.permuteFrom(o, 1)
    else if (a === 192 && b === 168) out = this.permuteFrom(o, 2)
    else if (a === 172 && b >= 16 && b <= 31) out = this.permuteFrom(o, 2)
    else if (a === 169 && b === 254) out = this.permuteFrom(o, 2)
    else if (a === 100 && b >= 64 && b <= 127) out = this.permuteFrom(o, 2)
    else if (external) {
      // no subnet kept: the 131,070 addresses of 198.18.0.0/15, probed on a collision
      for (let n = 0; ; n++) {
        const h = this.bytes(`v4pub\u0000${text}\u0000${n}`)
        const v = ((h[0] << 16) | (h[1] << 8) | h[2]) % 0x20000
        const host = v & 0xff
        if (host === 0 || host === 255) continue
        const cand = `198.${18 + (v >> 16)}.${(v >> 8) & 0xff}.${host}`
        const owner = this.taken.get(`ip\u0000${cand}`)
        if (!owner || owner === text) {
          this.taken.set(`ip\u0000${cand}`, text)
          this.record('ip', text, cand)
          return cand
        }
      }
    }
    if (!out) return text
    const result = out.join('.')
    this.record('ip', text, result)
    return result
  }

  /** An IPv6 address: link-local and unique-local keep their first 16 bits, the rest is keyed per group. */
  ipv6(text: string, external: boolean): string {
    const groups = expandV6(text)
    if (!groups) return text
    if (groups.every((g) => g === 0) || (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1)) return text
    // ::ffff:a.b.c.d
    if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
      const v4 = `${groups[6] >> 8}.${groups[6] & 0xff}.${groups[7] >> 8}.${groups[7] & 0xff}`
      const m = this.ipv4(v4, external)
      return m === v4 ? text : `::ffff:${m}`
    }
    const first = groups[0]
    const internal = (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80
    const doc = first === 0x2001 && groups[1] === 0x0db8
    if (doc || (first & 0xff00) === 0xff00 || (!internal && !external)) return text
    const out: number[] = internal ? [first] : [0x2001, 0x0db8]
    for (let i = out.length; i < 8; i++) {
      const h = this.bytes(`v6\u0000${groups.slice(0, i).join(':')}`)
      out.push(((h[0] << 8) | h[1]) ^ groups[i])
    }
    const result = compressV6(out)
    this.record('ip', text, result)
    return result
  }

  /** S-1-5-21-a-b-c-RID: the domain part is replaced, the RID kept; an Entra SID S-1-12-1-... is replaced whole. */
  sid(text: string): string {
    const m = /^(S-1-5-21-)(\d+-\d+-\d+)((?:-\d+)?)$/i.exec(text)
    let result: string
    if (m) {
      const h = this.bytes(`sid\u0000${m[2]}`)
      const n = [0, 4, 8].map((i) => (((h[i] << 24) >>> 0) + (h[i + 1] << 16) + (h[i + 2] << 8) + h[i + 3]) >>> 0)
      result = `${m[1]}${n.join('-')}${m[3]}`
      this.sidBases.set(n.join('-'), m[2])
    } else {
      const e = /^(S-1-12-1-)(\d+-\d+-\d+-\d+)$/i.exec(text)
      if (!e) return text
      const h = this.bytes(`sid12\u0000${e[2]}`)
      const n = [0, 4, 8, 12].map((i) => (((h[i] << 24) >>> 0) + (h[i + 1] << 16) + (h[i + 2] << 8) + h[i + 3]) >>> 0)
      result = `${e[1]}${n.join('-')}`
    }
    this.record('sid', text, result)
    return result
  }

  /** A MAC address keeps its vendor prefix (OUI) and its separator. */
  mac(text: string): string {
    const sep = text[2]
    const parts = text.split(sep)
    const h = this.bytes(`mac\u0000${text.toLowerCase()}`)
    const tail = [0, 1, 2].map((i) => h[i].toString(16).padStart(2, '0'))
    const upper = text === text.toUpperCase()
    const result = [...parts.slice(0, 3), ...tail.map((t) => (upper ? t.toUpperCase() : t))].join(sep)
    this.record('mac', text, result)
    return result
  }

  /**
   * A telephone number: its last eight digits are replaced, its country and area prefix and its
   * layout kept. +33 1 23 45 67 89 and 01 23 45 67 89 end in the same eight.
   */
  phone(text: string): string {
    const digits = text.replace(/\D/g, '')
    if (digits.length < 9) return text
    const h = this.bytes(`phone\u0000${digits.slice(-9)}`)
    let left = digits.length - 8
    let i = 0
    const result = text.replace(/\d/g, (d) => (left-- > 0 ? d : String(h[i++] % 10)))
    this.record('phone', text, result)
    return result
  }

  /** An IBAN: the country stays, the rest is replaced digit for digit and letter for letter. */
  iban(text: string): string {
    const h = this.bytes(`iban\u0000${text.replace(/\s/g, '').toUpperCase()}`)
    let i = 0
    const result =
      text.slice(0, 2) +
      text.slice(2).replace(/[0-9a-z]/gi, (c) => {
        const b = h[i++ % h.length]
        if (/\d/.test(c)) return String(b % 10)
        const l = String.fromCharCode(65 + (b % 26))
        return c === c.toLowerCase() ? l.toLowerCase() : l
      })
    this.record('iban', text, result)
    return result
  }

  /** A GUID of an identity (tenant, user object, device): same shape, braces and case kept. */
  guid(text: string): string {
    const core = text.replace(/[{}]/g, '')
    const h = this.hex(`guid\u0000${core.toLowerCase()}`)
    let g = `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${'89ab'[parseInt(h[16], 16) & 3]}${h.slice(17, 20)}-${h.slice(20, 32)}`
    if (core === core.toUpperCase()) g = g.toUpperCase()
    const result = text.startsWith('{') ? `{${g}}` : g
    this.record('guid', text, result)
    return result
  }
}

export function expandV6(text: string): number[] | null {
  let s = text.toLowerCase()
  const pct = s.indexOf('%')
  if (pct >= 0) s = s.slice(0, pct)
  let tail: number[] = []
  const v4 = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s)
  if (v4) {
    const o = v4.slice(1).map(Number)
    if (o.some((x) => x > 255)) return null
    tail = [(o[0] << 8) | o[1], (o[2] << 8) | o[3]]
    s = s.slice(0, v4.index) + (s.slice(0, v4.index).endsWith(':') ? '' : ':')
    if (s.endsWith(':') && !s.endsWith('::')) s = s.slice(0, -1)
  }
  const halves = s.split('::')
  if (halves.length > 2) return null
  const parse = (part: string) => (part ? part.split(':') : [])
  const head = parse(halves[0])
  const rest = halves.length === 2 ? parse(halves[1]) : []
  const valid = (g: string) => /^[0-9a-f]{1,4}$/.test(g)
  if (![...head, ...rest].every(valid)) return null
  const known = head.length + rest.length + tail.length
  if (halves.length === 1 ? known !== 8 : known > 7) return null
  const zeros = new Array(8 - known).fill(0)
  return [...head.map((g) => parseInt(g, 16)), ...(halves.length === 2 ? zeros : []), ...rest.map((g) => parseInt(g, 16)), ...tail]
}

export function compressV6(groups: number[]): string {
  // the longest run of two or more zero groups becomes ::
  let best = -1
  let len = 0
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) {
      i++
      continue
    }
    let j = i
    while (j < 8 && groups[j] === 0) j++
    if (j - i > len && j - i >= 2) {
      best = i
      len = j - i
    }
    i = j
  }
  const hex = groups.map((g) => g.toString(16))
  if (best < 0) return hex.join(':')
  return `${hex.slice(0, best).join(':')}::${hex.slice(best + len).join(':')}`
}
