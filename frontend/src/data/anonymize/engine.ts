import { TRANCO_10K } from '../../reference/tranco10k'
import { likeCase, type EntityType, type Pseudonymizer } from './pseudonyms'

/**
 * Two passes over a case. The first reads every record and learns what names the organisation's
 * people, machines and domains: from the fields that hold them (TargetUserName, Computer, UPNs,
 * tenant ids, recipients, the case settings) and from shapes found anywhere (profile paths, UNC
 * paths, distinguished names, e-mail addresses). The second rewrites every string of every record,
 * free text included (raw XML, command lines, mail bodies, notes, AI conversations, report text),
 * in a single scan per string so that nothing replaced is read again. The same value becomes the
 * same pseudonym in every field and every record, so filters, timelines, findings, chains and
 * stories still join.
 */
export interface AnonymizeOptions {
  /** also replace internet addresses, external domains and e-mail addresses, external senders' names */
  external?: boolean
  /** words that must not leave in any form: the client's name, project names, sites, people */
  terms?: string[]
  /** leave out the raw event XML, mail HTML and full mail headers rather than rewriting them */
  dropRaw?: boolean
}

type WordType = 'user' | 'host' | 'label' | 'person' | 'term' | 'id'

/** Names every Windows has: kept so that detections on them still read (SYSTEM, Administrator, krbtgt). */
const WELL_KNOWN = new Set(
  [
    'system',
    'local service',
    'network service',
    'localservice',
    'networkservice',
    'anonymous logon',
    'anonymous',
    'administrator',
    'administrateur',
    'admin',
    'guest',
    'invité',
    'defaultaccount',
    'wdagutilityaccount',
    'krbtgt',
    'public',
    'default',
    'default user',
    'all users',
    'localhost',
    'nt authority',
    'autorite nt',
    'autorité nt',
    'builtin',
    'workgroup',
    'nt service',
    'window manager',
    'font driver host',
    'iusr',
    'everyone',
    'users',
    'user',
    'root',
    'test',
    'unknown',
    'null',
    'none',
    'n/a',
    'microsoft',
    'windows',
    'domain admins',
    'domain users',
    'domain computers',
    'domain controllers',
    'enterprise admins',
    'schema admins',
    'administrators',
    'computers',
    'groups',
    'servers',
    'workstations',
    'appdata',
    'desktop',
    'documents',
    'downloads',
    'temp',
  ].map((s) => s.normalize('NFC')),
)
/** DNS labels that name a role, not the organisation: mail.<domain> stays mail.<pseudonym> */
const GENERIC_LABELS = new Set(
  'www mail smtp imap pop pop3 mx mx1 mx2 autodiscover lyncdiscover enterpriseregistration enterpriseenrollment sip owa vpn remote portal login sts adfs ad dc ns ns1 ns2 dns intranet extranet api cdn static webmail exchange outlook sharepoint teams wpad isatap _msdcs _tcp _udp _ldap _kerberos _sites gc domaindnszones forestdnszones'.split(
    ' ',
  ),
)
const TWO_LEVEL = new Set(['co', 'com', 'net', 'org', 'gov', 'gouv', 'ac', 'edu', 'ne', 'or', 'go', 'ltd', 'plc', 'asso'])
const POPULAR = new Set(TRANCO_10K)

const USER_KEYS = new Set([
  'targetuser',
  'subjectuser',
  'targetusername',
  'subjectusername',
  'username',
  'user',
  'accountname',
  'samaccountname',
  'targetoutboundusername',
  'logonaccount',
  'clientusername',
  'userid',
  'userprincipalname',
  'upn',
  'mailboxownerupn',
  'identity',
  'actor',
  'initiatedby',
  'adminaccounts',
  'serviceaccounts',
  'owner',
  'recipient',
  'mailbox',
])
const HOST_KEYS = new Set([
  'computer',
  'workstation',
  'workstationname',
  'hostname',
  'devicename',
  'machinename',
  'computername',
  'clientmachinename',
  'sourcehostname',
  'destinationhostname',
  'sourceworkstation',
  'callercomputername',
  'targetservername',
  'dnshostname',
  'hosts',
])
const DOMAIN_KEYS = new Set([
  'targetdomain',
  'subjectdomain',
  'targetdomainname',
  'subjectdomainname',
  'domainname',
  'accountdomain',
  'targetoutbounddomainname',
  'internaldomains',
  'userdomain',
  'netbiosdomain',
])
const PERSON_KEYS = new Set(['analyst', 'displayname', 'userdisplayname', 'fullname', 'vipnames', 'orgdisplaynames', 'givenname', 'surname'])
const GUID_KEYS = new Set([
  'tenantid',
  'organizationid',
  'orgid',
  'objectid',
  'userkey',
  'deviceid',
  'aadtenantid',
  'azureadtenantid',
  'hometenantid',
  'resourcetenantid',
  'actorcontextid',
  'targetcontextid',
  'interSystemsId'.toLowerCase(),
  'useroid',
  'azureaddeviceid',
])
const TERM_KEYS = new Set(['brands'])
/** fields that hold an external domain or URL host, learnt only when `external` is set */
const EXTERNAL_DOMAIN_KEYS = new Set(['fromdomain', 'fromregistrable', 'domain', 'host', 'query', 'queryname', 'destinationhostname', 'originrdns', 'originhelo', 'returnpath'])

const GUID_RE = /^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$/i
const EMAIL_RE = /^[^\s@]+@([\p{L}\p{N}-]+\.)+[\p{L}]{2,}$/u
const DOMAIN_RE = /^(?:[\p{L}\p{N}_-]+\.)+[\p{L}]{2,}$/u

const norm = (s: string) => s.normalize('NFC').trim().toLowerCase()
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')

/** A trie as one regular expression: thousands of names stay fast to scan for (an alternation of them is not). */
export function trieRegex(words: Iterable<string>, dotDefanged = false): string {
  type Node = { end?: boolean; next: Map<string, Node> }
  const root: Node = { next: new Map() }
  let any = false
  for (const w of words) {
    if (!w) continue
    any = true
    let n = root
    for (const ch of w) {
      let c = n.next.get(ch)
      if (!c) n.next.set(ch, (c = { next: new Map() }))
      n = c
    }
    n.end = true
  }
  if (!any) return ''
  const atom = (ch: string) => (dotDefanged && ch === '.' ? '(?:\\.|\\[\\.\\])' : escapeRe(ch))
  const walk = (n: Node): string => {
    const alts = [...n.next.entries()].map(([ch, c]) => atom(ch) + walk(c))
    if (!alts.length) return ''
    const body = alts.length === 1 ? alts[0] : `(?:${alts.join('|')})`
    return n.end ? `(?:${body})?` : body
  }
  return walk(root)
}

function tldCount(labels: string[]): number {
  if (labels.length < 2) return 0
  const last = labels[labels.length - 1]
  const second = labels[labels.length - 2]
  if (labels.length >= 3 && last.length === 2 && TWO_LEVEL.has(second)) return 2
  return 1
}

/** example.co.uk for mail.example.co.uk */
export function registrable(domain: string): string {
  const labels = domain.split('.')
  return labels.slice(-(tldCount(labels) + 1)).join('.')
}

/** how many labels at the end of a domain stay: its public suffix, or a well-known platform's whole domain (sharepoint.com) */
function kept(domain: string): number {
  const labels = norm(domain).split('.')
  const t = tldCount(labels)
  return POPULAR.has(registrable(labels.join('.'))) ? Math.min(labels.length, t + 1) : t
}

export class Anonymizer {
  /** normalized word -> its type, for the names learnt in the first pass */
  readonly words = new Map<string, WordType>()
  readonly guids = new Set<string>()
  readonly internalDomains = new Set<string>()
  readonly externalDomains = new Set<string>()
  readonly ruleIds = new Set<string>()
  private emailCandidates = new Set<string>()
  private senderNames: [string, string][] = []
  private scanner: RegExp | null = null

  constructor(
    readonly p: Pseudonymizer,
    readonly options: AnonymizeOptions = {},
  ) {
    for (const t of options.terms ?? []) this.addWord(t, 'term')
  }

  // -------------------------------------------------------------------------------------------
  // pass 1: learn
  // -------------------------------------------------------------------------------------------
  private addWord(raw: string, type: WordType): void {
    const w = norm(raw)
    if (w.length < 3 || /^[\d\s.,:;_-]+$/.test(w) || WELL_KNOWN.has(w) || /^(dwm|umfd)-\d+$/.test(w)) return
    if (type === 'host' && GENERIC_LABELS.has(w)) return
    const had = this.words.get(w)
    // one type per word, so that a word maps the same wherever it is found
    const rank: Record<WordType, number> = { term: 6, host: 5, label: 4, user: 3, person: 2, id: 1 }
    if (!had || rank[type] > rank[had]) this.words.set(w, type)
  }

  /**
   * One of the organisation's domains. A mail provider's own domain (gmail.com) is one only when the
   * case settings say so; a tenant's name under a platform (acme.onmicrosoft.com) is, and only its
   * own label is a name.
   */
  private addDomain(raw: string, trusted = false): void {
    const d = norm(raw).replace(/\.$/, '')
    if (!DOMAIN_RE.test(d) || d === 'localhost') return
    if (!trusted && POPULAR.has(d)) return
    this.internalDomains.add(d)
    const labels = d.split('.')
    for (const l of labels.slice(0, labels.length - kept(d))) if (!GENERIC_LABELS.has(l)) this.addWord(l, 'label')
  }

  private addHost(raw: string): void {
    let v = raw.trim().replace(/^\\\\/, '')
    if (!v || v === '-') return
    if (v.endsWith('$')) v = v.slice(0, -1)
    if (v.includes('.')) {
      if (/^[\d.]+$/.test(v) || v.includes(':')) return
      const [first, ...rest] = v.split('.')
      this.addWord(first, 'host')
      if (rest.length >= 2) this.addDomain(rest.join('.'))
      return
    }
    this.addWord(v, 'host')
  }

  /** DOMAIN\user, user@domain, a DN, a GUID, a machine account, or a bare account name */
  private addAccount(raw: string): void {
    const v = raw.trim()
    if (!v || v === '-') return
    if (GUID_RE.test(v)) return void this.guids.add(norm(v).replace(/[{}]/g, ''))
    if (/^S-1-/i.test(v)) return
    if (/^(CN|OU|DC)=/i.test(v)) return this.learnText(v)
    const slash = v.indexOf('\\')
    if (slash > 0) {
      this.addNetbios(v.slice(0, slash))
      return this.addAccount(v.slice(slash + 1))
    }
    if (EMAIL_RE.test(v)) {
      const at = v.lastIndexOf('@')
      this.addDomain(v.slice(at + 1))
      // at a mail provider's domain the address is still a person's: its local part is a name
      return this.addWord(v.slice(0, at), 'user')
    }
    if (v.endsWith('$')) return this.addHost(v)
    this.addWord(v, 'user')
  }

  private addNetbios(raw: string): void {
    const v = raw.trim()
    if (v.includes('.')) return this.addDomain(v)
    this.addWord(v, 'label')
  }

  /** shapes that name a person or a machine wherever they appear */
  private learnText(s: string): void {
    if (s.length < 3) return
    for (const m of s.matchAll(/[\\/](?:Users|home|Documents and Settings)[\\/]([^\\/:*?"<>|\r\n\t]+?)(?=[\\/"'\s]|$)/gi)) this.addWord(m[1], 'user')
    for (const m of s.matchAll(/(?:^|[\s"'=(])\\\\([\p{L}\p{N}][\p{L}\p{N}.-]{1,62})\\/gu)) if (!/^[\d.]+$/.test(m[1]) && m[1] !== '?' && m[1] !== '.') this.addHost(m[1])
    for (const m of s.matchAll(/\bCN=((?:[^,\\]|\\.)+)/gi)) this.addCn(m[1])
    for (const m of s.matchAll(/\bOU=((?:[^,\\]|\\.)+)/gi)) this.addWord(m[1].replace(/\\(.)/g, '$1'), 'term')
    for (const m of s.matchAll(/((?:\bDC=[^,]+,?)+)/gi)) {
      const d = [...m[1].matchAll(/DC=([^,]+)/gi)].map((x) => x[1]).join('.')
      if (d.includes('.')) this.addDomain(d)
      else this.addWord(d, 'label')
    }
    if (s.includes('@')) for (const m of s.matchAll(/(?<![\p{L}\p{N}._%+'-])[\p{L}\p{N}._%+'-]+@((?:[\p{L}\p{N}-]+\.)+[\p{L}]{2,})/gu)) this.emailCandidates.add(m[0])
  }

  private addCn(raw: string): void {
    const v = raw.replace(/\\(.)/g, '$1').trim()
    if (/\s/.test(v)) this.addPerson(v)
    else if (v.endsWith('$')) this.addHost(v)
    else this.addWord(v, 'user')
  }

  private addPerson(raw: string): void {
    const v = raw.trim().replace(/^["']|["']$/g, '')
    if (!v || v.includes('@') || WELL_KNOWN.has(norm(v))) return
    this.addWord(v, 'person')
    const parts = v.split(/[\s,]+/).filter(Boolean)
    if (parts.length === 2) this.addWord(`${parts[1]}, ${parts[0]}`, 'person')
    // given and family names on their own, only those long enough not to be common words
    for (const part of parts) if (part.length >= 4 && /^\p{Lu}/u.test(part)) this.addWord(part, 'person')
  }

  /** Read one record of the bundle (header case, table row or kv value). */
  learn(table: string, row: unknown): void {
    if (table === 'case') {
      const settings = (row as { settings?: { internalDomains?: unknown[] } }).settings
      for (const d of settings?.internalDomains ?? []) if (typeof d === 'string') this.addDomain(d.replace(/^\*\.|^@/, ''), true)
    }
    if (table === 'findings' || table === 'customRules') {
      const r = row as { ruleId?: unknown }
      if (typeof r.ruleId === 'string') this.ruleIds.add(r.ruleId)
    }
    if (table === 'mails' || (table === 'serverRows' && (row as { type?: string }).type === 'mail')) {
      const m = row as { fromName?: string; fromDomain?: string; fromAddr?: string; to?: unknown[]; cc?: unknown[]; bcc?: unknown[] }
      for (const list of [m.to, m.cc, m.bcc])
        for (const r of (list ?? []) as { addr?: string; name?: string; domain?: string }[]) {
          if (r?.addr && EMAIL_RE.test(r.addr)) this.addAccount(r.addr)
          if (r?.name) this.addPerson(r.name)
        }
      if (m.fromName) this.senderNames.push([m.fromName, norm(m.fromDomain ?? m.fromAddr?.split('@')[1] ?? '')])
    }
    this.walkLearn(row, '', 0)
  }

  private walkLearn(v: unknown, key: string, depth: number): void {
    if (depth > 64) return
    if (typeof v === 'string') {
      this.learnField(key, v)
      this.learnText(v)
      return
    }
    if (Array.isArray(v)) {
      for (const x of v) this.walkLearn(x, key, depth + 1)
      return
    }
    if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) this.walkLearn(x, k.toLowerCase(), depth + 1)
  }

  private learnField(key: string, v: string): void {
    if (!v || v.length > 512) return
    if (USER_KEYS.has(key)) {
      // a field that holds several: "jdoe, asmith" or a JSON-ish list
      for (const part of v.split(/[;,]\s*/)) this.addAccount(part)
    } else if (HOST_KEYS.has(key)) this.addHost(v)
    else if (DOMAIN_KEYS.has(key)) this.addNetbios(v)
    else if (PERSON_KEYS.has(key)) this.addPerson(v)
    else if (GUID_KEYS.has(key)) {
      if (GUID_RE.test(v)) this.guids.add(norm(v).replace(/[{}]/g, ''))
      else if (/^[0-9a-f]{12,}$/i.test(v) || /^[\w-]{6,}$/.test(v)) this.addWord(v, 'id')
    } else if (TERM_KEYS.has(key)) this.addWord(v, 'term')
    if (this.options.external && EXTERNAL_DOMAIN_KEYS.has(key)) {
      const d = norm(v).replace(/^<|>$/g, '').replace(/^.*@/, '').replace(/\.$/, '')
      if (DOMAIN_RE.test(d) && !POPULAR.has(registrable(d))) this.externalDomains.add(d)
    }
  }

  /** After the first pass: e-mail addresses at the organisation's domains, and internal senders' names. */
  finish(): void {
    for (const e of this.emailCandidates) {
      const at = e.lastIndexOf('@')
      const d = norm(e.slice(at + 1))
      if (!this.isInternal(d)) continue
      const local = e.slice(0, at)
      // chain-alice@... is an identifier made from alice@...: its prefix is not part of the name
      if ([...local.matchAll(/-/g)].some((m) => this.words.has(norm(local.slice(m.index! + 1))))) continue
      this.addWord(local, 'user')
    }
    for (const [name, domain] of this.senderNames) if (this.options.external || this.isInternal(domain)) this.addPerson(name)
    for (const d of this.internalDomains) this.externalDomains.delete(d)
    this.scanner = null
  }

  isInternal(domain: string): boolean {
    const d = norm(domain)
    for (let at = d; at; at = at.includes('.') ? at.slice(at.indexOf('.') + 1) : '') if (this.internalDomains.has(at)) return true
    return false
  }

  // -------------------------------------------------------------------------------------------
  // pass 2: rewrite
  // -------------------------------------------------------------------------------------------
  private build(): RegExp {
    const B = '(?<![\\p{L}\\p{N}_])'
    const A = '(?![\\p{L}\\p{N}_])'
    const parts: string[] = []
    const rules = trieRegex([...this.ruleIds].map((r) => r.toLowerCase()))
    if (rules) parts.push(`(?<rule>${B}${rules}${A})`)
    parts.push(`(?<email>(?<![\\p{L}\\p{N}._%+'-])[\\p{L}\\p{N}._%+'-]+@(?:[\\p{L}\\p{N}-]+(?:\\.|\\[\\.\\]))+\\p{L}{2,}${A})`)
    parts.push(`(?<sid>${B}S-1-(?:5-21-\\d+-\\d+-\\d+(?:-\\d+)?|12-1-\\d+-\\d+-\\d+-\\d+)(?![\\d-]))`)
    parts.push(`(?<mac>${B}[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\\k<sep>[0-9a-f]{2}){4}${A})`.replace('([:-])', '(?<sep>[:-])'))
    parts.push(`(?<ip4>(?<![\\p{L}\\p{N}_.])(?:\\d{1,3}\\.){3}\\d{1,3}(?![\\p{N}_]|\\.\\d))`)
    parts.push(`(?<ip6>(?<![\\p{L}\\p{N}_:.])(?:[0-9a-f]{0,4}:){2,7}(?:(?:\\d{1,3}\\.){3}\\d{1,3}|[0-9a-f]{0,4})(?:%[\\w.]+)?(?![\\p{L}\\p{N}_:]))`)
    const guids = trieRegex(this.guids)
    if (guids) parts.push(`(?<guid>${B}\\{?${guids}\\}?${A})`)
    const domains = trieRegex([...this.internalDomains, ...(this.options.external ? this.externalDomains : [])], true)
    if (domains) parts.push(`(?<fqdn>(?<![\\p{L}\\p{N}_.\\[\\]-])(?:[\\p{L}\\p{N}_-]+(?:\\.|\\[\\.\\]))*${domains}(?![\\p{L}\\p{N}_-]))`)
    const words = trieRegex(this.words.keys())
    if (words) parts.push(`(?<word>${B}${words}${A})`)
    return new RegExp(parts.join('|'), 'giu')
  }

  /** a word from the first pass, as its pseudonym */
  private word(original: string): string | null {
    const n = norm(original)
    const type = this.words.get(n)
    if (!type) return null
    // a name on its own is read as one only when it is written as a name
    if (type === 'person' && !/^\p{Lu}/u.test(original) && !n.includes(' ') && !n.includes(',')) return null
    const p = likeCase(original, this.p.token(type, n))
    this.p.record(type, original, p)
    return p
  }

  private label(l: string, first: boolean): string {
    const n = norm(l)
    if (!n || GENERIC_LABELS.has(n) || WELL_KNOWN.has(n)) return l
    const type = this.words.get(n) ?? (first ? 'host' : 'label')
    // a person's name as a DNS label (rare) is still one token, made DNS-safe
    const p = likeCase(l, this.p.token(type, n).replace(/\s+/g, '-'))
    this.p.record(type, l, p)
    return p
  }

  /** a domain or host name, label by label; the public suffix stays */
  domain(text: string): string {
    const defanged = text.includes('[.]')
    const plain = defanged ? text.replace(/\[\.\]/g, '.') : text
    const d = norm(plain)
    const internal = this.isInternal(d)
    if (!internal && !(this.options.external && !POPULAR.has(registrable(d)))) return text
    const labels = plain.split('.')
    const keep = kept(d)
    if (keep >= labels.length) return text
    const out = labels.map((l, i) => (i >= labels.length - keep ? l : this.label(l, i === 0 && labels.length - keep >= 2)))
    const result = out.join('.')
    return defanged ? result.replace(/\./g, '[.]') : result
  }

  private email(text: string): string {
    const at = text.lastIndexOf('@')
    let local = text.slice(0, at)
    const domain = text.slice(at + 1)
    const mappedDomain = this.domain(domain)
    // chain-alice@... (an identifier made from the address): the address part is the known name
    let prefix = ''
    if (!this.words.has(norm(local)))
      for (let i = local.indexOf('-'); i >= 0; i = local.indexOf('-', i + 1))
        if (this.words.has(norm(local.slice(i + 1)))) {
          prefix = local.slice(0, i + 1)
          local = local.slice(i + 1)
          break
        }
    const known = this.word(local)
    let mappedLocal = local
    if (known) mappedLocal = known
    else if (mappedDomain !== domain || this.options.external) {
      const n = norm(local)
      if (!WELL_KNOWN.has(n) && !/^(postmaster|abuse|noreply|no-reply|donotreply|mailer-daemon|admin|info|contact|support|security|it|helpdesk)$/.test(n)) {
        mappedLocal = likeCase(local, this.p.token('user', n))
        this.p.record('user', local, mappedLocal)
      }
    }
    return prefix + mappedLocal + '@' + mappedDomain
  }

  /** Every name in a string, replaced in one scan. */
  text(s: string): string {
    if (s.length < 3) return s
    this.scanner ??= this.build()
    this.scanner.lastIndex = 0
    const ext = !!this.options.external
    return s.replace(this.scanner, (...args) => {
      const m = args[0] as string
      const g = args[args.length - 1] as Record<string, string | undefined>
      if (g.rule !== undefined) return m
      if (g.email !== undefined) return this.email(m)
      if (g.sid !== undefined) return this.p.sid(m)
      if (g.mac !== undefined) return this.p.mac(m)
      if (g.ip4 !== undefined) return m.split('.').every((o) => Number(o) <= 255 && (o === '0' || !o.startsWith('0'))) ? this.p.ipv4(m, ext) : m
      if (g.ip6 !== undefined) return /[0-9a-f]/i.test(m) && (m.match(/:/g)?.length ?? 0) >= 2 ? this.p.ipv6(m, ext) : m
      if (g.guid !== undefined) return this.p.guid(m)
      if (g.fqdn !== undefined) return this.domain(m)
      if (g.word !== undefined) return this.word(m) ?? m
      return m
    })
  }

  /**
   * A record rewritten. The columns of a row keep their names; every string under them is rewritten,
   * and so are the names of nested maps' keys (a review keyed by a chain id, an entity count keyed by
   * a user). Structural values the import relies on are left: kv keys, rule ids.
   */
  rewrite(table: string, row: Record<string, unknown>): Record<string, unknown> {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(row)) {
      if (this.options.dropRaw && isRaw(table, row, k)) continue
      if ((table === 'kv' && k === 'key') || k === 'ruleId' || k === 'sha256' || k === 'md5' || k === 'serverKey') out[k] = v
      else out[k] = this.value(v, 1)
    }
    return out
  }

  private value(v: unknown, depth: number): unknown {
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

function isRaw(table: string, row: Record<string, unknown>, key: string): boolean {
  if (table === 'events' || (table === 'serverRows' && row.type === 'event')) return key === 'raw'
  if (table === 'mailBodies' || (table === 'serverRows' && row.type === 'mail')) return key === 'bodyHtml' || key === 'headersText'
  return false
}

export type { EntityType }
