import { TRANCO_10K } from '../../reference/tranco10k'
import { orgNames, punycodeToUnicode, resembles } from './lookalike'
import { ORDINARY } from './ordinary'
import { fold, likeCase, type EntityType, type Pseudonymizer, type WordType } from './pseudonyms'

/**
 * Two passes over a case. The first reads every record and learns what names the organisation's
 * people, machines and domains: from the fields that hold them (TargetUserName, Computer, UPNs,
 * tenant ids, recipients, the case settings) and from shapes found anywhere (profile paths, UNC
 * paths, distinguished names, e-mail addresses). The second rewrites every string of every record,
 * free text included (raw XML, command lines, mail bodies, notes, AI conversations, report text),
 * in a single scan per string so that nothing replaced is read again. The same value becomes the
 * same pseudonym in every field and every record, so filters, timelines, findings, chains and
 * stories still join.
 *
 * What names share is kept. A name is cut into the parts it is made of, each part always becomes
 * the same token, and what joins them stays: jean.dupont@acme-corp.fr, ACME\jdupont, adm_jdupont
 * and "Dupont, Jean" still show one surname; ws01.paris.acme.fr, acme.sharepoint.com and
 * acmefr.onmicrosoft.com still show one company; acrne-corp.fr is still read as an imitation of it.
 */
export interface AnonymizeOptions {
  /** also replace internet addresses, external domains and e-mail addresses, external senders' names */
  external?: boolean
  /** words that must not leave in any form: the client's name, project names, sites, people */
  terms?: string[]
  /** words the analyst says are no names: left in clear wherever they stand alone (a town, a product, a common word a domain is made of) */
  keep?: string[]
  /** leave out the raw event XML, mail HTML and full mail headers rather than rewriting them */
  dropRaw?: boolean
  /** replace the organisation's names inside any longer word too (a short name inside a common word is otherwise left: "total" in "subtotal") */
  strictNames?: boolean
  /** rule ids stay as they are, so a bundle's findings still join their rules (default); a text sent to a model needs no such join */
  keepRuleIds?: boolean
  /** base64 text is decoded, rewritten and encoded again (default) */
  decode?: boolean
}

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
    // the pseudonyms' own words
    'host',
    'org',
    'name',
    'term',
    'lookalike',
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
/**
 * What is written against a name without being one: a role, a function, a legal form, a country.
 * Kept as it is in adm_jdupont, acmefr, acme-group or svc-backup, so the name beside it is still
 * the name it is elsewhere.
 */
const GENERIC_PARTS = new Set(
  (
    'adm admin administrator administrateur da ea sa su root svc service services srv server serveur sys system app apps api web www mail smtp sql db data backup bkp bak save ' +
    'test tst dev prod prd preprod uat qa rec demo lab tmp temp old new ext int externe interne guest info contact support help helpdesk hotline it si dsi hr rh drh finance compta ' +
    'comptabilite accounting sales commercial marketing com communication legal juridique direction dg secretariat accueil reception security securite soc cert noc ops team group ' +
    'groupe grp corp corporate holding intl international global sas sarl inc ltd llc gmbh ag bv spa plc co fr uk us de es be ch lu nl eu ca online cloud portal portail login sso ' +
    'auth secure vpn remote files file share partage docs doc my net lan wan local priv prv pub public user users compte account print scan fax tel noreply reply donotreply ' +
    'notification notifications alert alerts report reports news newsletter job jobs career careers scanner copier printer mfp t0 t1 t2 tier chain sync task job batch bot robot ' +
    'ldap ad adfs aad azure o365 m365 exchange sharepoint teams onedrive intune sccm wsus veeam citrix vmware sap crm erp'
  ).split(' '),
)
/** What a computer's name says of its job: kept in its pseudonym (DC-3fa9c2, SRV-FILE-3fa9c2), since a reader needs to tell a domain controller from a laptop. */
const HOST_ROLES = new Set(
  (
    'dc ad adds pdc rodc srv svr server serveur ws wks wk pc lt lap laptop nb desktop dt tab vdi vm file files fs nas san sql db ora oracle pg mysql mongo web www iis apache nginx app ' +
    'mail exch ex mx smtp vpn fw firewall proxy rds ts tse ctx citrix xen print prn imp backup bkp veeam sccm mecm wsus adfs ca pki dns dhcp ntp esx esxi hv hyperv vcenter vc jump ' +
    'bastion sharepoint sp crm erp sap dev prod prd preprod test tst uat rec lab adm admin mgmt mon monitor siem log syslog edr av kms nps radius wifi ap sw switch rtr router gw ' +
    'gateway lb haproxy k8s kube docker node client term kiosk pos cam tel voip pabx ipbx ftp sftp git ci build repo scan mfp sec'
  ).split(' '),
)
const FUNCTIONAL_MAILBOX = /^(postmaster|abuse|noreply|no-reply|donotreply|mailer-daemon|admin|info|contact|support|security|it|helpdesk)$/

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
  'logonserver',
  // the computer a shortcut was made on
  'machineid',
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
const PERSON_KEYS = new Set(['analyst', 'displayname', 'userdisplayname', 'fullname', 'vipnames', 'orgdisplaynames', 'givenname', 'surname', 'registeredowner'])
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
const TERM_KEYS = new Set(['brands', 'registeredorganization'])
/** fields that hold an external domain or URL host, learnt only when `external` is set */
const EXTERNAL_DOMAIN_KEYS = new Set(['fromdomain', 'fromregistrable', 'domain', 'host', 'query', 'queryname', 'destinationhostname', 'originrdns', 'originhelo', 'returnpath'])
const MAX_CANDIDATES = 200_000

const GUID_RE = /^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$/i
const EMAIL_RE = /^[^\s@]+@([\p{L}\p{N}-]+\.)+[\p{L}]{2,}$/u
const DOMAIN_RE = /^(?:[\p{L}\p{N}_-]+\.)+[\p{L}]{2,}$/u

const norm = (s: string) => s.normalize('NFC').trim().toLowerCase()
const isLetter = (ch: string | undefined) => !!ch && /\p{L}/u.test(ch)
const isDigit = (ch: string | undefined) => !!ch && ch >= '0' && ch <= '9'
const isUpper = (ch: string | undefined) => !!ch && ch !== ch.toLowerCase()
const isLower = (ch: string | undefined) => !!ch && ch !== ch.toUpperCase()
const EDGE_B = '(?<![\\p{L}\\p{N}])'
const EDGE_A = '(?![\\p{L}\\p{N}])'
const BASE64 = /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])/g

/** Base64 that holds text (a PowerShell -EncodedCommand in UTF-16, a script or a URL in UTF-8), or null. */
export function base64Text(b64: string): { text: string; wide: boolean } | null {
  if (b64.length % 4 === 1 || b64.length > 400_000) return null
  let bin: string
  try {
    bin = atob(b64)
  } catch {
    return null
  }
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0))
  if (bytes.length < 12) return null
  let zeros = 0
  for (let i = 1; i < bytes.length; i += 2) if (bytes[i] === 0) zeros++
  const wide = bytes.length % 2 === 0 && zeros >= (bytes.length / 2) * 0.9
  let text: string
  try {
    text = new TextDecoder(wide ? 'utf-16le' : 'utf-8', { fatal: true }).decode(bytes)
  } catch {
    return null
  }
  let printable = 0
  for (const ch of text) if (ch >= ' ' || ch === '\n' || ch === '\r' || ch === '\t') printable++
  if (printable < [...text].length * 0.95 || !/\p{L}{3}/u.test(text)) return null
  return { text, wide }
}

export function textBase64(text: string, wide: boolean, padded: boolean): string {
  let bytes: Uint8Array
  if (wide) {
    bytes = new Uint8Array(text.length * 2)
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i)
      bytes[2 * i] = c & 0xff
      bytes[2 * i + 1] = c >> 8
    }
  } else bytes = new TextEncoder().encode(text)
  let bin = ''
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  const out = btoa(bin)
  return padded ? out : out.slice(0, out.indexOf('=') < 0 ? out.length : out.indexOf('='))
}

/** Whether an IBAN's check digits hold (ISO 13616): what tells one from a run of letters and digits. */
function ibanValid(text: string): boolean {
  const s = text.replace(/\s/g, '').toUpperCase()
  if (s.length < 15 || s.length > 34) return false
  let rem = 0
  for (const ch of s.slice(4) + s.slice(0, 4)) {
    const v = ch >= 'A' ? String(ch.charCodeAt(0) - 55) : ch
    for (const d of v) rem = (rem * 10 + Number(d)) % 97
  }
  return rem === 1
}
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')

/** Each letter a name can carry an accent on, however it is typed: é, or e and a combining accent. */
const ACCENTED = new Map(Object.entries({ a: 'àáâãäå', c: 'ç', e: 'èéêë', i: 'ìíîï', n: 'ñ', o: 'òóôõö', u: 'ùúûü', y: 'ýÿ' }).map(([ch, more]) => [ch, `[${ch}${more}][\\u0300-\\u036f]?`]))

/**
 * A trie as one regular expression: thousands of names stay fast to scan for (an alternation of them
 * is not). With `accents`, a name learnt as helene is found written hélène.
 */
export function trieRegex(words: Iterable<string>, dotDefanged = false, hyphen?: string, accents = false): string {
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
  const atom = (ch: string) => (dotDefanged && ch === '.' ? '(?:\\.|\\[\\.\\])' : hyphen && ch === '-' ? hyphen : (accents && ACCENTED.get(ch)) || escapeRe(ch))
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

export interface AnonymizerState {
  words: [string, WordType][]
  domains: string[]
  external: string[]
  lookalikes: [string, string][]
  lookalikeDomains: string[]
  guids: string[]
  nameParts: string[]
  siblings: [string, string[]][]
}

export interface Leftovers {
  /** names the scan should have replaced and did not: none are expected */
  plain: string[]
  /** the organisation's names left inside a longer word ("total" in "subtotal"), and people's names left as the ordinary word they also are ("will") */
  inside: string[]
}

export class Anonymizer {
  /** normalized word -> its type, for the names learnt in the first pass */
  readonly words = new Map<string, WordType>()
  readonly guids = new Set<string>()
  readonly internalDomains = new Set<string>()
  readonly externalDomains = new Set<string>()
  readonly ruleIds = new Set<string>()
  /** a name that imitates one of the organisation's -> the word it imitates */
  readonly lookalikes = new Map<string, string>()
  readonly lookalikeDomains = new Set<string>()
  /** the organisation's own internet ranges (case settings): replaced like its private ones */
  readonly orgNets: [number, number][] = []
  /** the organisation's names left inside longer words by the last rewrites, with where */
  readonly inside = new Map<string, number>()
  private listed = new Set<string>()
  /** parts of people's and accounts' names, and the first letters of the parts written beside each */
  private nameParts = new Set<string>()
  private siblings = new Map<string, Set<string>>()
  private kept = new Set<string>()
  private emailCandidates = new Set<string>()
  /** LABEL\\user met before LABEL was known as the organisation's */
  private accountCandidates: [string, string][] = []
  /** a listed name of several words, written joined: acme-industries, acmeindustries for Acme Industries */
  private forms = new Map<string, string>()
  private domainCandidates = new Set<string>()
  private checked = new Set<string>()
  private senderNames: [string, string][] = []
  /** given and family name of each person named in two words */
  private people: [string, string][] = []
  private scanner: RegExp | null = null
  /** the same without the IBAN shape, for what had that shape and was not one */
  private scannerPlain: RegExp | null = null
  private checker: RegExp | null = null
  /** grows when a name is learnt: a text rewritten before may read differently now */
  version = 0

  constructor(
    readonly p: Pseudonymizer,
    readonly options: AnonymizeOptions = {},
  ) {
    this.kept = new Set((options.keep ?? []).map(norm))
    for (const t of options.terms ?? []) this.addTerm(t)
  }

  // -------------------------------------------------------------------------------------------
  // pass 1: learn
  // -------------------------------------------------------------------------------------------
  private addWord(raw: string, type: WordType): void {
    const w = norm(raw)
    if (this.kept.has(w)) return
    if (w.length < 3 || /^[\d\s.,:;_-]+$/.test(w) || WELL_KNOWN.has(w) || /^(dwm|umfd)-\d+$/.test(w)) return
    if (type === 'host' && GENERIC_LABELS.has(w)) return
    const had = this.words.get(w)
    // one type per word, so that a word maps the same wherever it is found
    const rank: Record<WordType, number> = { term: 6, host: 5, label: 4, user: 3, person: 2, id: 1, lookalike: 0 }
    if (!had || rank[type] > rank[had]) {
      this.words.set(w, type)
      this.dirty()
    }
    // Hélène is also written Helene: one name, one token (the tail is the folded word's)
    const plain = fold(w)
    if (plain !== w && plain.length >= 3 && !this.words.has(plain) && !this.kept.has(plain)) this.words.set(plain, type)
  }

  private dirty(): void {
    this.scanner = null
    this.scannerPlain = null
    this.checker = null
    this.version++
  }

  /** Change what is replaced (internet indicators, names inside longer words) for the texts rewritten from now on. */
  setOptions(patch: Pick<AnonymizeOptions, 'external' | 'strictNames'>): void {
    Object.assign(this.options, patch)
    this.dirty()
  }

  /** What the first pass learnt, to keep with a case's vault: a later session starts from it. */
  snapshot(): AnonymizerState {
    return {
      words: [...this.words],
      domains: [...this.internalDomains],
      external: [...this.externalDomains],
      lookalikes: [...this.lookalikes],
      lookalikeDomains: [...this.lookalikeDomains],
      guids: [...this.guids],
      nameParts: [...this.nameParts],
      siblings: [...this.siblings].map(([k, v]) => [k, [...v]]),
    }
  }

  load(state: Partial<AnonymizerState>): void {
    for (const [w, t] of state.words ?? []) if (!this.words.has(w) && !this.kept.has(w)) this.words.set(w, t)
    for (const d of state.domains ?? []) this.internalDomains.add(d)
    for (const d of state.external ?? []) this.externalDomains.add(d)
    for (const [w, t] of state.lookalikes ?? []) this.lookalikes.set(w, t)
    for (const d of state.lookalikeDomains ?? []) this.lookalikeDomains.add(d)
    for (const g of state.guids ?? []) this.guids.add(g)
    for (const n of state.nameParts ?? []) this.nameParts.add(n)
    for (const [k, v] of state.siblings ?? []) this.siblings.set(k, new Set([...(this.siblings.get(k) ?? []), ...v]))
    this.dirty()
  }

  /** How many names the first pass holds. */
  get size(): number {
    return this.words.size + this.internalDomains.size + this.guids.size
  }

  /** The words left in clear from now on: none of them is a name any more, and a word taken off the list can be learnt again. */
  setKeep(words: string[]): void {
    this.kept = new Set(words.map(norm))
    for (const w of this.kept) {
      this.words.delete(w)
      this.listed.delete(w)
    }
    this.dirty()
  }

  /** Words of the analyst's that must not leave in any form, added after the first ones. */
  addTerms(terms: string[]): void {
    for (const t of terms) {
      if (this.listed.has(norm(t)) || this.internalDomains.has(norm(t))) continue
      this.addTerm(t)
      this.dirty()
    }
  }

  /**
   * One listed word. A domain is one of the organisation's, with all that follows from it. A name
   * of several words is also the same name written joined (acme-industries, acmeindustries,
   * acme_industries), which is how a domain, a tenant or an account carries it.
   */
  private addTerm(raw: string): void {
    const n = norm(raw)
    if (!n) return
    if (DOMAIN_RE.test(n) && !/\s/.test(n)) return this.addDomain(n, true)
    this.addWord(raw, 'term')
    this.listed.add(n)
    const parts = n.split(/[\s._-]+/).filter(Boolean)
    if (parts.length < 2 || parts.length > 5) return
    for (const joint of ['-', '', '_', '.']) {
      const form = parts.join(joint)
      if (form === n || this.listed.has(form) || form.length < 4) continue
      this.addWord(form, 'term')
      this.listed.add(form)
      this.forms.set(form, n)
    }
  }

  /**
   * One of the organisation's domains. A mail provider's own domain (gmail.com) is one only when the
   * case settings say so; a tenant's name under a platform (acme.onmicrosoft.com) is, and only its
   * own label is a name. What a label is made of is a name too: acme in acme-corp and in acmefr.
   */
  private addDomain(raw: string, trusted = false): void {
    const d = norm(raw).replace(/\.$/, '')
    if (!DOMAIN_RE.test(d) || d === 'localhost') return
    if (!trusted && POPULAR.has(d)) return
    if (!this.internalDomains.has(d)) this.dirty()
    this.internalDomains.add(d)
    const labels = d.split('.')
    for (const l of labels.slice(0, labels.length - kept(d))) if (!GENERIC_LABELS.has(l) && !GENERIC_PARTS.has(l)) this.addLabel(l)
  }

  private addLabel(raw: string): void {
    const l = norm(raw)
    this.addWord(l, 'label')
    for (const part of l.split('-')) {
      if (part === l || GENERIC_PARTS.has(part) || GENERIC_LABELS.has(part)) continue
      this.addWord(part, 'label')
    }
    // acmecorp, acmefr, groupacme: the name without the word written against it
    for (const part of l.split('-'))
      for (let i = 2; i < part.length - 1; i++) {
        const left = part.slice(0, i)
        const right = part.slice(i)
        // a two-letter ending is too often just the end of the word ("industri-es")
        if (right.length >= 4 && GENERIC_PARTS.has(right) && left.length >= 4 && !GENERIC_PARTS.has(left)) this.addWord(left, 'label')
        if (left.length >= 4 && GENERIC_PARTS.has(left) && right.length >= 4 && !GENERIC_PARTS.has(right)) this.addWord(right, 'label')
      }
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
      return this.addUser(v.slice(0, at))
    }
    if (v.endsWith('$')) return this.addHost(v)
    this.addUser(v)
  }

  private addUser(raw: string): void {
    this.addWord(raw, 'user')
    const parts = norm(raw).split(/[._+-]+/)
    this.addParts(parts)
    // jean.dupont is a person's two names, in one order or the other: the accounts they usually give are known too
    const dotted = norm(raw).split('.')
    if (dotted.length === 2 && dotted.every((x) => x.length >= 2 && /^\p{L}+$/u.test(x) && !GENERIC_PARTS.has(x) && !WELL_KNOWN.has(x))) this.people.push([dotted[0], dotted[1]])
    // m.dupont, dupont.m: one name and an initial, and the name is found alone in free text too
    const [one, other] = [...dotted].sort((x, y) => y.length - x.length)
    if (dotted.length === 2 && /^\p{L}$/u.test(other) && /^\p{L}{4,}$/u.test(one) && !GENERIC_PARTS.has(one) && !WELL_KNOWN.has(one)) this.addWord(one, 'person')
  }

  /** The parts of one name, and for each the first letters of the others: what tells jdupont is Jean Dupont's. */
  private addParts(parts: string[]): void {
    const names = parts.filter((x) => x.length >= 2 && !/^\d+$/.test(x) && !GENERIC_PARTS.has(x) && !WELL_KNOWN.has(x))
    if (names.length < 2) return
    for (const x of names) {
      if (x.length >= 4) {
        this.nameParts.add(x)
      }
      // jean.dupont tells that Jean and Dupont are names, found in free text too; so is Roy, unless its three letters are a word
      if (/^\p{L}+$/u.test(x) && (x.length >= 4 || (x.length === 3 && !ORDINARY.has(x) && !HOST_ROLES.has(x)))) this.addWord(x, 'person')
      let set = this.siblings.get(x)
      if (!set) this.siblings.set(x, (set = new Set()))
      for (const y of names) if (y !== x) set.add(y).add(y[0])
    }
  }

  private addNetbios(raw: string): void {
    const v = raw.trim()
    if (v.includes('.')) return this.addDomain(v)
    this.addWord(v, 'label')
  }

  /** shapes that name a person or a machine wherever they appear */
  private learnText(s: string): void {
    if (s.length < 3) return
    for (const m of s.matchAll(/[\\/](?:Users|home|Documents and Settings)[\\/]([^\\/:*?"<>|\r\n\t]+?)(?=[\\/"'\s]|$)/gi)) this.addUser(m[1])
    for (const m of s.matchAll(/(?:^|[\s"'=(])\\\\([\p{L}\p{N}][\p{L}\p{N}.-]{1,62})\\/gu)) if (!/^[\d.]+$/.test(m[1]) && m[1] !== '?' && m[1] !== '.') this.addHost(m[1])
    for (const m of s.matchAll(/\bCN=((?:[^,\\]|\\.)+)/gi)) this.addCn(m[1])
    for (const m of s.matchAll(/\bOU=((?:[^,\\]|\\.)+)/gi)) this.addWord(m[1].replace(/\\(.)/g, '$1'), 'term')
    for (const m of s.matchAll(/((?:\bDC=[^,]+,?)+)/gi)) {
      const d = [...m[1].matchAll(/DC=([^,]+)/gi)].map((x) => x[1]).join('.')
      if (d.includes('.')) this.addDomain(d)
      else if (!GENERIC_PARTS.has(norm(d))) this.addWord(d, 'label')
    }
    // ACME\\jdupont in a sentence, where ACME is known as the organisation's
    if (s.includes('\\'))
      for (const m of s.matchAll(/(?<![\p{L}\p{N}_\\.-])([\p{L}\p{N}-]{2,15})\\([\p{L}\p{N}._-]{2,64}\$?)(?![\p{L}\p{N}\\])/gu)) {
        if (this.words.get(norm(m[1])) === 'label') this.addAccount(m[2])
        else if (this.accountCandidates.length < MAX_CANDIDATES) this.accountCandidates.push([norm(m[1]), m[2]])
      }
    // the text of systeminfo names its owner and its organisation on lines of their own
    for (const m of s.matchAll(/(?:Registered Owner|Propri\u00e9taire enregistr\u00e9)\s{0,8}:[ \t]{0,60}([^\r\n]{2,80})/g)) if (!/windows/i.test(m[1])) this.addPerson(m[1].trim())
    for (const m of s.matchAll(/(?:Registered Organization|Organisation enregistr\u00e9e)\s{0,8}:[ \t]{0,60}([^\r\n]{2,80})/g)) this.addWord(m[1].trim(), 'term')
    if (s.includes('@')) for (const m of s.matchAll(/(?<![\p{L}\p{N}._%+'-])[\p{L}\p{N}._%+'-]+@((?:[\p{L}\p{N}-]+\.)+[\p{L}]{2,})/gu)) this.emailCandidates.add(m[0])
    // every name written as a domain: one of them may imitate the organisation's (read in finish)
    if (s.includes('.') && this.domainCandidates.size < MAX_CANDIDATES)
      for (const m of s.matchAll(/(?<![\p{L}\p{N}_.-])(?:[\p{L}\p{N}-]{1,63}\.){1,8}(?:xn--[a-z0-9-]{1,59}|\p{L}{2,24})(?![\p{L}\p{N}_-])/giu)) this.domainCandidates.add(norm(m[0]))
  }

  private addCn(raw: string): void {
    const v = raw.replace(/\\(.)/g, '$1').trim()
    if (/\s/.test(v)) this.addPerson(v)
    else if (v.endsWith('$')) this.addHost(v)
    else this.addUser(v)
  }

  private addPerson(raw: string): void {
    const v = raw.trim().replace(/^["']|["']$/g, '')
    if (!v || v.includes('@') || WELL_KNOWN.has(norm(v))) return
    this.addWord(v, 'person')
    const parts = v.split(/[\s,]+/).filter(Boolean)
    if (parts.length === 2) this.addWord(`${parts[1]}, ${parts[0]}`, 'person')
    // given and family names on their own, only those long enough not to be common words
    for (const part of parts) if (part.length >= 4 && /^\p{Lu}/u.test(part)) this.addWord(part, 'person')
    this.addParts(norm(v).split(/[\s,.-]+/))
    if (parts.length === 2 && !/[.']/.test(v)) this.people.push(v.includes(',') ? [norm(parts[1]), norm(parts[0])] : [norm(parts[0]), norm(parts[1])])
  }

  /**
   * The account names a person's name usually gives (jean.dupont, dupont.jean, j.dupont, jdupont),
   * so one written only in free text, in no field, is still found. An initial against a surname is
   * taken only for a surname of five letters or more, a short one making too many common words.
   */
  private addAliases(): void {
    for (const [a, b] of this.people.splice(0)) {
      const [x, y] = [fold(a), fold(b)]
      if (x.length < 2 || y.length < 2 || /[^\p{L}-]/u.test(x + y)) continue
      for (const [g, f] of [
        [x, y],
        [y, x],
      ]) {
        this.addWord(`${g}.${f}`, 'user')
        this.addWord(`${g[0]}.${f}`, 'user')
        if (f.length >= 5 && !GENERIC_PARTS.has(g[0] + f) && !HOST_ROLES.has(g[0] + f)) this.addWord(g[0] + f, 'user')
      }
      if (x.length + y.length >= 9) this.addWord(x + y, 'user')
    }
  }

  /** Read one record of the bundle (header case, table row or kv value). */
  learn(table: string, row: unknown): void {
    if (table === 'case') {
      const kase = row as { name?: unknown; settings?: { internalDomains?: unknown[]; internalIps?: unknown[] } }
      for (const d of kase.settings?.internalDomains ?? []) if (typeof d === 'string') this.addDomain(d.replace(/^\*\.|^@/, ''), true)
      for (const net of kase.settings?.internalIps ?? []) if (typeof net === 'string') this.addNet(net)
      // a case named after the client: the whole name, when it is more than one word
      if (typeof kase.name === 'string' && /\S\s+\S/.test(kase.name.trim())) this.addWord(kase.name, 'term')
    }
    if (table === 'findings' || table === 'customRules') {
      const r = row as { ruleId?: unknown }
      if (typeof r.ruleId === 'string') this.ruleIds.add(r.ruleId)
    }
    this.walkLearn(row, '', 0)
  }

  /** An internet range the case settings give as the organisation's own. */
  private addNet(text: string): void {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(text.trim())
    if (!m) return
    const o = m.slice(1, 5).map(Number)
    const bits = m[5] === undefined ? 32 : Number(m[5])
    if (o.some((x) => x > 255) || bits > 32 || bits < 8) return
    const base = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
    this.orgNets.push([(base & mask) >>> 0, mask])
  }

  private inOrgNet(text: string): boolean {
    if (!this.orgNets.length) return false
    const o = text.split('.').map(Number)
    const v = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0
    return this.orgNets.some(([base, mask]) => (v & mask) >>> 0 === base)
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
    if (v && typeof v === 'object') {
      const o = v as { fromName?: unknown; fromDomain?: unknown; fromAddr?: unknown; name?: unknown; addr?: unknown }
      // a mail's sender, and a recipient (a name beside an address), wherever a record holds them
      if (typeof o.fromName === 'string' && o.fromName)
        this.senderNames.push([o.fromName, norm(typeof o.fromDomain === 'string' ? o.fromDomain : typeof o.fromAddr === 'string' ? (o.fromAddr.split('@')[1] ?? '') : '')])
      if (typeof o.addr === 'string' && EMAIL_RE.test(o.addr) && key !== 'replyto') {
        this.addAccount(o.addr)
        if (typeof o.name === 'string' && o.name) this.addPerson(o.name)
      }
      for (const [k, x] of Object.entries(v)) this.walkLearn(x, k.toLowerCase(), depth + 1)
    }
  }

  /** One field of a record, by its name: what the first pass reads of a row, for a caller that has pairs and no row. */
  learnField(key: string, v: string): void {
    if (!v || v.length > 512) return
    if (USER_KEYS.has(key)) {
      // a field that holds several: "jdoe, asmith" or a JSON-ish list
      for (const part of v.split(/[;,]\s*/)) this.addAccount(part)
    } else if (HOST_KEYS.has(key) || (key === 'host' && !v.includes('.'))) this.addHost(v)
    else if (DOMAIN_KEYS.has(key)) this.addNetbios(v)
    else if (PERSON_KEYS.has(key)) this.addPerson(v)
    else if (GUID_KEYS.has(key)) {
      if (GUID_RE.test(v)) this.guids.add(norm(v).replace(/[{}]/g, ''))
      else if (/^[0-9a-f]{12,}$/i.test(v) || /^[\w-]{6,}$/.test(v)) this.addWord(v, 'id')
    } else if (TERM_KEYS.has(key)) this.addWord(v, 'term')
    if (EXTERNAL_DOMAIN_KEYS.has(key)) {
      const d = norm(v).replace(/^<|>$/g, '').replace(/^.*@/, '').replace(/\.$/, '')
      if (DOMAIN_RE.test(d)) {
        if (this.domainCandidates.size < MAX_CANDIDATES) this.domainCandidates.add(d)
        if (this.options.external && !POPULAR.has(registrable(d))) this.externalDomains.add(d)
      }
    }
  }

  /** Free text read for the shapes that name someone (a caller with text and no record). */
  learnFreeText(s: string): void {
    this.learnText(s)
  }

  /** After the first pass: e-mail addresses at the organisation's domains, internal senders' names, and the names that imitate the organisation's. */
  finish(): void {
    const before = this.words.size + this.internalDomains.size + this.lookalikeDomains.size
    this.findSisters()
    this.accountCandidates = this.accountCandidates.filter(([label, user]) => {
      if (this.words.get(label) !== 'label') return true
      this.addAccount(user)
      return false
    })
    for (const e of this.emailCandidates) {
      const at = e.lastIndexOf('@')
      const d = norm(e.slice(at + 1))
      if (!this.isInternal(d)) continue
      this.addUser(e.slice(0, at))
    }
    this.emailCandidates.clear()
    for (const [name, domain] of this.senderNames) if (this.options.external || this.isInternal(domain)) this.addPerson(name)
    this.senderNames = []
    this.addAliases()
    for (const d of this.internalDomains) this.externalDomains.delete(d)
    this.findLookalikes()
    if (this.words.size + this.internalDomains.size + this.lookalikeDomains.size !== before) this.dirty()
  }

  /**
   * Among the domains the case names, those registered under one of the organisation's own names:
   * acme-corp.fr and acmegroup.com when acme is known. Another company of the same group, or a name
   * registered to pass for it: either way its accounts and its machines are named as the
   * organisation's are, and the name shows what it shares.
   */
  private findSisters(): void {
    for (const d of this.domainCandidates) {
      if (this.isInternal(d) || POPULAR.has(registrable(d))) continue
      const labels = d.split('.')
      const own = labels[labels.length - kept(d) - 1]
      if (own && this.holdsName(own)) this.addDomain(registrable(d))
    }
  }

  /**
   * acme, acme-corp, corp-acme, acmecorp, groupacme: a label made of the organisation's names and of
   * what is written against a name, and of nothing else. acme-c0rp and acme-payments are not: what
   * they add may imitate a name, or be someone else's.
   */
  private holdsName(label: string): boolean {
    const org = (w: string) => w.length >= 4 && (this.words.get(w) === 'label' || this.words.get(w) === 'term')
    const filler = (w: string) => GENERIC_PARTS.has(w) || GENERIC_LABELS.has(w) || /^\d+$/.test(w)
    if (org(label)) return true
    let found = false
    for (const part of label.split('-')) {
      if (filler(part)) continue
      let named = org(part)
      for (let i = 2; !named && i <= part.length - 2; i++) named = (org(part.slice(0, i)) && filler(part.slice(i))) || (filler(part.slice(0, i)) && org(part.slice(i)))
      if (!named) return false
      found = true
    }
    return found
  }

  /** Among the domains the case names, those with a label that imitates one of the organisation's names. */
  private findLookalikes(): void {
    const names = orgNames([...this.words].filter(([w, t]) => t === 'label' || (t === 'term' && !/\s/.test(w))).map(([w]) => w))
    if (!names.words.length) return
    for (const d of this.domainCandidates) {
      if (this.checked.has(d)) continue
      this.checked.add(d)
      if (this.isInternal(d) || POPULAR.has(registrable(d))) continue
      const labels = d.split('.')
      let found = false
      for (const label of labels.slice(0, labels.length - kept(d))) {
        // an xn-- label is one name, read as the browser shows it; any other is read part by part
        const idn = label.startsWith('xn--')
        for (const part of idn ? [label] : label.split('-')) {
          if (this.words.has(part) || GENERIC_LABELS.has(part) || GENERIC_PARTS.has(part)) continue
          let target = this.lookalikes.get(part)
          if (!target)
            for (const shown of idn ? punycodeToUnicode(part).split('-') : [part]) {
              target = this.words.get(shown) === 'label' ? shown : (resembles(shown, names) ?? undefined)
              if (target) break
            }
          if (!target) continue
          this.lookalikes.set(part, target)
          this.words.set(part, 'lookalike')
          found = true
        }
      }
      if (found) this.lookalikeDomains.add(d)
    }
    // read once: a name learnt later is checked against the domains seen from then on
    this.domainCandidates.clear()
  }

  isInternal(domain: string): boolean {
    const d = norm(domain)
    for (let at = d; at; at = at.includes('.') ? at.slice(at.indexOf('.') + 1) : '') if (this.internalDomains.has(at)) return true
    return false
  }

  private under(set: Set<string>, domain: string): boolean {
    for (let at = norm(domain); at; at = at.includes('.') ? at.slice(at.indexOf('.') + 1) : '') if (set.has(at)) return true
    return false
  }

  // -------------------------------------------------------------------------------------------
  // pass 2: rewrite
  // -------------------------------------------------------------------------------------------
  private build(iban = true): RegExp {
    const B = '(?<![\\p{L}\\p{N}_])'
    const A = '(?![\\p{L}\\p{N}_])'
    const parts: string[] = []
    const rules = this.options.keepRuleIds === false ? '' : trieRegex([...this.ruleIds].map((r) => r.toLowerCase()))
    if (rules) parts.push(`(?<rule>${B}${rules}${A})`)
    parts.push(`(?<email>(?<![\\p{L}\\p{N}._%+'-])[\\p{L}\\p{N}._%+'-]+(?:@|%40)(?:[\\p{L}\\p{N}-]+(?:\\.|\\[\\.\\]))+\\p{L}{2,}${A})`)
    parts.push(`(?<sid>${B}S-1-(?:5-21-\\d+-\\d+-\\d+(?:-\\d+)?|12-1-\\d+-\\d+-\\d+-\\d+)(?![\\d-]))`)
    parts.push(`(?<mac>${B}[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\\k<sep>[0-9a-f]{2}){4}${A})`.replace('([:-])', '(?<sep>[:-])'))
    parts.push(`(?<ip4>(?<![\\p{L}\\p{N}_.])(?:\\d{1,3}\\.){3}\\d{1,3}(?![\\p{N}_]|\\.\\d))`)
    parts.push(`(?<ip6>(?<![\\p{L}\\p{N}_:.])(?:[0-9a-f]{0,4}:){2,7}(?:(?:\\d{1,3}\\.){3}\\d{1,3}|[0-9a-f]{0,4})(?:%[\\w.]+)?(?![\\p{L}\\p{N}_:]))`)
    const guids = trieRegex(this.guids)
    if (guids) parts.push(`(?<guid>${B}\\{?${guids}\\}?${A})`)
    // +33 1 23 45 67 89, +33123456789, 0033 1 23 45 67 89, 01 23 45 67 89: a run of digits that starts with 00 is not taken for one
    parts.push(`(?<phone>(?<![\\p{L}\\p{N}_.:/+-])(?:(?:\\+[1-9]\\d{0,2}|00[1-9]\\d{0,2}(?=[ .-]))(?:[ .-]?\\(0\\))?(?:[ .-]?\\d{1,4}){2,6}|0[1-9](?:[ .-]\\d{2}){4})(?![\\p{L}\\p{N}_-]))`)
    if (iban) parts.push(`(?<iban>${B}[a-z]{2}\\d{2}(?: ?[a-z0-9]{4}){2,7}(?: ?[a-z0-9]{1,3})?${A})`)
    const domains = trieRegex([...this.internalDomains, ...this.lookalikeDomains, ...(this.options.external ? this.externalDomains : [])], true)
    if (domains) parts.push(`(?<fqdn>(?<![\\p{L}\\p{N}_.\\[\\]-])(?:[\\p{L}\\p{N}_-]+(?:\\.|\\[\\.\\]))*${domains}(?![\\p{L}\\p{N}_-]))`)
    // a name between underscores is still the name (export_jdupont_2026.csv), and so is an account before a number (jdupont2)
    const words = trieRegex(this.words.keys(), false, undefined, true)
    if (words) parts.push(`(?<word>${EDGE_B}${words}${EDGE_A})`)
    const users = trieRegex(
      [...this.words].filter(([, t]) => t === 'user').map(([w]) => w),
      false,
      undefined,
      true,
    )
    if (users) parts.push(`(?<usern>${EDGE_B}${users}(?=\\d{1,4}${EDGE_A}))`)
    // the organisation's names once more, without edges: inside acmefr, AcmeVPN, svc_acme2024
    const org = trieRegex([...this.words].filter(([, t]) => t === 'label' || t === 'term').map(([w]) => w))
    if (org) parts.push(`(?<org>${org})`)
    return new RegExp(parts.join('|'), 'giu')
  }

  /** what a word is read as: what it was first replaced as, else what the first pass learnt */
  private typeOf(n: string): WordType | undefined {
    if (this.kept.has(n)) return undefined
    const known = this.p.types.get(n) ?? this.words.get(n)
    if (known) return known
    // hélène, where the case writes the name helene
    const plain = fold(n)
    return plain === n || this.kept.has(plain) ? undefined : this.words.get(plain)
  }

  /**
   * A part of a person's name, alone and without a capital, that is read as the word it also is: a
   * role or a function of a display name ("service", "report"), which says nothing, or an ordinary
   * word that is a name too ("will", "mark"), which the caller counts as left in clear. Any other is
   * the name, however it is written: people type "check dupont" as often as "check Dupont".
   */
  private asWord(original: string, n: string): 'role' | 'ordinary' | null {
    if (/^\p{Lu}/u.test(original) || /[\s,]/.test(n)) return null
    if (GENERIC_PARTS.has(n) || WELL_KNOWN.has(n) || HOST_ROLES.has(n) || GENERIC_LABELS.has(n)) return 'role'
    return ORDINARY.has(n) && !this.options.strictNames ? 'ordinary' : null
  }

  /** one word as its token, written as the original was */
  private atom(type: WordType, original: string, prefix?: string): string {
    const whole = type === 'term' ? this.forms.get(norm(original)) : undefined
    if (whole) {
      // the listed name written joined: its token says whose form it is
      const form = likeCase(original, this.p.lookalike(this.p.token('term', whole), norm(original), 'form')!)
      this.p.record('form', original, form)
      return form
    }
    const p = likeCase(original, this.p.token(type, norm(original), prefix))
    this.p.record(type, original, p)
    return p
  }

  /** a word from the first pass, as its pseudonym */
  private word(original: string): string | null {
    const n = norm(original)
    const type = this.typeOf(n)
    if (!type) return null
    if (type === 'person' && this.asWord(original, n)) return null
    if (!this.p.types.has(n)) this.p.types.set(n, type)
    return this.as(type, original)
  }

  private as(type: WordType, original: string): string {
    if (type === 'person') return this.person(original)
    if (type === 'user') return this.account(original)
    if (type === 'host') return this.host(original)
    if (type === 'label') return this.orgLabel(original)
    if (type === 'lookalike') return this.imitation(original)
    return this.atom(type, original)
  }

  /** "Dupont, Jean", "Jean Dupont", "DUPONT Jean": each part is its own token, so every order and the surname alone still agree. */
  private person(original: string): string {
    return original
      .split(/([\s,.-]+)/)
      .map((part, i) => (i % 2 || [...part].length < 2 ? part : this.atom('person', part)))
      .join('')
  }

  /**
   * An account or a mailbox name, part by part: a role written against a name stays (adm_, svc-,
   * a trailing digit), each name becomes its token, and an initial against a known surname is read
   * as that (jdupont beside jean.dupont or Jean Dupont). `--` marks what was written without a
   * separator.
   */
  private account(original: string, hashUnknown = true): string {
    if (this.listed.has(norm(original))) return this.atom('term', original)
    const parts = original.split(/([._+-]+)/)
    return parts.map((part, i) => (i % 2 ? part : this.accountPart(part, hashUnknown, parts.length > 1, 0))).join('')
  }

  private accountPart(part: string, hashUnknown: boolean, inside: boolean, depth: number): string {
    const n = norm(part)
    if (!n) return part
    const type = this.typeOf(n)
    if (inside && type && type !== 'user' && type !== 'person') return type === 'label' ? this.orgPart(part, depth + 1) : this.as(type, part)
    if (/^\d+$/.test(n) || [...n].length === 1 || WELL_KNOWN.has(n) || (GENERIC_PARTS.has(n) && !this.words.has(n))) return part
    if (depth < 3) {
      const digits = /^(.*\p{L})(\d+)$/u.exec(part)
      if (digits && [...digits[1]].length >= 3) {
        const core = this.accountPart(digits[1], hashUnknown, true, depth + 1)
        return core === digits[1] ? part : `${core}--${digits[2]}`
      }
      for (let i = 1; i < n.length; i++) {
        const left = n.slice(0, i)
        const right = n.slice(i)
        const knownL = left.length >= 4 && (this.words.has(left) || this.nameParts.has(left))
        const knownR = right.length >= 4 && (this.words.has(right) || this.nameParts.has(right))
        const beside = (name: string, other: string) => !!this.siblings.get(name)?.has(other)
        if (knownR && ((GENERIC_PARTS.has(left) && !this.words.has(left)) || (left.length === 1 && beside(right, left))))
          return `${part.slice(0, i)}--${this.accountPart(part.slice(i), true, true, depth + 1)}`
        if (knownL && ((GENERIC_PARTS.has(right) && !this.words.has(right)) || (right.length === 1 && beside(left, right))))
          return `${this.accountPart(part.slice(0, i), true, true, depth + 1)}--${part.slice(i)}`
        if (knownL && knownR && beside(left, right)) return `${this.accountPart(part.slice(0, i), true, true, depth + 1)}--${this.accountPart(part.slice(i), true, true, depth + 1)}`
      }
    }
    if (!hashUnknown && !type && !this.nameParts.has(n)) return part
    return this.atom('user', part)
  }

  /** A computer: what its name says of its job stays (DC-…, SRV-FILE-…), its site, owner and number do not. */
  private host(original: string): string {
    const n = norm(original)
    const roles: string[] = []
    for (const part of n.split(/[-_.\s]+|(?<=\p{L})(?=\d)|(?<=\d)(?=\p{L})/u)) {
      if (roles.length >= 2 || !part || this.words.has(part)) continue
      if (HOST_ROLES.has(part)) roles.push(part)
      else {
        // filesrv, sqlprod: two roles written as one word
        for (let i = 3; i <= part.length - 3; i++)
          if (HOST_ROLES.has(part.slice(0, i)) && HOST_ROLES.has(part.slice(i)) && !this.words.has(part.slice(0, i)) && !this.words.has(part.slice(i))) {
            roles.push(part.slice(0, i), part.slice(i))
            break
          }
      }
    }
    return this.atom('host', original, roles.length ? `${roles.slice(0, 2).join('-')}-` : undefined)
  }

  /** One of the organisation's names as a label: acme-corp is acme's token and "corp". */
  private orgLabel(original: string): string {
    if (this.listed.has(norm(original))) return this.atom('term', original)
    const parts = original.split(/(-+)/)
    if (parts.length === 1) return this.orgPart(original, 0)
    return parts.map((part, i) => (i % 2 ? part : this.orgPart(part, 1))).join('')
  }

  private orgPart(part: string, depth: number): string {
    const n = norm(part)
    if (!n) return part
    if (depth > 0) {
      if (this.lookalikes.has(n)) return this.imitation(part)
      const type = this.typeOf(n)
      if (type && type !== 'label') return this.as(type, part)
      if (!type && (GENERIC_PARTS.has(n) || GENERIC_LABELS.has(n) || WELL_KNOWN.has(n) || /^\d+$/.test(n))) return part
    }
    if (depth < 3)
      for (let i = 2; i < n.length - 1; i++) {
        const left = n.slice(0, i)
        const right = n.slice(i)
        const org = (w: string) => w.length >= 3 && (this.words.get(w) === 'label' || this.words.get(w) === 'term')
        const filler = (w: string) => (GENERIC_PARTS.has(w) || /^\d+$/.test(w)) && !this.words.has(w)
        if (org(left) && filler(right)) return `${this.atom(this.words.get(left)!, part.slice(0, i))}--${part.slice(i)}`
        if (org(right) && filler(left)) return `${part.slice(0, i)}--${this.atom(this.words.get(right)!, part.slice(i))}`
      }
    return this.atom('label', part)
  }

  /** A name that imitates one of the organisation's: the token of what it imitates, marked, and its own. */
  private imitation(original: string): string {
    const n = norm(original)
    const target = this.lookalikes.get(n)
    const p = this.p.lookalike(target && this.orgLabel(target).toLowerCase(), n)
    if (!p) return this.atom('label', original)
    const out = likeCase(original, p)
    this.p.record('lookalike', original, out)
    return out
  }

  private label(l: string, first: boolean): string {
    const n = norm(l)
    if (!n || GENERIC_LABELS.has(n) || WELL_KNOWN.has(n)) return l
    if (!this.typeOf(n) && GENERIC_PARTS.has(n)) return l
    const type = this.typeOf(n) ?? (first ? 'host' : 'label')
    if (type === 'person') return this.atom('person', l)
    return this.as(type, l)
  }

  /** a domain or host name, label by label; the public suffix stays */
  domain(text: string): string {
    const defanged = text.includes('[.]')
    const plain = defanged ? text.replace(/\[\.\]/g, '.') : text
    const d = norm(plain)
    const internal = this.isInternal(d)
    const imitation = !internal && this.under(this.lookalikeDomains, d)
    if (!internal && !imitation && !(this.options.external && !POPULAR.has(registrable(d)))) return text
    const labels = plain.split('.')
    const keep = kept(d)
    if (keep >= labels.length) return text
    // of a domain that is not the organisation's, only what is a name is replaced: login.acrne-corp.com keeps "login"
    const out = labels.map((l, i) => {
      if (i >= labels.length - keep) return l
      if (internal || this.options.external) return this.label(l, internal && i === 0 && labels.length - keep >= 2)
      return this.typeOf(norm(l)) || l.includes('-') ? this.label(l, false) : l
    })
    const result = out.join('.')
    return defanged ? result.replace(/\./g, '[.]') : result
  }

  private email(text: string): string {
    const sep = text.includes('@') ? '@' : text.match(/%40/i)![0]
    const at = text.lastIndexOf(sep)
    const local = text.slice(0, at)
    const domain = text.slice(at + sep.length)
    let mappedDomain = this.domain(domain)
    const ours = mappedDomain !== domain
    // an outside domain may still hold one of the organisation's names (acme.partner-portal.com)
    if (!ours) mappedDomain = this.inner(domain)
    const carries = ours || mappedDomain !== domain
    const n = norm(local)
    let mappedLocal: string
    // before an @ a name is a name, an ordinary word or not (will@acme-corp.fr)
    const type = this.typeOf(n)
    if (type) mappedLocal = this.as(type, local)
    else if ((carries || this.options.external) && !WELL_KNOWN.has(n) && !FUNCTIONAL_MAILBOX.test(n)) mappedLocal = this.account(local)
    // someone's own address elsewhere (jean.dupont@gmail.com): the parts that are known names
    else mappedLocal = this.account(local, false)
    return mappedLocal + sep + mappedDomain
  }

  /** the organisation's names inside a text that is one token for the outer scan (an outside domain) */
  private inner(s: string): string {
    return s.includes('@') || s.length < 3 ? s : this.text(s, 2)
  }

  /**
   * One of the organisation's names found without edges. Alone between non-letters it is replaced.
   * Against letters it is replaced when the analyst listed it, when it is six letters or more, at
   * a capital (AcmeVpn), or when what is written against it is a role or a country (acmefr,
   * svcacme): "total" in "subtotal" is left, and counted.
   */
  private orgMatch(m: string, s: string, start: number): string {
    const end = start + m.length
    const before = s[start - 1]
    const after = s[end]
    const n = norm(m)
    const glue = (out: string) => (isLetter(before) || isDigit(before) ? '--' : '') + out + (isLetter(after) || isDigit(after) ? '--' : '')
    const type = this.typeOf(n) === 'term' || this.listed.has(n) ? 'term' : 'label'
    const out = () => glue(type === 'term' ? this.atom('term', m) : this.orgLabel(m))
    if (!isLetter(before) && !isLetter(after)) return out()
    if (this.options.strictNames || this.listed.has(n) || [...n].length >= 6) return out()
    let i = start
    while (i > 0 && start - i <= 16 && isLetter(s[i - 1])) i--
    let j = end
    while (j < s.length && j - end <= 16 && isLetter(s[j])) j++
    const left = s.slice(i, start)
    const right = s.slice(j === end ? end : end, j)
    const capital = [...n].length >= 4
    const okLeft = !left || GENERIC_PARTS.has(left.toLowerCase()) || (capital && isLower(before) && isUpper(m[0]))
    const okRight = !right || GENERIC_PARTS.has(right.toLowerCase()) || (capital && isLower(m[m.length - 1]) && isUpper(after))
    if (okLeft && okRight) return out()
    const whole = (left + m + right).toLowerCase()
    this.inside.set(whole, (this.inside.get(whole) ?? 0) + 1)
    return m
  }

  /** Base64 that holds text is rewritten inside and encoded again, so a reader can still decode the command. */
  private blobs(s: string, depth: number): string {
    BASE64.lastIndex = 0
    return s.replace(BASE64, (m) => {
      const decoded = base64Text(m)
      if (!decoded) return m
      const inner = this.text(decoded.text, depth + 1)
      return inner === decoded.text ? m : textBase64(inner, decoded.wide, m.endsWith('=') || m.length % 4 === 0)
    })
  }

  /** Every name in a string, replaced in one scan. */
  text(s: string, depth = 0, iban = true): string {
    if (s.length < 3) return s
    if (depth < 2 && s.length >= 24 && this.options.decode !== false) s = this.blobs(s, depth)
    const scanner = iban ? (this.scanner ??= this.build()) : (this.scannerPlain ??= this.build(false))
    scanner.lastIndex = 0
    const ext = !!this.options.external
    return s.replace(scanner, (...args) => {
      const m = args[0] as string
      const g = args[args.length - 1] as Record<string, string | undefined>
      if (g.rule !== undefined) return m
      if (g.email !== undefined) return this.email(m)
      if (g.sid !== undefined) return this.p.sid(m)
      if (g.mac !== undefined) return this.p.mac(m)
      if (g.ip4 !== undefined) return m.split('.').every((o) => Number(o) <= 255 && (o === '0' || !o.startsWith('0'))) ? this.p.ipv4(m, ext || this.inOrgNet(m)) : m
      if (g.ip6 !== undefined) return /[0-9a-f]/i.test(m) && (m.match(/:/g)?.length ?? 0) >= 2 ? this.p.ipv6(m, ext) : m
      if (g.guid !== undefined) return this.p.guid(m)
      if (g.phone !== undefined) return this.p.phone(m)
      if (g.iban !== undefined) return ibanValid(m) ? this.p.iban(m) : this.text(m, 2, false)
      if (g.fqdn !== undefined) return this.domain(m)
      if (g.word !== undefined) return this.word(m) ?? m
      if (g.usern !== undefined) {
        const out = this.word(m)
        return out && out !== m ? `${out}--` : m
      }
      if (g.org !== undefined) return this.orgMatch(m, args[args.length - 2] as string, args[args.length - 3] as number)
      return m
    })
  }

  /**
   * A second reading of a rewritten text, with its own pattern: the names of the first pass that are
   * still there. None are expected between word edges (`plain`); the organisation's names left
   * inside a longer word are listed apart. With `fix`, the text with each of them replaced.
   */
  leftovers(s: string, fix = false): Leftovers & { text: string } {
    const found: Leftovers = { plain: [], inside: [] }
    if (!this.checker) {
      const parts: string[] = []
      const domains = trieRegex(this.internalDomains, true)
      if (domains) parts.push(`(?<fqdn>(?<![\\p{L}\\p{N}_-])${domains}(?![\\p{L}\\p{N}_-]))`)
      const words = trieRegex(this.words.keys(), false, undefined, true)
      if (words) parts.push(`(?<word>${EDGE_B}${words}${EDGE_A})`)
      const org = trieRegex([...this.words].filter(([, t]) => t === 'label' || t === 'term').map(([w]) => w))
      if (org) parts.push(`(?<org>${org})`)
      this.checker = new RegExp(parts.length ? parts.join('|') : '(?!)', 'giu')
    }
    this.checker.lastIndex = 0
    const text = s.replace(this.checker, (...args) => {
      const m = args[0] as string
      const g = args[args.length - 1] as Record<string, string | undefined>
      const n = norm(m)
      if (g.org !== undefined) {
        // the whole word the name stands in: what the analyst lists to have it replaced
        const str = args[args.length - 2] as string
        let i = args[args.length - 3] as number
        let j = i + m.length
        while (i > 0 && j - i < 64 && (isLetter(str[i - 1]) || isDigit(str[i - 1]))) i--
        while (j < str.length && j - i < 64 && (isLetter(str[j]) || isDigit(str[j]))) j++
        found.inside.push(str.slice(i, j))
        return fix && this.options.strictNames ? this.atom(this.listed.has(n) ? 'term' : 'label', m) : m
      }
      const left = g.word !== undefined && this.typeOf(n) === 'person' ? this.asWord(m, n) : null
      if (left) {
        if (left === 'ordinary') found.inside.push(m)
        return m
      }
      // a name made of nothing but roles is its own pseudonym (svc-backup)
      const out = g.fqdn !== undefined ? this.domain(m) : (this.word(m) ?? m)
      if (out === m) return m
      found.plain.push(m)
      return fix ? out : m
    })
    return { ...found, text }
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

  /** Any value rewritten: every string in it, and the keys of its maps. */
  value(v: unknown, depth = 1): unknown {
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
