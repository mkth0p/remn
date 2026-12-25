/**
 * Personal data in a message, by category, to count it: how many messages hold some, and how many
 * distinct values there are. Nothing here says whose data it is, and no value leaves this file: a
 * message gives a short hash of each value it holds, enough to count one value once across messages.
 *
 * Two kinds of category, counted apart because they do not weigh the same:
 * - values, found by their form and, where the form has one, their check digits (IBAN, card, social
 *   security and national numbers); a form too common to stand alone needs a word beside it;
 * - subjects, found by words (health, pay, justice): the message speaks of it, which a person has
 *   to read to confirm. The words are French and English.
 */

export type CategoryId =
  | 'bank'
  | 'card'
  | 'national-id'
  | 'identity-document'
  | 'birth-date'
  | 'phone'
  | 'email'
  | 'postal-address'
  | 'password'
  | 'pay-tax'
  | 'employment'
  | 'health'
  | 'union'
  | 'justice'
  | 'beliefs'
  | 'private-life'

export interface Category {
  id: CategoryId
  kind: 'value' | 'subject'
  /** special category of article 9, or offences data of article 10 GDPR */
  special: boolean
}

export const CATEGORIES: Category[] = [
  { id: 'national-id', kind: 'value', special: false },
  { id: 'identity-document', kind: 'value', special: false },
  { id: 'bank', kind: 'value', special: false },
  { id: 'card', kind: 'value', special: false },
  { id: 'password', kind: 'value', special: false },
  { id: 'birth-date', kind: 'value', special: false },
  { id: 'postal-address', kind: 'value', special: false },
  { id: 'phone', kind: 'value', special: false },
  { id: 'email', kind: 'value', special: false },
  { id: 'health', kind: 'subject', special: true },
  { id: 'union', kind: 'subject', special: true },
  { id: 'beliefs', kind: 'subject', special: true },
  { id: 'private-life', kind: 'subject', special: true },
  { id: 'justice', kind: 'subject', special: true },
  { id: 'pay-tax', kind: 'subject', special: false },
  { id: 'employment', kind: 'subject', special: false },
]

/** What one message holds: for a value category the hashes of its values, for a subject an empty list. */
export type Found = Partial<Record<CategoryId, string[]>>

/** the characters of one message read */
export const MAX_TEXT = 2_000_000

/** A 53-bit hash (cyrb53): enough to tell values apart in one case, and not the value. */
function hash(s: string): string {
  let a = 0xdeadbeef
  let b = 0x41c6ce57
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    a = Math.imul(a ^ c, 2654435761)
    b = Math.imul(b ^ c, 1597334677)
  }
  a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909)
  b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909)
  return (4294967296 * (2097151 & b) + (a >>> 0)).toString(36)
}

const mod97 = (digits: string) => {
  let r = 0
  for (const c of digits) r = (r * 10 + Number(c)) % 97
  return r
}
const luhn = (d: string) => {
  let sum = 0
  for (let i = 0; i < d.length; i++) {
    let n = Number(d[d.length - 1 - i])
    if (i % 2 && (n *= 2) > 9) n -= 9
    sum += n
  }
  return sum % 10 === 0
}
const compact = (s: string) => s.replace(/[\s.\u00a0-]/g, '').toUpperCase()

/** IBAN length by country (SWIFT registry) */
const IBAN: Record<string, number> = Object.fromEntries(
  'AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BR29 CH21 CY28 CZ24 DE22 DK18 EE20 ES24 FI18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 HR21 HU28 IE22 IL23 IS26 IT27 JO30 KW30 KZ20 LB28 LI21 LT20 LU20 LV21 MC27 MD24 ME22 MK19 MR27 MT31 NL18 NO15 PK24 PL28 PS29 PT25 QA29 RO24 RS22 SA24 SE24 SI19 SK24 SM27 TN24 TR26 UA29'
    .split(' ')
    .map((x) => [x.slice(0, 2), Number(x.slice(2))]),
)
export function validIban(v: string): boolean {
  const digits = (v.slice(4) + v.slice(0, 4)).replace(/[A-Z]/g, (c) => String(c.charCodeAt(0) - 55))
  return IBAN[v.slice(0, 2)] === v.length && /^\d+$/.test(digits) && mod97(digits) === 1
}
/** The French account number's key, on its 21 characters (letters counted as the banks count them). */
export function validRib(v: string): boolean {
  const n = v.slice(0, 21).replace(/[A-Z]/g, (c) => String('ABCDEFGHI'.includes(c) ? c.charCodeAt(0) - 64 : 'JKLMNOPQR'.includes(c) ? c.charCodeAt(0) - 73 : c.charCodeAt(0) - 81))
  if (!/^\d{21}$/.test(n) || !/^\d{2}$/.test(v.slice(21))) return false
  return 97 - ((89 * Number(n.slice(0, 5)) + 15 * Number(n.slice(5, 10)) + 3 * mod97(n.slice(10))) % 97) === Number(v.slice(21))
}
/** The French social security number's key (Corsica's 2A and 2B read as 19 and 18). */
export const validNir = (v: string) => 97 - mod97(v.slice(0, 13).replace('2A', '19').replace('2B', '18')) === Number(v.slice(13))
function validCodiceFiscale(v: string): boolean {
  const odd = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23]
  let s = 0
  for (let i = 0; i < 15; i++) {
    const c = v.charCodeAt(i)
    const n = c < 58 ? c - 48 : c - 65
    s += i % 2 ? n : odd[n]
  }
  return String.fromCharCode(65 + (s % 26)) === v[15]
}
const validNiss = (v: string) => {
  const key = Number(v.slice(9))
  return 97 - mod97(v.slice(0, 9)) === key || 97 - mod97(`2${v.slice(0, 9)}`) === key
}
const validBsn = (v: string) => [...v].reduce((t, c, i) => t + Number(c) * (i === 8 ? -1 : 9 - i), 0) % 11 === 0
const validEan = (v: string) => [...v].reduce((t, c, i) => t + Number(c) * (i % 2 ? 3 : 1), 0) % 10 === 0
function validSteuerId(v: string): boolean {
  let p = 10
  for (const c of v.slice(0, 10)) {
    const s = (Number(c) + p) % 10 || 10
    p = (2 * s) % 11
  }
  return (11 - p) % 10 === Number(v[10])
}
/** A check digit of a machine-readable zone (ICAO 9303). */
function mrzDigit(v: string): number {
  return [...v].reduce((t, c, i) => t + (c === '<' ? 0 : /\d/.test(c) ? Number(c) : c.charCodeAt(0) - 55) * [7, 3, 1][i % 3], 0) % 10
}

interface Finder {
  id: CategoryId
  re: RegExp
  /** the value to count, or null when it is not one; near is the text around it, folded */
  value: (m: RegExpMatchArray, near: () => string) => string | null
}

/** Text folded for words: no accents, lower case. */
export const fold = (s: string) =>
  s
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[\u2018\u2019]/g, "'")
    .toLowerCase()

const near = (words: RegExp) => (around: () => string) => words.test(around())
const cardWords = near(/\b(carte|card|cb|visa|mastercard|amex|cvv|cvc|expir)/)
const nirWords = near(/securite sociale|\bnir\b|\bn[°o]? ?secu|\binsee\b|immatriculation/)
const TITLE = '(?:n[°ºo]\\.?|num[ée]ro|number|no\\.?|#)?'

const FINDERS: Finder[] = [
  {
    id: 'bank',
    re: /(?<![A-Z0-9])[A-Z]{2}\d{2}(?:[ \u00a0.-]?[A-Z0-9]){11,30}(?![A-Z0-9])/g,
    value: (m) => {
      const v = compact(m[0])
      const iban = v.slice(0, IBAN[v.slice(0, 2)] ?? 0)
      if (!iban || iban.length > v.length || !validIban(iban)) return null
      // a French IBAN and the RIB printed beside it are one account
      return /^(FR|MC)/.test(iban) ? `rib${iban.slice(4)}` : iban
    },
  },
  {
    id: 'bank',
    re: /(?<![A-Z0-9])\d{5}[ \u00a0]\d{5}[ \u00a0][A-Z0-9]{11}[ \u00a0]\d{2}(?![A-Z0-9])/g,
    value: (m) => (validRib(compact(m[0])) ? `rib${compact(m[0])}` : null),
  },
  {
    id: 'card',
    re: /(?<![\dA-Z.,-])(?<!\d )(?:3[47]\d{2}[ -]?\d{6}[ -]?\d{5}|(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|5\d{2}))([ -]?)\d{4}\1\d{4}\1\d{4})(?![\dA-Z])(?! ?\d)/g,
    value: (m, around) => {
      const v = compact(m[0])
      // sixteen digits in a row pass the check one time in ten: a run without spaces needs a word beside it
      return luhn(v) && !/^(\d)\1+$/.test(v) && (/[ -]/.test(m[0]) || cardWords(around)) ? v : null
    },
  },
  {
    id: 'national-id',
    re: /(?<![\dA-Z])[1-478][ \u00a0.]?\d{2}[ \u00a0.]?(?:0[1-9]|1[0-2]|[2-9]\d)[ \u00a0.]?(?:\d{2}|2[AB])[ \u00a0.]?\d{3}[ \u00a0.]?\d{3}(?:[ \u00a0./-]{0,3}\d{2})?(?![\dA-Z])/gi,
    value: (m, around) => {
      const v = m[0].replace(/[^0-9A-B]/gi, '').toUpperCase()
      if (v.length === 15) return validNir(v) ? `nir${v.slice(0, 13)}` : null
      return v.length === 13 && nirWords(around) ? `nir${v}` : null
    },
  },
  { id: 'national-id', re: /(?<![A-Z0-9])[A-Z]{6}\d{2}[A-EHLMPRST]\d{2}[A-Z]\d{3}[A-Z](?![A-Z0-9])/g, value: (m) => (validCodiceFiscale(m[0]) ? `it${m[0]}` : null) },
  {
    id: 'national-id',
    re: /(?<!\d)\d{2}[. ]?(?:0\d|1[0-2])[. ]?[0-3]\d[- ]?\d{3}[. ]?\d{2}(?!\d)/g,
    value: (m, around) => {
      const v = m[0].replace(/\D/g, '')
      return validNiss(v) && (/^\d{2}\.\d{2}\.\d{2}-\d{3}\.\d{2}$/.test(m[0]) || near(/registre national|\bniss\b|rijksregister|national register/)(around)) ? `be${v}` : null
    },
  },
  { id: 'national-id', re: /(?<!\d)756[. ]?\d{4}[. ]?\d{4}[. ]?\d{2}(?!\d)/g, value: (m) => (validEan(m[0].replace(/\D/g, '')) ? `ch${m[0].replace(/\D/g, '')}` : null) },
  {
    id: 'national-id',
    re: /(?<![A-Z0-9])(?:[XYZ]\d{7}|\d{8})[- ]?[A-Z](?![A-Z0-9])/g,
    value: (m, around) => {
      const v = compact(m[0])
      const n = Number(v.slice(0, -1).replace(/^[XYZ]/, (c) => String('XYZ'.indexOf(c))))
      return 'TRWAGMYFPDXBNJZSQVHLCKE'[n % 23] === v.slice(-1) && near(/\b(dni|nif|nie|documento)\b/)(around) ? `es${v}` : null
    },
  },
  {
    id: 'national-id',
    re: /(?<![A-Z0-9])[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D](?![A-Z0-9])/g,
    value: (m, around) => (near(/national insurance|\bnino\b|\bni n/)(around) ? `uk${compact(m[0])}` : null),
  },
  {
    id: 'national-id',
    re: /(?<![\d-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])/g,
    value: (m, around) => (near(/social security|\bssn\b/)(around) ? `us${m[0]}` : null),
  },
  {
    id: 'national-id',
    re: /(?<!\d)\d{9}(?!\d)/g,
    value: (m, around) => (validBsn(m[0]) && near(/\bbsn\b|burgerservice/)(around) ? `nl${m[0]}` : null),
  },
  {
    id: 'national-id',
    re: /(?<!\d)[1-9]\d(?: ?\d{3}){3}(?!\d)/g,
    value: (m, around) => (validSteuerId(compact(m[0])) && near(/steuer-?id|steueridentifikation|\bidnr\b/)(around) ? `de${compact(m[0])}` : null),
  },
  {
    id: 'identity-document',
    re: new RegExp(
      `(?:passe?port|carte (?:nationale )?d['’]identit[ée]|\\bCNI|identity card|id card|titre de s[ée]jour|residence permit|permis de conduire|driv(?:ing|er['’]?s) licen[cs]e)[ \\u00a0]{0,3}${TITLE}[ \\u00a0]{0,3}(?:is|est|:|=)?[ \\u00a0]{0,3}([A-Z0-9]{7,12})(?![A-Za-z0-9])`,
      'gi',
    ),
    value: (m) => (m[1].replace(/\D/g, '').length >= 5 ? `doc${m[1].toUpperCase()}` : null),
  },
  {
    id: 'identity-document',
    re: /(?<![A-Z0-9<])([A-Z0-9<]{9})(\d)[A-Z<]{3}(\d{6})(\d)[MFX<]\d{7}/g,
    value: (m) => (mrzDigit(m[1]) === Number(m[2]) && mrzDigit(m[3]) === Number(m[4]) ? `doc${m[1].replace(/</g, '')}` : null),
  },
  {
    id: 'birth-date',
    re: /(?:n[ée]{1,2}(?:\(e\)|\.e)? le|date de naissance|date of birth|\bd\.?o\.?b\b\.?|born on|geboren am|geburtsdatum|fecha de nacimiento|data di nascita)[ \u00a0]{0,3}:?[ \u00a0]{0,3}(\d{1,2}(?:er)?[ ./-](?:\d{1,2}|\p{L}{3,10}\.?)[ ./,-]{1,2}(?:19|20)?\d{2}|(?:19|20)\d{2}-\d{2}-\d{2}|\p{L}{3,10} \d{1,2},? (?:19|20)\d{2})(?!\d)/giu,
    value: (m) => fold(m[1]).replace(/[^a-z0-9]+/g, ' '),
  },
  {
    id: 'phone',
    re: /(?<![\w+.,/=-])(?:\+|00)[1-9]\d{0,2}(?:[ \u00a0.-]?\(0\))?(?:[ \u00a0.-]?\d){7,12}(?!\d)/g,
    value: (m) => {
      const v = m[0].replace(/\(0\)/, '').replace(/\D/g, '').replace(/^00/, '')
      return v.length >= 9 && v.length <= 15 ? v : null
    },
  },
  {
    id: 'phone',
    re: /(?<![\w+.,/=-])(?<!\d[ \u00a0])0[1-9](?:[ \u00a0.-]?\d{2}){4}(?![\w=-])(?![ \u00a0.]\d)/g,
    value: (m) => `33${m[0].replace(/\D/g, '').slice(1)}`,
  },
  { id: 'email', re: /(?<![\w.+-])[\w.+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,5}(?![\w-])/gi, value: (m) => m[0].toLowerCase() },
  {
    id: 'postal-address',
    re: /(?<![\w./-])\d{1,4}(?: ?(?:bis|ter|quater|[a-d]))?,? {1,2}(?:rue|avenue|av\.|boulevard|bd\.?|place|chemin|impasse|all[ée]e|route|quai|cours|square|passage) [^\n\d,;<>]{3,60}[\s,;-]{1,6}(?:(?:F-)?\d{5}|[^\n\d<>]{3,40}[\s,-]{1,3}\d{5})(?!\d)/gi,
    value: (m) =>
      fold(m[0])
        .replace(/[^a-z0-9]+/g, ' ')
        .trim(),
  },
  {
    id: 'postal-address',
    re: /(?<![\w./-])\d{1,5}[a-z]? (?:[A-Z][\w'’]{1,20} ){1,3}(?:Street|St|Road|Rd|Avenue|Ave|Lane|Drive|Dr|Square|Way|Close|Court|Boulevard|Blvd)\b[\s,.][^<>]{0,60}?(?:\b[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}\b|\b[A-Z]{2} \d{5}\b)/g,
    value: (m) =>
      fold(m[0])
        .replace(/[^a-z0-9]+/g, ' ')
        .trim(),
  },
  {
    id: 'postal-address',
    re: /(?<!\p{L})\p{Lu}[\p{L}-]{2,30}(?:stra(?:ß|ss)e|str\.|weg|platz|allee) \d{1,4}[a-z]?[\s,]{1,4}(?:D-)?\d{5} \p{Lu}\p{L}+/gu,
    value: (m) =>
      fold(m[0])
        .replace(/[^a-z0-9]+/g, ' ')
        .trim(),
  },
  {
    id: 'password',
    re: /(?:mot de passe|mdp|password|passwd|pwd|passcode|passwort|contrase[ñn]a)(?: (?:provisoire|temporaire|wifi|initial|temporary))?[ \u00a0]{0,3}(?::|=| est | is )[ \u00a0]{0,3}["'«]?([^\s"'<>«»]{5,64})/gi,
    // a sentence about passwords ("password: required") and a link are not one
    value: (m) => (/^https?:|^(?:required|expired|oubli|forgot|perdu|\*+$|\.+$|x+$)/i.test(m[1]) || !/[\d\W_]/.test(m[1].replace(/[.,;:!?)]+$/, '')) ? null : m[1]),
  },
]

/** Subjects, on folded text; attachment names have their separators read as spaces. */
const SUBJECTS: { id: CategoryId; re: RegExp }[] = [
  {
    id: 'health',
    re: /\b(?:arrets? (?:de travail|maladie)|certificats? medica(?:l|ux)|dossiers? medica(?:l|ux)|comptes?[ -]rendus? (?:medical|d'hospitalisation|operatoire)|hospitalise[es]?|hospitalisation|medecine? (?:traitant|du travail)|ordonnance medicale|traitement medical|accident du travail|mi-temps therapeutique|avis d'inaptitude|pension d'invalidite|handicap(?:e|ee|es)?|rqth|grossesse|enceinte|conge maternite|bilan sanguin|analyses? de sang|feuilles? de soins?|carte vitale|chimiotherapie|depression|burn[ -]?out|sick (?:leave|note)|medical (?:certificate|records?|report|condition|leave)|diagnosed with|hospitali[sz]ed|pregnan(?:t|cy)|maternity leave|disability|blood test|chemotherapy|surgery|doctor's note|health insurance (?:number|claim))\b/,
  },
  { id: 'union', re: /\b(?:delegue[es]? syndica(?:l|le|ux)|adhesion syndicale|cotisations? syndicales?|syndique[es]?|(?:trade|labou?r) union (?:member|membership|dues|representative))\b/ },
  {
    id: 'beliefs',
    re: /\b(?:confession religieuse|convictions? (?:religieuses?|politiques?)|appartenance (?:religieuse|politique|ethnique)|origine ethnique|adherente? au parti|religious beliefs?|political (?:opinions?|affiliation)|ethnic origin|racial origin)\b/,
  },
  { id: 'private-life', re: /\b(?:orientation sexuelle|vie sexuelle|sexual orientation|sex life|homosexuel(?:le)?s?|transgenre|transgender)\b/ },
  {
    id: 'justice',
    re: /\b(?:casiers? judiciaires?|condamnation penale|garde a vue|mise en examen|depot de plainte|porter plainte|tribunal (?:correctionnel|judiciaire)|criminal (?:record|conviction|offen[cs]e)|police report|arrest warrant)\b/,
  },
  {
    id: 'pay-tax',
    re: /\b(?:bulletins? de (?:paie|paye|salaire)|fiches? de (?:paie|paye)|salaires? (?:brut|net|annuel|mensuel)s?|remunerations? (?:brute|nette|annuelle|mensuelle)s?|avis d'(?:imposition|impot)|revenu fiscal|pay ?slips?|pay ?stubs?|(?:gross|net|annual|base) salary|tax return|w-2 form|saisie sur salaire)\b/,
  },
  {
    id: 'employment',
    re: /\b(?:contrats? de travail|lettres? de licenciement|licenciement pour|entretiens? annuels?|(?:avertissement|sanction|procedure) disciplinaires?|curriculum vitae|lettre de motivation|rupture conventionnelle|solde de tout compte|employment contract|performance review|disciplinary (?:action|hearing|procedure)|termination letter|cover letter)\b/,
  },
]

/** The attachment names that say what a file is where its content was not read (a scan of an identity card). */
const NAMED: { id: CategoryId; re: RegExp }[] = [
  { id: 'identity-document', re: /\b(?:cni|passe?ports?|carte (?:nationale )?d ?identite|titre de sejour|permis de conduire|id card|driving licen[cs]e|residence permit)\b/ },
  { id: 'bank', re: /\b(?:rib|iban|releve d ?identite bancaire|bank details)\b/ },
]

export interface MessageText {
  subject: string
  body: string
  attachments: { name: string; text?: string | null }[]
}

/** What a message holds. The attachments' names are read too, and their text where the import kept it. */
export function findPersonalData(m: MessageText): Found {
  const out = new Map<CategoryId, Set<string>>()
  const add = (id: CategoryId, v?: string) => {
    const s = out.get(id) ?? new Set<string>()
    if (v != null) s.add(hash(v))
    out.set(id, s)
  }
  for (const part of [`${m.subject}\n${m.body}`, ...m.attachments.map((a) => a.text ?? '')]) {
    const text = part.slice(0, MAX_TEXT)
    if (!text.trim()) continue
    // what one finder took is blanked for the next: a piece of an IBAN can read as a telephone number
    let left = text
    for (const f of FINDERS) {
      const taken: [number, number][] = []
      for (const hit of left.matchAll(f.re)) {
        const at = hit.index
        const v = f.value(hit, () => fold(text.slice(Math.max(0, at - 60), at + hit[0].length + 30)))
        if (!v) continue
        add(f.id, v)
        taken.push([at, at + hit[0].length])
      }
      if (!taken.length) continue
      let kept = ''
      let from = 0
      for (const [a, b] of taken) {
        kept += left.slice(from, a) + ' '.repeat(b - a)
        from = b
      }
      left = kept + left.slice(from)
    }
    const words = fold(text)
    for (const s of SUBJECTS) if (s.re.test(words)) add(s.id)
  }
  for (const a of m.attachments) {
    const name = fold(a.name).replace(/[_.\-']+/g, ' ')
    for (const s of SUBJECTS) if (s.re.test(name)) add(s.id)
    // the document is counted once under its name, unless its own text already gave the number
    for (const s of NAMED) if (s.re.test(name) && !out.get(s.id)?.size) add(s.id)
  }
  return Object.fromEntries([...out].map(([k, v]) => [k, [...v]]))
}

export interface CategoryCount extends Category {
  /** messages holding some, among those established as exposed, and among those only possibly so */
  established: number
  possible: number
  /** distinct values in the established messages, and in all of them; null for a subject */
  values: { established: number; all: number } | null
  /** the messages, to open them */
  messages: string[]
}

export interface PersonalDataCount {
  categories: CategoryCount[]
  /** messages whose content was read, and those exposed whose content the case does not hold */
  read: { established: number; possible: number }
  notRead: { established: number; possible: number }
  /** messages holding at least one category */
  holding: { established: number; possible: number }
  /** distinct addresses writing or written to in these messages */
  correspondents: { established: number; all: number }
  /** attached files of the read messages, and those whose text the case does not hold (images, scans, other formats) */
  attachments: { total: number; unread: number }
}

export interface ScannedMessage {
  key: string
  established: boolean
  /** null: the case does not hold the content */
  scan: { found: Found; correspondents: string[]; attachments: number; unread: number } | null
}

export function hashCorrespondents(addresses: string[]): string[] {
  return [...new Set(addresses.map((a) => a.trim().toLowerCase()).filter((a) => a.includes('@')))].map(hash)
}

/** The counts over a set of messages. */
export function countPersonalData(messages: ScannedMessage[]): PersonalDataCount {
  const read = { established: 0, possible: 0 }
  const notRead = { established: 0, possible: 0 }
  const holding = { established: 0, possible: 0 }
  const attachments = { total: 0, unread: 0 }
  const people = { established: new Set<string>(), all: new Set<string>() }
  const by = new Map(CATEGORIES.map((c) => [c.id, { established: 0, possible: 0, est: new Set<string>(), all: new Set<string>(), messages: [] as string[] }]))
  for (const m of messages) {
    const side = m.established ? 'established' : 'possible'
    if (!m.scan) {
      notRead[side]++
      continue
    }
    read[side]++
    attachments.total += m.scan.attachments
    attachments.unread += m.scan.unread
    for (const c of m.scan.correspondents) {
      people.all.add(c)
      if (m.established) people.established.add(c)
    }
    const found = Object.entries(m.scan.found) as [CategoryId, string[]][]
    if (found.length) holding[side]++
    for (const [id, values] of found) {
      const c = by.get(id)!
      c[side]++
      c.messages.push(m.key)
      for (const v of values) {
        c.all.add(v)
        if (m.established) c.est.add(v)
      }
    }
  }
  return {
    categories: CATEGORIES.map((c) => {
      const n = by.get(c.id)!
      return { ...c, established: n.established, possible: n.possible, values: c.kind === 'value' ? { established: n.est.size, all: n.all.size } : null, messages: n.messages }
    }),
    read,
    notRead,
    holding,
    correspondents: { established: people.established.size, all: people.all.size },
    attachments,
  }
}
