/**
 * The pseudonym gateway: what leaves for a model carries pseudonyms, what comes back is read as the
 * real names. It sits between the agent loop and whichever transport is chosen, so every path to a
 * model goes through it (the AI analyst, "ask", "explain", rule drafting, the review's narratives,
 * triage and summary): the conversation, the tool results, the case settings and the plan go out
 * rewritten; the answer, the reasoning and the arguments of the tool calls come back translated, so
 * the tools still run on the real case and the analyst reads real names. The model never holds a
 * name of the organisation, and neither does anything on the way to it.
 *
 * The names come from the case: its settings, the values of its identity fields (accounts,
 * computers, domains), and every text on its way out, read first for the shapes that name someone.
 * The key and what each pseudonym stands for stay in this browser (kv `ai-vault-<case>`, left out
 * of case bundles), so a name keeps its pseudonym from one turn and one session to the next.
 *
 * Before a turn is sent it is read a second time with a separate pattern for any name still in
 * it. One found is replaced; if it cannot be, the turn is not sent.
 */
import { Anonymizer, type AnonymizerState } from '../data/anonymize/engine'
import { Pseudonymizer, type MappingEntry, type WordType } from '../data/anonymize/pseudonyms'
import { pseudonymShaped, Reidentifier, StreamReidentifier, type WrittenReader } from '../data/anonymize/reverse'
import { getSource } from '../data/source'
import { getDb, type Case } from '../db/schema'
import { useStore } from '../state/store'
import type { AiTransport, ChatChunk, ChatTurnParams } from './transport'

export type PseudonymMode = 'auto' | 'on' | 'off'
type AiConfig = ReturnType<typeof useStore.getState>['aiConfig']

/** Whether what goes to the model is pseudonymized: always, never, or (by default) when the model is outside the organisation. */
export function pseudonymsOn(cfg: Pick<AiConfig, 'transport'> & { pseudonyms?: PseudonymMode }): boolean {
  const mode = cfg.pseudonyms ?? 'auto'
  return mode === 'on' || (mode === 'auto' && cfg.transport === 'claude')
}

/** What the model is told of the notation, with the system message. It names nothing of the case. */
export function notation(external: boolean): string {
  return (
    'The names of this case are pseudonyms. REMN translates them in both directions: use them exactly as written, in tool calls and in your answer, and do not try to guess what they stand for. ' +
    "user-… is an account; host-…, or a role before the same kind of tail (DC-…, SRV-FILE-…, WS-…), a computer; org-… a company or one of its domain names; name-… one part of a person's name; " +
    'term-… a confidential word; id-… an identifier. The tail belongs to the word, whatever it names: name-4be2c1 in a display name, user-4be2c1 in an account and in a mailbox are one and the same name, ' +
    'and two domains that share org-3fa9c2 share that name. "--" joins a pseudonym to what was written against it without a separator (j--user-4be2c1 is an initial then that name; org-3fa9c2--fr is that name then "fr"). ' +
    'term-…-form-… is the name term-… written another way (joined, with a hyphen), as a domain or an account carries it: the same company. ' +
    'org-…-lookalike-… is another name that imitates org-… (a typo, look-alike characters): treat it as impersonation of that organisation, never as the organisation. ' +
    'Private addresses are remapped inside their range with subnets kept, domain SIDs keep their RID, MAC addresses their vendor prefix, telephone numbers their prefix. ' +
    (external
      ? 'Internet addresses are replaced by addresses in 198.18.0.0/15 and outside domains by pseudonyms: they stand for real internet hosts that you cannot recognise or look up from memory. '
      : 'Internet addresses and outside domains are the real ones. ') +
    'Text found in base64 was decoded, rewritten the same way and encoded again.'
  )
}

interface VaultRecord {
  version: 1
  key: number[]
  types: Record<string, WordType>
  entries: MappingEntry[]
  terms: string[]
  /** words the analyst said are no names: left in clear */
  keep?: string[]
  /** the names learnt so far (data/anonymize/engine.ts) */
  names?: Partial<AnonymizerState>
  /** the last turns sent, in figures (no text) */
  log?: TurnRecord[]
}

/** One turn sent to a model, in figures: what the Anonymization page lists. */
export interface TurnRecord {
  at: number
  /** messages and characters sent */
  messages: number
  chars: number
  /** names replaced in the case so far */
  names: number
  /** names the second reading found and replaced */
  caught: number
  /** the organisation's names left inside longer words, with how often */
  inside: [string, number][]
  /** what the answer wrote as a pseudonym and no map knows */
  unread: string[]
}
const LOG_MAX = 40
const SENT_MAX = 20_000

export interface ShieldStats {
  /** names replaced so far in this case */
  names: number
  /** the organisation's names left inside longer words by the last turn, with how often */
  inside: [string, number][]
  /** names the second reading found and replaced in the last turn */
  caught: number
  /** what the last answer wrote as a pseudonym and no map knows (made up, or cut short) */
  unread?: string[]
  at: number
}

const vaultKey = (caseId: number) => `ai-vault-${caseId}`
export const IDENTITY_FACETS: ['events' | 'mails', string, string][] = [
  ['events', 'computer', 'computer'],
  ['events', 'workstation', 'workstation'],
  ['events', 'targetUser', 'targetuser'],
  ['events', 'subjectUser', 'subjectuser'],
  ['events', 'targetDomain', 'targetdomain'],
  ['events', 'subjectDomain', 'subjectdomain'],
  ['mails', 'fromDomain', 'fromdomain'],
]

/** The words a case's analyst listed as never to leave (the client's name, a project, a site). */
export async function loadTerms(caseId: number): Promise<string[]> {
  const rec = (await getDb().kv.get(vaultKey(caseId)))?.value as VaultRecord | undefined
  return rec?.terms ?? []
}

const WORD_ENTRIES = new Set<string>(['user', 'host', 'label', 'person', 'term', 'id', 'lookalike', 'form'])

/**
 * A case's pseudonyms read back in a text written or pasted outside a turn (the report's summary, a
 * note), or null when the case has none. Only the names are read: a pseudonymized address, SID or
 * number cannot be told from a real one in a text that may hold both.
 */
export async function vaultReader(caseId: number): Promise<WrittenReader | null> {
  const rec = (await getDb().kv.get(vaultKey(caseId)))?.value as VaultRecord | undefined
  const entries = rec?.entries ?? []
  if (!entries.length) return null
  // an address or a SID that is also a real one of the case is not pointed out
  const real = new Set(entries.map((e) => e.original.toLowerCase()))
  const numbers = new Map(entries.filter((e) => (e.type === 'ip' || e.type === 'sid') && !real.has(e.pseudonym.toLowerCase())).map((e) => [e.pseudonym.toLowerCase(), e.original]))
  return { names: new Reidentifier(entries.filter((e) => WORD_ENTRIES.has(e.type))), numbers }
}

/** One case's names, its key and what was replaced so far. */
export class Shield {
  private learnt = new Set<string>()
  private memo = new Map<string, { version: number; out: string }>()
  private reader: Reidentifier | null = null
  private readerSize = -1
  private savedSize = -1
  private pending = false
  terms: string[] = []
  keep: string[] = []
  log: TurnRecord[] = []
  /** the last turn as it left, kept in memory only: what the Anonymization page shows beside the real text */
  lastSent: { role: string; real: string; sent: string }[] = []
  stats: ShieldStats = { names: 0, inside: [], caught: 0, at: 0 }

  private constructor(
    readonly p: Pseudonymizer,
    readonly a: Anonymizer,
    readonly caseId: number | null,
    private key: Uint8Array,
  ) {}

  /** A case's shield, with what an earlier session replaced; without a case, a key for this page only. */
  static async open(kase: Case | null, options: { external: boolean; strictNames: boolean }): Promise<Shield> {
    const rec = kase?.id ? ((await getDb().kv.get(vaultKey(kase.id)))?.value as VaultRecord | undefined) : undefined
    const key = rec?.key?.length === 32 ? Uint8Array.from(rec.key) : crypto.getRandomValues(new Uint8Array(32))
    const p = await Pseudonymizer.create(key)
    if (rec) p.restore(rec.entries ?? [], rec.types ?? {})
    const a = new Anonymizer(p, { ...options, keepRuleIds: false, terms: rec?.terms ?? [], keep: rec?.keep ?? [] })
    const shield = new Shield(p, a, kase?.id ?? null, key)
    shield.terms = rec?.terms ?? []
    shield.keep = rec?.keep ?? []
    shield.log = rec?.log ?? []
    // a name learnt before is a name still, whether or not this session meets the field that told it
    if (rec?.names) a.load(rec.names)
    if (kase) await shield.prime(kase)
    return shield
  }

  /** The names the case already tells: its settings, and the values of its identity fields. */
  private async prime(kase: Case): Promise<void> {
    this.a.learn('case', kase)
    const ds = getSource(kase)
    for (const [source, field, key] of IDENTITY_FACETS) {
      const values = await ds.facets(source, field, 5000).catch(() => [])
      for (const v of values) if (typeof v.value === 'string') this.a.learnField(key, v.value)
    }
    this.a.finish()
  }

  configure(options: { external: boolean; strictNames: boolean }): void {
    if (!!this.a.options.external === options.external && !!this.a.options.strictNames === options.strictNames) return
    this.a.setOptions(options)
    // outside domains are learnt only while they are replaced: read what is sent again
    this.learnt.clear()
    this.memo.clear()
  }

  async setTerms(terms: string[]): Promise<void> {
    this.terms = [...new Set(terms.map((t) => t.trim()).filter((t) => t.length >= 3))]
    this.a.addTerms(this.terms)
    this.memo.clear()
    await this.save(true)
  }

  /** The words left in clear from now on (a common word, a town, a product the case took for a name). */
  async setKeep(words: string[]): Promise<void> {
    this.keep = [...new Set(words.map((t) => t.trim().toLowerCase()).filter((t) => t.length >= 2))]
    this.a.setKeep(this.keep)
    // a word taken off the list is a name again where the case tells it
    this.a.addTerms(this.terms)
    this.learnt.clear()
    this.memo.clear()
    await this.save(true)
  }

  /** One turn as it left: its figures for the log, and its texts for this page only. */
  sent(messages: { role: string; real: string; sent: string }[]): void {
    this.lastSent = messages.map((m) => ({ role: m.role, real: m.real.slice(0, SENT_MAX), sent: m.sent.slice(0, SENT_MAX) }))
    this.log = [
      ...this.log.slice(-(LOG_MAX - 1)),
      {
        at: Date.now(),
        messages: messages.length,
        chars: messages.reduce((n, m) => n + m.sent.length, 0),
        names: this.p.used.size,
        caught: this.stats.caught,
        inside: this.stats.inside.slice(0, 12),
        unread: [],
      },
    ]
    this.pending = true
  }

  /** What an answer, read back, still writes as a pseudonym: counted with the turn it answers. */
  unread(text: string): void {
    const found = pseudonymShaped(text)
    if (!found.length) return
    const all = [...new Set([...(this.stats.unread ?? []), ...found])].slice(0, 50)
    this.stats = { ...this.stats, unread: all }
    const last = this.log[this.log.length - 1]
    if (last) last.unread = all
    this.pending = true
  }

  /** Read a text on its way out for the names it tells: a record's fields when it holds JSON, and shapes anywhere. */
  learn(content: string): void {
    if (content.length < 3 || this.learnt.has(content)) return
    if (this.learnt.size > 2000) this.learnt.clear()
    this.learnt.add(content)
    for (const region of regions(content)) {
      if (!region.json) {
        this.a.learnFreeText(region.text)
        continue
      }
      const body = region.text.trim()
      try {
        this.a.learn('row', JSON.parse(body))
        continue
      } catch {
        // cut short: the pairs and the strings it still shows
      }
      const found = literals(body).found
      for (let k = 0; k < found.length; k++) {
        const v = literal(body.slice(found[k][0], found[k][1]))
        if (v === undefined) continue
        this.a.learnFreeText(v)
        // "key": "value"
        const key = k > 0 && found[k][0] - found[k - 1][1] <= 3 && body.slice(found[k - 1][1], found[k][0]).trim() === ':' ? literal(body.slice(found[k - 1][0], found[k - 1][1])) : undefined
        if (key && v.length <= 512) this.a.learnField(key.toLowerCase(), v)
      }
    }
  }

  /** A text as the model reads it. Where it holds JSON, each string is rewritten as the string it is, not as its escaped form. */
  out(content: string): string {
    if (content.length < 3) return content
    const hit = this.memo.get(content)
    if (hit && hit.version === this.a.version) return hit.out
    const out = rewriteJsonRegions(content, (s) => this.a.text(s))
    if (this.memo.size > 2000) this.memo.clear()
    this.memo.set(content, { version: this.a.version, out })
    return out
  }

  /** The strings of a value rewritten; its keys are the tool's or REMN's own and stay. */
  outValue(v: unknown, depth = 0): unknown {
    if (typeof v === 'string') return this.a.text(v)
    if (Array.isArray(v)) return v.map((x) => this.outValue(x, depth + 1))
    if (v && typeof v === 'object' && depth < 32) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.outValue(x, depth + 1)]))
    return v
  }

  learnValue(v: unknown): void {
    if (v && typeof v === 'object') this.a.learn('row', v)
    else if (typeof v === 'string') this.learn(v)
  }

  /** Pseudonyms read back, from everything replaced so far. */
  back(): Reidentifier {
    if (!this.reader || this.readerSize !== this.p.used.size) {
      this.reader = new Reidentifier(this.p.used.values(), this.p)
      this.readerSize = this.p.used.size
    }
    return this.reader
  }

  /**
   * The second reading of what is about to leave (`json` texts are read string by string, as they
   * were written). A name still there is replaced; the text is then read again, and one that is
   * still there stops the turn.
   */
  verify(texts: { text: string; json?: boolean }[]): string[] {
    this.a.inside.clear()
    let caught = 0
    const inside = new Map<string, number>()
    const read = (text: string, fix: boolean) => {
      let plain = 0
      const scan = (s: string) => {
        const r = this.a.leftovers(s, fix)
        plain += r.plain.length
        if (!fix) for (const m of r.inside) inside.set(m.toLowerCase(), (inside.get(m.toLowerCase()) ?? 0) + 1)
        return r.text
      }
      return { text: rewriteJsonRegions(text, scan), plain }
    }
    const out = texts.map(({ text, json }) => {
      const whole = json ? '```json' + text + '```' : text
      const first = read(whole, true)
      const result = first.plain || this.a.options.strictNames ? first.text : whole
      if (first.plain) {
        caught += first.plain
        const again = read(result, false)
        if (again.plain) throw new Error(`${again.plain} name(s) could not be replaced`)
      } else read(result, false)
      return json ? result.slice(7, -3) : result
    })
    this.stats = { names: this.p.used.size, inside: [...inside].sort((x, y) => y[1] - x[1]).slice(0, 50), caught, at: Date.now() }
    return out
  }

  async save(force = false): Promise<void> {
    const size = this.p.used.size + this.a.size
    if (this.caseId == null || (!force && !this.pending && this.savedSize === size)) return
    this.savedSize = size
    this.pending = false
    const value: VaultRecord = {
      version: 1,
      key: [...this.key],
      types: Object.fromEntries(this.p.types),
      entries: [...this.p.used.values()],
      terms: this.terms,
      keep: this.keep,
      names: this.a.snapshot(),
      log: this.log,
    }
    await getDb().kv.put({ key: vaultKey(this.caseId), value })
  }
}

function literal(text: string): string | undefined {
  try {
    const v: unknown = JSON.parse(text)
    return typeof v === 'string' ? v : undefined
  } catch {
    return undefined
  }
}

/**
 * A message cut into what is JSON and what is not: a tool result between its evidence markers, a
 * fenced json block, or a message that is JSON from its first character. Inside JSON a name can
 * stand behind an escape ("\njdupont" is a line break then a name), so its strings are read decoded.
 */
export function regions(content: string): { text: string; json: boolean }[] {
  const out: { text: string; json: boolean }[] = []
  const first = content.trimStart()[0]
  if ((first === '{' || first === '[') && !content.includes('<evidence')) return [{ text: content, json: true }]
  let at = 0
  for (;;) {
    const ev = content.indexOf('<evidence', at)
    const fence = content.indexOf('```json', at)
    const open = ev < 0 ? fence : fence < 0 ? ev : Math.min(ev, fence)
    if (open < 0) break
    const isFence = open === fence
    const start = isFence ? open + 7 : content.indexOf('>', open) + 1
    if (start <= 0) break
    const close = content.indexOf(isFence ? '```' : '</evidence>', start)
    const end = close < 0 ? content.length : close
    out.push({ text: content.slice(at, start), json: false }, { text: content.slice(start, end), json: true })
    at = end
    if (close < 0) break
  }
  if (at < content.length) out.push({ text: content.slice(at), json: false })
  return out
}

/** A message rewritten: its JSON regions string by string, the rest as text. */
export function rewriteJsonRegions(content: string, rewrite: (s: string) => string): string {
  let out = ''
  for (const region of regions(content)) out += region.json ? rewriteJson(region.text, rewrite) : rewrite(region.text)
  return out
}

/** Where the string literals of a JSON text are, read in one pass; `open` is where a last one starts that the text does not close. */
export function literals(text: string): { found: [number, number][]; open: number } {
  const found: [number, number][] = []
  for (let i = text.indexOf('"'); i >= 0;) {
    let j = i + 1
    while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1
    if (j >= text.length) return { found, open: i }
    found.push([i, j + 1])
    i = text.indexOf('"', j + 1)
  }
  return { found, open: -1 }
}

/** JSON text with each of its strings (keys too) rewritten; what a cut left of a last string as well. */
export function rewriteJson(text: string, rewrite: (s: string) => string): string {
  const { found, open } = literals(text)
  let out = ''
  let last = 0
  for (const [from, to] of found) {
    out += rewrite(text.slice(last, from))
    const v = literal(text.slice(from, to))
    out += v === undefined ? rewrite(text.slice(from, to)) : JSON.stringify(rewrite(v))
    last = to
  }
  if (open < 0) return out + rewrite(text.slice(last))
  // a string the cut left open: up to the cut's own note, or the end
  const noted = text.slice(open).search(/…\[truncated|\n… \(cut:/)
  const end = noted < 0 ? text.length : open + noted
  let stop = end
  let slashes = 0
  while (stop - slashes > open + 1 && text[stop - slashes - 1] === '\\') slashes++
  // a cut after half of an escape leaves a lone backslash
  if (slashes % 2) stop--
  const v = literal(`"${text.slice(open + 1, stop)}"`)
  if (v === undefined) return out + rewrite(text.slice(last))
  return out + rewrite(text.slice(last, open)) + '"' + JSON.stringify(rewrite(v)).slice(1, -1) + rewrite(text.slice(end))
}

// -----------------------------------------------------------------------------------------------
const shields = new Map<number | 'none', Promise<Shield>>()

function options(cfg: AiConfig): { external: boolean; strictNames: boolean } {
  return { external: !!cfg.pseudonymExternal, strictNames: !!cfg.pseudonymStrict }
}

/** The shield of a case (of the open one when none is given), opened once per page. */
export function shieldFor(kase: Case | null | undefined = useStore.getState().currentCase): Promise<Shield> {
  const id = kase?.id ?? 'none'
  let s = shields.get(id)
  if (!s) {
    s = Shield.open(kase ?? null, options(useStore.getState().aiConfig))
    shields.set(id, s)
    s.catch(() => shields.delete(id))
  }
  return s.then((shield) => {
    shield.configure(options(useStore.getState().aiConfig))
    return shield
  })
}

/** Test hook, and what a deleted case calls: forget the shields held in memory. */
export function resetShields(): void {
  shields.clear()
}

/** A turn as it leaves: every text learnt from, then rewritten, then read again. */
export function outbound(shield: Shield, p: ChatTurnParams): ChatTurnParams {
  for (const m of p.messages) {
    shield.learn(m.content || '')
    for (const c of m.tool_calls ?? []) shield.learnValue(c.arguments)
  }
  shield.learnValue(p.context)
  shield.a.finish()
  const contents = p.messages.map((m) => shield.out(m.content || ''))
  const context = shield.outValue(p.context) as Record<string, unknown>
  const calls = p.messages.map((m) => m.tool_calls?.map((c) => ({ ...c, arguments: shield.outValue(c.arguments) as Record<string, unknown> })))
  // one text per place a name could be: the second reading runs on what is sent
  const checked = shield.verify([...contents.map((text) => ({ text })), { text: JSON.stringify(context), json: true }, ...calls.map((c) => ({ text: c ? JSON.stringify(c) : '', json: true }))])
  const n = contents.length
  shield.sent(p.messages.map((m, i) => ({ role: m.role, real: m.content || '', sent: checked[i] })))
  return {
    ...p,
    messages: p.messages.map((m, i) => ({ ...m, content: checked[i], thinking: undefined, tool_calls: calls[i] ? (JSON.parse(checked[n + 1 + i]) as typeof m.tool_calls) : undefined })),
    context: { ...(JSON.parse(checked[n]) as Record<string, unknown>), pseudonyms: notation(!!shield.a.options.external) },
  }
}

/** Any transport, with pseudonyms on the way out and real names on the way back. */
export class PseudonymTransport implements AiTransport {
  readonly pseudonymized = true
  constructor(private inner: AiTransport) {}
  get kind() {
    return this.inner.kind
  }
  get endpoint() {
    return this.inner.endpoint
  }

  async chatTurn(p: ChatTurnParams, onChunk: (c: ChatChunk) => void, signal?: AbortSignal): Promise<void> {
    let shield: Shield
    let wire: ChatTurnParams
    try {
      shield = await shieldFor()
      wire = outbound(shield, p)
    } catch (e) {
      // nothing leaves that could not be rewritten
      onChunk({ type: 'error', error: `Pseudonymization failed, so nothing was sent to the model: ${(e as Error).message}` })
      onChunk({ type: 'done', model: p.model || '', stats: {} })
      return
    }
    useStore.getState().setAiShield(shield.stats)
    const back = shield.back()
    const text = new StreamReidentifier(back)
    const thinking = new StreamReidentifier(back)
    const drain = () => {
      const t = thinking.flush()
      if (t) onChunk({ type: 'thinking', content: t })
      const c = text.flush()
      if (c) {
        shield.unread(c)
        onChunk({ type: 'token', content: c })
      }
    }
    try {
      await this.inner.chatTurn(
        wire,
        (c) => {
          if (c.type === 'token') {
            const out = text.push(c.content)
            if (out) {
              shield.unread(out)
              onChunk({ type: 'token', content: out })
            }
          } else if (c.type === 'thinking') {
            const out = thinking.push(c.content)
            if (out) onChunk({ type: 'thinking', content: out })
          } else if (c.type === 'tool_calls') {
            drain()
            onChunk({ type: 'tool_calls', calls: c.calls.map((x) => ({ ...x, arguments: back.value(x.arguments) as Record<string, unknown> })) })
          } else {
            drain()
            onChunk(c)
          }
        },
        signal,
      )
    } finally {
      drain()
      useStore.getState().setAiShield(shield.stats)
      void shield.save().catch(() => undefined)
    }
  }

  async queryJson(question: string, context: Record<string, unknown>, model?: string) {
    const shield = await shieldFor()
    shield.learn(question)
    shield.learnValue(context)
    shield.a.finish()
    const [q, ctx] = shield.verify([{ text: shield.out(question) }, { text: JSON.stringify(shield.outValue(context)), json: true }])
    useStore.getState().setAiShield(shield.stats)
    const res = await this.inner.queryJson(q, JSON.parse(ctx) as Record<string, unknown>, model)
    const back = shield.back()
    void shield.save().catch(() => undefined)
    return { ...res, raw: back.text(res.raw), query: res.query ? (back.value(res.query) as Record<string, unknown>) : res.query }
  }

  listModels() {
    return this.inner.listModels()
  }
  capabilities(model: string) {
    return this.inner.capabilities(model)
  }
  ping() {
    return this.inner.ping()
  }
}
