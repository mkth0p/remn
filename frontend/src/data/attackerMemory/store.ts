/**
 * The attacker memory: infrastructure and methods of earlier cases, kept across cases in this
 * browser (docs/attacker-memory.md). A record holds what the analyst chose to remember of one
 * attacker and nothing of the client: no name, no account, no host, no title. It knows its case only
 * by the id it has here, so the page can name the case to the analyst who holds it; that name is
 * read from the case itself and never written in the record.
 *
 * Its rows are outside the keys a case bundle carries and outside what the model is given.
 */
import { ATTACKER_MEMORY_PREFIX, getDb } from '../../db/schema'
import { uuid4 } from '../../util/uuid'

/** `ip`..`agent` are assessed by the server (services/analysis/infrastructure.py); the rest are methods read here. */
export type TraitKind = 'ip' | 'domain' | 'hash' | 'app' | 'agent' | 'file' | 'service' | 'task' | 'command' | 'mailrule' | 'technique' | 'access'

export interface Trait {
  kind: TraitKind
  /** the form it is compared by */
  value: string
  /** the first and last day it was seen, UTC midnight */
  first: number | null
  last: number | null
}

export type Link = 'same' | 'different'

export interface Remembered {
  id: string
  /** what it is called where its case cannot be named: "R-4K7Q" */
  ref: string
  /** its case in this browser; null once that case was deleted */
  caseId: number | null
  /** kept when its case is deleted */
  keep: boolean
  savedAt: number
  traits: Trait[]
  /** each evidence file of its case, as a digest salted with the record's id: tells a copy of the case from another case */
  evidence: string[]
  /** what the analyst said of this record beside another case, by that case's id */
  links: Record<string, Link>
}

const KEY = (id: string) => `${ATTACKER_MEMORY_PREFIX}${id}`
/** values the analyst said are shared by strangers: they stop counting in every case */
const SHARED_KEY = 'attacker-memory-shared'

export const traitKey = (t: Pick<Trait, 'kind' | 'value'>) => `${t.kind}|${t.value}`

export async function loadMemory(): Promise<Remembered[]> {
  const rows = await getDb().kv.where('key').startsWith(ATTACKER_MEMORY_PREFIX).toArray()
  return rows.map((r) => r.value as Remembered).sort((a, b) => b.savedAt - a.savedAt)
}

export async function loadRecord(id: string): Promise<Remembered | null> {
  return ((await getDb().kv.get(KEY(id)))?.value as Remembered | undefined) ?? null
}

/** The evidence file as a record knows it. Salted, so that two records do not say they hold the same file. */
export async function evidenceDigest(recordId: string, sha256: string): Promise<string> {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${recordId}|${sha256.toLowerCase()}`))
  return [...new Uint8Array(bytes).slice(0, 16)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

const day = (ms: number | null) => (ms == null ? null : Math.floor(ms / 86_400_000) * 86_400_000)
const newRef = () => {
  const letters = '23456789ABCDEFGHJKMNPQRSTVWXYZ'
  return `R-${[...crypto.getRandomValues(new Uint8Array(4))].map((b) => letters[b % letters.length]).join('')}`
}

/** Remember these traits of a case, in place of what `replace` held. */
export async function remember(caseId: number, traits: Trait[], keep: boolean, replace?: string | null): Promise<Remembered> {
  const db = getDb()
  const files = (await db.evidence.where('caseId').equals(caseId).toArray()).map((e) => e.sha256Client || e.sha256Server || '').filter(Boolean)
  const before = replace ? await loadRecord(replace) : null
  const id = before?.id ?? uuid4().toLowerCase()
  const record: Remembered = {
    id,
    ref: before?.ref ?? newRef(),
    caseId,
    keep,
    savedAt: Date.now(),
    // named one by one: a trait never brings along what it was read from
    traits: traits.map((t) => ({ kind: t.kind, value: t.value, first: day(t.first), last: day(t.last) })),
    evidence: await Promise.all([...new Set(files)].map((f) => evidenceDigest(id, f))),
    links: before?.links ?? {},
  }
  await db.kv.put({ key: KEY(id), value: record })
  return record
}

export const forget = (id: string): Promise<void> => getDb().kv.delete(KEY(id))

async function change(id: string, edit: (r: Remembered) => void): Promise<void> {
  const db = getDb()
  await db.transaction('rw', db.kv, async () => {
    const r = await loadRecord(id)
    if (!r) return
    edit(r)
    await db.kv.put({ key: KEY(id), value: r })
  })
}

/** Take one trait out of a record; a record left with none is forgotten. */
export async function forgetTrait(id: string, t: Pick<Trait, 'kind' | 'value'>): Promise<void> {
  await change(id, (r) => {
    r.traits = r.traits.filter((x) => traitKey(x) !== traitKey(t))
  })
  if ((await loadRecord(id))?.traits.length === 0) await forget(id)
}

export const setKeep = (id: string, keep: boolean) => change(id, (r) => void (r.keep = keep))

/** What the analyst says of a record beside a case: the same attacker, another one, or nothing yet. */
export const setLink = (id: string, caseId: number, link: Link | null) =>
  change(id, (r) => {
    if (link) r.links[caseId] = link
    else delete r.links[caseId]
  })

export async function loadShared(): Promise<Set<string>> {
  return new Set(((await getDb().kv.get(SHARED_KEY))?.value as string[] | undefined) ?? [])
}

export async function setShared(t: Pick<Trait, 'kind' | 'value'>, shared: boolean): Promise<void> {
  const db = getDb()
  await db.transaction('rw', db.kv, async () => {
    const all = await loadShared()
    if (shared) all.add(traitKey(t))
    else all.delete(traitKey(t))
    await db.kv.put({ key: SHARED_KEY, value: [...all] })
  })
}
