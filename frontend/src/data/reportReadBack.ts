/**
 * Pseudonyms in the texts a report prints, read back as the names they stand for.
 *
 * What a model writes through the gateway (ai/gateway.ts) reaches the case in real names already.
 * A pseudonym can still stand in a text of the report: one pasted from an assistant outside REMN,
 * or one the model wrote in a form the gateway did not know then. So the report is read once more
 * when it is made: every written text (the summary, the narratives, the notes, the answers) has
 * the case's pseudonyms replaced by their names, and what is still written as a pseudonym after
 * that, which no map knows, is listed for the preflight.
 *
 * Only names are read back. A pseudonymized address, SID or telephone number looks like a real
 * one, and these texts hold real ones.
 */
import { pseudonymShaped, type WrittenReader } from './anonymize/reverse'
import type { ReportData } from './reportHtml'
import type { Finding } from '../db/schema'

/** The parts of a report that people or a model wrote. */
export type WrittenTexts = Pick<ReportData, 'summary' | 'reviews' | 'findings'> & Partial<Pick<ReportData, 'timeline' | 'tasks' | 'notes' | 'stories' | 'questions' | 'relationships'>>

export interface ReadBack<T> {
  data: T
  /** names put back */
  restored: number
  /** what is still written as a pseudonym: made up by a model, cut short, or another case's */
  unread: string[]
  /** addresses and SIDs written in a text that are this case's pseudonyms, with what each stands for: left as written */
  numbers: [string, string][]
}

const NUMBER = /(?<![\w.-])(?:(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)|S-1-5-21-\d{1,12}-\d{1,12}-\d{1,12}(?:-\d{1,12})?(?![\d-]))/gi

export function readBackReport<T extends WrittenTexts>(d: T, reader: WrittenReader | null): ReadBack<T> {
  const back = reader?.names
  const unread = new Set<string>()
  const numbers = new Map<string, string>()
  let restored = 0
  const fix = (s: string): string => {
    if (s.length < 9) return s
    let out = s
    if (back) {
      const before = back.hits
      out = back.text(s)
      restored += back.hits - before
    }
    for (const t of pseudonymShaped(out)) unread.add(t)
    if (reader?.numbers.size) {
      NUMBER.lastIndex = 0
      for (const m of out.matchAll(NUMBER)) {
        const original = reader.numbers.get(m[0].toLowerCase())
        if (original) numbers.set(m[0], original)
      }
    }
    return out
  }
  // the same object when nothing in it changed, so what holds it by reference still does
  const deep = <V>(v: V, depth = 0): V => {
    if (typeof v === 'string') return fix(v) as V
    if (!v || typeof v !== 'object' || depth > 12) return v
    if (Array.isArray(v)) {
      const out = v.map((x) => deep(x, depth + 1))
      return out.some((x, i) => x !== v[i]) ? (out as V) : v
    }
    if (Object.getPrototypeOf(v) !== Object.prototype) return v
    let changed = false
    const out: Record<string, unknown> = {}
    for (const [k, x] of Object.entries(v)) {
      const y = deep(x, depth + 1)
      if (y !== x) changed = true
      out[k] = y
    }
    return changed ? (out as V) : v
  }
  // a finding's rows are the evidence's own words: only its note is a written text
  const swapped = new Map<Finding, Finding>()
  const finding = (f: Finding): Finding => {
    if (!f.notes) return f
    let out = swapped.get(f)
    if (!out) {
      const notes = fix(f.notes)
      out = notes === f.notes ? f : { ...f, notes }
      swapped.set(f, out)
    }
    return out
  }
  const findings = d.findings.map(finding)
  const all = d as T & Partial<ReportData>
  const swap = (list: Finding[]) => (list.some((f) => swapped.get(f) && swapped.get(f) !== f) ? list.map((f) => swapped.get(f) ?? f) : list)
  const data: T = {
    ...d,
    summary: fix(d.summary),
    reviews: deep(d.reviews),
    findings: findings.some((f, i) => f !== d.findings[i]) ? findings : d.findings,
    ...(d.timeline && { timeline: deep(d.timeline) }),
    ...(d.tasks && { tasks: deep(d.tasks) }),
    ...(d.notes && { notes: deep(d.notes) }),
    ...(d.questions && { questions: deep(d.questions) }),
    ...(d.relationships && { relationships: deep(d.relationships) }),
    ...(d.stories && { stories: d.stories.map((s) => (s.note || s.decisions ? { ...s, note: s.note && fix(s.note), decisions: deep(s.decisions) } : s)) }),
    // the same findings, held by what groups them
    ...(all.incidents && { incidents: all.incidents.map((i) => ({ ...i, lead: swapped.get(i.lead) ?? i.lead, findings: swap(i.findings) })) }),
    ...(all.membersOf && { membersOf: new Map([...all.membersOf].map(([k, list]) => [k, swap(list)])) }),
  }
  return { data, restored, unread: [...unread].sort(), numbers: [...numbers].sort() }
}
