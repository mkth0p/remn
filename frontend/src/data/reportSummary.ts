import { runAgent } from '../ai/chat'
import { appendLedger } from '../ai/ledger'
import { sha256Hex } from '../util/export'
import { getDb, type Case } from '../db/schema'
import { buildIncidents } from '../rules/incidents'
import { loadChains } from './chains'
import { chainSeverity, loadChainReviews, loadReportSettings, selectForReport } from './review'
import { getSource } from './source'

/**
 * The executive summary drafted by the model from what the report will carry: reviewed chains
 * (with their narratives), incidents (with their notes) and flagged indicators. Used by the Report
 * page's button and at the end of an AI triage pass. Stored in kv `report-summary-<case>`.
 */
export async function draftExecutiveSummary(kase: Case, opts: { signal?: AbortSignal; model?: string } = {}): Promise<string> {
  const caseId = kase.id!
  const db = getDb()
  const [findings, chainRes, reviews, settings, iocRes] = await Promise.all([
    db.findings.where('caseId').equals(caseId).toArray(),
    loadChains(caseId),
    loadChainReviews(caseId),
    loadReportSettings(caseId),
    getSource(kase)
      .listIocs({ onlyBad: true, limit: 500 })
      .catch(() => ({ rows: [] })),
  ])
  const chains = chainRes?.chains ?? []
  const selection = selectForReport(findings, chains, reviews, settings)
  const incidents = buildIncidents(selection.findings, { chains: selection.chains, severityOf: (c) => chainSeverity(c, reviews[c.id]) }).filter((i) => i.kind !== 'chain')
  const data = {
    case: { name: kase.name, analyst: kase.analyst, settings: { internalDomains: kase.settings.internalDomains } },
    summary: await getSource(kase).summary(),
    report: { minSeverity: settings.minSeverity, printedFindings: selection.findings.length, printedIncidents: incidents.length, printedChains: selection.chains.length },
    chains: selection.chains
      .slice(0, 10)
      .map((c) => ({ recipient: c.identityLabel, severity: chainSeverity(c, reviews[c.id]), verdict: reviews[c.id]?.verdict, narrative: reviews[c.id]?.narrative || c.summary })),
    incidents: incidents.slice(0, 40).map((i) => ({ title: i.title, severity: i.severity, status: i.status, findings: i.findings.map((f) => f.title), entities: i.entities, note: i.lead.notes })),
    iocs: iocRes.rows.slice(0, 40).map((i) => ({ kind: i.kind, value: i.value, verdict: i.verdict, tags: i.tags })),
  }
  const msgs = await runAgent([{ role: 'user', content: `Write the executive summary for this investigation:\n\`\`\`json\n${JSON.stringify(data).slice(0, 60000)}\n\`\`\`` }], kase, {
    mode: 'report',
    tools: false,
    think: false,
    maxIterations: 1,
    signal: opts.signal,
    model: opts.model,
  })
  const last = [...msgs].reverse().find((m) => m.role === 'assistant')
  const text = (last?.content ?? '').trim()
  if (!text || text.startsWith('⚠')) throw new Error(text.replace(/^⚠\s*/, '') || 'the model returned nothing')
  // who wrote it and when travel with the text: the report says a model drafted it, and when
  await db.kv.bulkPut([
    { key: `report-summary-${caseId}`, value: text },
    { key: `report-summary-by-${caseId}`, value: 'ai' },
    { key: `report-summary-at-${caseId}`, value: Date.now() },
  ])
  await appendLedger(caseId, 'answer', 'executive summary drafted', { model: last?.model, chars: text.length, sha256: await sha256Hex(text), kind: 'summary' }).catch(() => undefined)
  return text
}

/** A case title as the model wrote it, made one plain line: no quotes, markdown or trailing full stop, 100 characters at most. */
export function cleanTitle(raw: string): string {
  let text = raw.trim()
  // a code fence around the answer, taken off without a pattern that backtracks on long whitespace
  if (text.startsWith('```')) text = text.slice(text.indexOf('\n') + 1)
  if (text.endsWith('```')) text = text.slice(0, -3).trim()
  try {
    const parsed = JSON.parse(text) as { title?: unknown }
    if (typeof parsed?.title === 'string') text = parsed.title
  } catch {
    // a plain line is fine too
  }
  const QUOTES = `"'«»“”`
  let line = (text.split('\n').find((l) => l.trim()) ?? '')
    .replace(/^#+ */, '')
    .replace(/^title: */i, '')
    .replace(/[*_`]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
  while (line && QUOTES.includes(line[0])) line = line.slice(1)
  while (line && QUOTES.includes(line[line.length - 1])) line = line.slice(0, -1)
  if (line.endsWith('.')) line = line.slice(0, -1)
  return line.trim().slice(0, 100)
}

/**
 * Retitle the case from what it turned out to be: the model reads the executive summary, the
 * conclusion and the confirmed items the report carries, and answers with a short title that is
 * written to the case at once (the Report page's button; Settings renames it back). Returns the
 * title it set and the one it replaced.
 */
export async function retitleCase(kase: Case, opts: { signal?: AbortSignal; model?: string } = {}): Promise<{ title: string; previous: string }> {
  const caseId = kase.id!
  const db = getDb()
  const [findings, chainRes, reviews, settings, summary] = await Promise.all([
    db.findings.where('caseId').equals(caseId).toArray(),
    loadChains(caseId),
    loadChainReviews(caseId),
    loadReportSettings(caseId),
    db.kv.get(`report-summary-${caseId}`),
  ])
  const chains = chainRes?.chains ?? []
  const selection = selectForReport(findings, chains, reviews, settings)
  const confirmed = buildIncidents(selection.findings, { chains: selection.chains, severityOf: (c) => chainSeverity(c, reviews[c.id]) })
    .filter((i) => (i.kind === 'chain' && i.chain ? reviews[i.chain.id]?.verdict === 'confirmed' : i.status === 'escalated'))
    .slice(0, 15)
    .map((i) => ({ title: i.title, severity: i.severity, entities: i.entities }))
  const data = {
    currentTitle: kase.name,
    executiveSummary: String(summary?.value ?? '').slice(0, 6000),
    conclusion: { initialAccess: settings.client.initialAccess, rootCause: settings.client.rootCause, impact: settings.client.impact.slice(0, 2000) },
    confirmed,
  }
  const ask =
    'Give this forensic case a title from what the investigation found: the kind of incident, who or what it hit, and when, in at most 80 characters ' +
    '(for example "Insider exfiltration to USB by jdoe on PC-12, Nov 2026" or "Phishing to M365 account takeover, finance team, March 2026"). ' +
    'If nothing was confirmed, say what was examined instead. Answer with {"title": "..."}.\n```json\n' +
    JSON.stringify(data).slice(0, 30000) +
    '\n```'
  const msgs = await runAgent([{ role: 'user', content: ask }], kase, { mode: 'json', tools: false, think: false, maxIterations: 1, signal: opts.signal, model: opts.model })
  const last = [...msgs].reverse().find((m) => m.role === 'assistant')
  const raw = (last?.content ?? '').trim()
  if (!raw || raw.startsWith('⚠')) throw new Error(raw.replace(/^⚠\s*/, '') || 'the model returned nothing')
  const title = cleanTitle(raw)
  if (title.length < 4) throw new Error('the model gave no usable title')
  const previous = kase.name
  await db.cases.update(caseId, { name: title, updatedAt: Date.now() })
  await appendLedger(caseId, 'answer', 'case retitled', { model: last?.model, kind: 'title', previous, title }).catch(() => undefined)
  return { title, previous }
}
