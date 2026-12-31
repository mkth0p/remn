/**
 * The report without its page: the same reads, selection, figures and assembly as the Report page
 * (useReportData, useReportContents, model.ts), awaited in turn instead of held in React state. The
 * command line writes its report with it. Two types hold it to the page: ReportInputs and
 * ReportContents are what the page's hooks return, so a value added there and not here does not
 * compile. The chain graphs are left out: they are drawn by the browser's canvas.
 */
import { summariseLedger } from '../../ai/ledger'
import { vaultReader } from '../../ai/gateway'
import { listNotes } from '../../data/caseNotes'
import { loadChains } from '../../data/chains'
import { loadPrintedReplays } from '../../data/controls/report'
import { loadCoverage } from '../../data/coverage/load'
import { loadAttackerInput } from '../../data/exposure/attacker'
import { exposureStale, loadExposureReport } from '../../data/exposure/report'
import { loadEvidenceGaps } from '../../data/evidenceGaps'
import { findingsStaleness } from '../../data/findingsState'
import { loadAnswers, loadScenarioChoice, questionsForReport } from '../../data/questions/answers'
import { loadEvidenceProfile } from '../../data/questions/coverage'
import { reportRelationships } from '../../data/relationshipReviews'
import { evidenceScope, loadReportFont, SCOPE_READ, type ReportData } from '../../data/reportHtml'
import { loadReportIssue } from '../../data/reportPreflight'
import { readBackReport } from '../../data/reportReadBack'
import { reportText } from '../../data/reportText'
import { effectiveSeverity, loadChainReviews, loadReportSettings, selectForReport, type ReportSettings } from '../../data/review'
import { readMeasure } from '../../data/ruleMeasures'
import { loadRules } from '../../data/rules'
import { getSource } from '../../data/source'
import { loadStories, loadStoryNotes, storiesStaleness, storyInputs } from '../../data/stories'
import { loadStoryDecisions, storiesForReport } from '../../data/storyDecisions'
import { getDb, type Case } from '../../db/schema'
import { useStore } from '../../state/store'
import { assembleReportData, ORDER, reportFigures, type ReportContents, type ReportInputs } from './model'
import { printedClaims } from './useReportContents'

/** What the page reads of a case. Unlike the page, a read that fails stops the report rather than print it without that part. */
export async function readReportInputs(kase: Case): Promise<ReportInputs & { settings: ReportSettings }> {
  const db = getDb()
  const id = kase.id!
  const src = getSource(kase)
  const text = async <T>(key: string) => (await db.kv.get(`${key}-${id}`))?.value as T | undefined
  const [evidence, found, bad, all, unchecked, rules, staleness, chains, storyResult, questionScenarios] = await Promise.all([
    db.evidence.where('caseId').equals(id).toArray(),
    db.findings.where('caseId').equals(id).toArray(),
    src.listIocs({ onlyBad: true, limit: 500 }),
    src.listIocs({ limit: 1 }),
    src.listIocs({ unchecked: true, limit: 1 }),
    loadRules(id),
    findingsStaleness(id),
    loadChains(id),
    loadStories(id),
    loadScenarioChoice(id),
  ])
  const storyNow = storyResult ? await storyInputs(kase) : null
  const exposed = await loadExposureReport(id)
  const [hosts, targets, subjects] = await Promise.all([src.facets('events', 'computer', SCOPE_READ), src.facets('events', 'targetUser', SCOPE_READ), src.facets('events', 'subjectUser', SCOPE_READ)])
  return {
    evidence,
    findings: found.sort((a, b) => ORDER.indexOf(effectiveSeverity(a)) - ORDER.indexOf(effectiveSeverity(b)) || (a.ts ?? 0) - (b.ts ?? 0)),
    chains: chains?.chains ?? [],
    storyResult,
    storyNotes: await loadStoryNotes(id),
    storyDecisions: await loadStoryDecisions(id),
    storiesStale: storyResult && storyNow ? storiesStaleness(storyResult, storyNow) : [],
    storyNow,
    chainStats: chains?.stats,
    reviews: await loadChainReviews(id),
    relationships: await reportRelationships(id),
    settings: await loadReportSettings(id),
    iocs: bad.rows,
    iocCounts: { total: all.total, checked: Math.max(0, all.total - unchecked.total) },
    aiUsage: await summariseLedger(id),
    issue: await loadReportIssue(id),
    rulesState: { lastRun: staleness.lastRun, evidenceAfter: staleness.evidenceAfter, errors: staleness.errors.length },
    gaps: await loadEvidenceGaps(id, src),
    coverage: await loadCoverage(kase),
    measures: Object.fromEntries(rules.map((r) => [r.rule.id, readMeasure(r.measured, r.origin)])),
    ruleMap: new Map(rules.filter((r) => !r.error).map((r) => [r.rule.id, r.rule])),
    notes: await listNotes(id),
    questionScenarios,
    answers: await loadAnswers(id),
    profile: questionScenarios.length ? await loadEvidenceProfile(src, useStore.getState().counts.mails) : null,
    summary: (await text<string>('report-summary')) ?? '',
    summaryBy: await text<'analyst' | 'ai'>('report-summary-by'),
    summaryAt: await text<number>('report-summary-at'),
    exposure: exposed?.printed ? { result: exposed, stale: await exposureStale(id, exposed, await loadAttackerInput(id)) } : undefined,
    controls: await loadPrintedReplays(id, storyNow ?? (await storyInputs(kase))),
    fontData: await loadReportFont(),
    scope: evidenceScope(hosts, [targets, subjects]),
  }
}

/** The report's data for a case; `change` adjusts its settings for this report only (its language, its severity floor). */
export async function headlessReport(kase: Case, change: Partial<ReportSettings> = {}, generatedAt?: number): Promise<ReportData> {
  const stored = await readReportInputs(kase)
  const settings = { ...stored.settings, ...change }
  const read = { ...stored, settings }
  const { findings, chains, reviews, evidence, summary, notes, relationships } = read
  const selection = selectForReport(findings, chains, reviews, settings)
  const printedStories = storiesForReport(read.storyResult, read.storyNotes, read.storyDecisions, findings, settings.minSeverity, settings.onlyReviewed, 20)
  const contents: ReportContents = {
    questions: questionsForReport(read.questionScenarios, read.answers, read.profile, reportText(settings.language)),
    selection,
    printedStories,
    graphs: {},
    claims: await printedClaims({ kase, selection, reviews, ruleMap: read.ruleMap, evidence, summary, stories: printedStories.stories }),
  }
  const pseudonyms = await vaultReader(kase.id!)
  const figures = reportFigures({
    settings,
    findings,
    chains,
    reviews,
    selection,
    printedStories,
    claims: contents.claims,
    notes,
    evidence,
    rulesState: read.rulesState,
    issue: read.issue,
    pseudonyms: readBackReport({ summary, reviews, findings: selection.findings, timeline: notes, stories: printedStories.stories, questions: contents.questions, relationships }, pseudonyms),
  })
  const data = assembleReportData(kase, settings, read, contents, figures, useStore.getState().meta?.measures, generatedAt)
  return readBackReport(data, pseudonyms).data
}
