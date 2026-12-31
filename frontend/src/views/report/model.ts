import type { Chain } from '../../data/chains'
import type { ReportClaims } from '../../data/claims'
import { aiDecided, issueStatus, preflightChecks, type PreflightInput, type ReportIssue } from '../../data/reportPreflight'
import { buildCampaignGraph } from '../../data/chainGraph'
import { chainCoverageWarnings } from '../../data/chains'
import { ruleAuthors, type ReportData } from '../../data/reportHtml'
import { reportText } from '../../data/reportText'
import { measuredOn, type MeasureSources } from '../../data/ruleMeasures'
import { storiesStaleness } from '../../data/stories'
import { chainSeverity, effectiveSeverity, unprintedConfirmed, type ChainReview, type ReportSettings } from '../../data/review'
import type { Case, CaseNote, Evidence, Finding } from '../../db/schema'
import { buildIncidents } from '../../rules/incidents'
import type { useReportContents } from './useReportContents'
import type { useReportData } from './useReportData'

type Values<T> = { [K in keyof T as K extends `set${Capitalize<string>}` ? never : K]: T[K] }
/** What the report reads of a case, on the page (useReportData) and without one (headless.ts). */
export type ReportInputs = Values<ReturnType<typeof useReportData>>
/** What the report prints of it: useReportContents on the page, headless.ts without one. */
export type ReportContents = ReturnType<typeof useReportContents>

/** The severities from the worst, the order the report lists findings in. */
export const ORDER = ['critical', 'high', 'medium', 'low', 'info']

/**
 * The figures of the report as it stands: the findings it prints and the incidents they make (a
 * finding linked to a printed chain is printed with it), the counts by severity, the case notes by
 * kind, what is undecided or confirmed and not printed, the claims not borne out by their rows,
 * and the preflight checks with the status they give the report, in English and in its language.
 */
export function reportFigures({
  settings,
  findings,
  chains,
  reviews,
  selection,
  printedStories,
  claims,
  notes,
  evidence,
  rulesState,
  issue,
  pseudonyms,
}: {
  settings: ReportSettings
  findings: Finding[]
  chains: Chain[]
  reviews: Record<string, ChainReview>
  selection: { findings: Finding[]; chains: Chain[] }
  printedStories: { decided: { verdict: string; printed: boolean }[] }
  claims: ReportClaims | undefined
  notes: CaseNote[]
  evidence: Evidence[]
  rulesState: PreflightInput['rules']
  pseudonyms?: PreflightInput['pseudonyms']
  issue: ReportIssue
}) {
  const shown = selection.findings
  // findings linked to a printed chain are printed with it, not as incidents
  const grouped = buildIncidents(shown, { chains: selection.chains, severityOf: (c) => chainSeverity(c, reviews[c.id]) })
  const incidents = grouped.filter((i) => i.kind !== 'chain')
  const membersOf = new Map(grouped.filter((i) => i.kind === 'chain' && i.chain).map((i) => [i.chain!.id, i.findings.filter((f) => f.ruleId !== 'chain')]))
  const bySev = shown.reduce((acc, f) => ((acc[effectiveSeverity(f)] = (acc[effectiveSeverity(f)] ?? 0) + 1), acc), {} as Record<string, number>)
  const curated = notes.filter((n) => n.kind === 'timeline').sort((a, b) => a.ts - b.ts)
  const tasks = notes.filter((n) => n.kind === 'task').sort((a, b) => Number(a.done ?? false) - Number(b.done ?? false) || a.createdAt - b.createdAt)
  const analystNotes = notes.filter((n) => n.kind === 'note').sort((a, b) => a.createdAt - b.createdAt)
  // same unit as the Review page: incidents without a decision plus chains without a verdict
  const undecided = buildIncidents(findings, { chains }).filter((i) => (i.kind === 'chain' && i.chain ? !reviews[i.chain.id]?.verdict : i.status === 'new')).length
  const hiddenConfirmed = unprintedConfirmed(findings, chains, reviews, selection)
  // a confirmed story the report leaves out (below the floor, past the first twenty) is a confirmed item not printed too
  const hiddenStories = printedStories.decided.filter((s) => s.verdict === 'confirmed' && !s.printed).length
  const printedChecks = shown.map((f) => (f.id != null ? claims?.findings[f.id] : undefined)).filter((c) => !!c)
  const claimSummary = claims && {
    checked: printedChecks.length,
    unsupported: printedChecks.filter((c) => c.status === 'unsupported').length,
    contradicted: printedChecks.filter((c) => c.status === 'contradicted').length,
    texts: claims.texts.length,
    textsUnsupported: claims.texts.filter((t) => t.check.status === 'unsupported').length,
  }
  const unverified = [
    ...shown.flatMap((f) => {
      const c = f.id != null ? claims?.findings[f.id] : undefined
      return c && c.status !== 'verified' ? [{ what: `${f.title} (${f.ruleId})`, status: c.status, reasons: c.reasons }] : []
    }),
    ...(claims?.texts ?? []).filter((t) => t.check.status === 'unsupported').map((t) => ({ what: t.what, status: t.check.status, reasons: t.check.reasons })),
  ]
  const preflight = { evidence, rules: rulesState, undecided, aiDecided: aiDecided(findings), unprintedConfirmed: hiddenConfirmed.length + hiddenStories, claims: claimSummary, pseudonyms }
  const checks = preflightChecks(preflight)
  const status = issueStatus(checks, issue)
  // the page lists the checks in English; the report prints what is open in its own language
  const words = reportText(settings.language)
  const printedStatus = settings.language === 'en' ? status : issueStatus(preflightChecks(preflight, words), issue)
  return { shown, incidents, membersOf, bySev, curated, tasks, analystNotes, undecided, hiddenConfirmed, unverified, checks, status, words, printedStatus }
}

/** The report's data from what was read and what it prints; `generatedAt` is left out for a report made now. */
export function assembleReportData(
  kase: Case,
  settings: ReportSettings,
  read: ReportInputs,
  { questions, selection, printedStories, graphs, claims }: ReportContents,
  { shown, incidents, membersOf, curated, tasks, analystNotes, undecided, hiddenConfirmed, words, printedStatus }: ReturnType<typeof reportFigures>,
  measureSources: MeasureSources | null | undefined,
  generatedAt?: number,
): ReportData {
  const { findings, chains, reviews, storyResult, storyNow } = read
  return {
    kase,
    generatedAt,
    settings,
    summary: read.summary,
    summaryBy: read.summaryBy,
    summaryAt: read.summaryAt,
    falsePositives: buildIncidents(findings, { chains }).filter((i) => (i.kind === 'chain' && i.chain ? reviews[i.chain.id]?.verdict === 'benign' : i.status === 'false_positive')).length,
    evidence: read.evidence,
    chains: selection.chains,
    reviews,
    // the page reads these in English; the report says them in its own language
    coverageWarnings: chainCoverageWarnings(read.chainStats, words),
    relationships: read.relationships,
    membersOf,
    graphs,
    campaignInsights:
      settings.includeGraphs && selection.chains.length > 1
        ? buildCampaignGraph(selection.chains)
            .insights.slice(0, 8)
            .map((x) => words.chain.appears(words.chain.node[x.what] ?? x.what, x.label, x.chains))
        : [],
    incidents,
    findings: shown,
    iocs: read.iocs,
    timeline: curated,
    tasks,
    notes: analystNotes,
    undecided,
    unprintedConfirmed: hiddenConfirmed,
    issue: { status: printedStatus.status, finalAt: printedStatus.finalAt, open: printedStatus.open, waived: printedStatus.waived },
    rules: read.rulesState,
    iocsTotal: read.iocCounts.total,
    iocsChecked: read.iocCounts.checked,
    fontData: read.fontData,
    ai: read.aiUsage,
    gaps: read.gaps,
    coverage: read.coverage,
    measures: read.measures,
    measuredOn: measuredOn(measureSources, words),
    claims,
    stories: printedStories.stories,
    storiesLeft: printedStories.left,
    storyIncidents: storyResult?.incidents,
    storyStats: storyResult?.stats,
    storiesStale: storyResult && storyNow ? storiesStaleness(storyResult, storyNow, words) : [],
    storyNotesOrphaned: printedStories.orphans,
    decidedStories: printedStories.decided,
    storiesDismissed: printedStories.dismissed,
    storyDecisionsOrphaned: printedStories.decisionsOrphaned,
    questions,
    exposure: read.exposure,
    controls: read.controls,
    scope: read.scope,
    ruleAuthors: ruleAuthors(read.ruleMap.values()),
  }
}
