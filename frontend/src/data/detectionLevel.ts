/**
 * The case's detection level: which findings stand on their own in the queue, from the fewest lines
 * (1) to every finding on its own (5). No level drops a finding: a finding below its rule's floor
 * is folded with the other findings of its rule on the same host into one, so every level detects
 * what the rules detect and the level only decides how many lines the analyst reads.
 *
 * A level is a budget of findings per clean machine. Each rule's noise is what its measure says it
 * raised on the clean Windows machines of evtx-baseline, per machine that logs what it reads
 * (rules/measures.json), and a finding stands on its own when that noise fits the budget of its
 * severity: the budget doubles with each severity step, so a critical finding may come from a rule
 * four times noisier than a medium one. Level 4 also keeps every medium and higher finding on its
 * own, as REMN raised them before levels. A rule no clean machine could measure (mail, Microsoft
 * 365, other products' logs, a rule changed since it was measured) keeps its findings from medium
 * up on their own below the last level; the analyst's own rules are never folded.
 *
 * The figures of each level are computed from the committed rule measure by tools/detection_levels.py
 * (tools/level_figures.py writes them to detectionLevels.gen.json): every finding of the event rules a
 * new case enables, at their current severities, on the clean machines of rules/measures-detail.json,
 * each machine's lines counted with the rules' noise taken from the other machines, so the figures are
 * held out for noise; the levels never read the attack libraries, so they are held out for detection
 * too (docs/detection.md#detection-level).
 */
import type { Finding, FindingStep, Severity } from '../db/schema'
import { stepRefs } from '../rules/sequence'
import type { RuleMeasure } from './ruleMeasures'
import { fmtNum } from '../util/format'
import FIGURES from './detectionLevels.gen.json'

export type DetectionLevel = 1 | 2 | 3 | 4 | 5

/** A new case's level. */
export const DEFAULT_DETECTION_LEVEL: DetectionLevel = 2
/** A case created before there were levels keeps every finding on its own until its level is set. */
export const LEGACY_DETECTION_LEVEL: DetectionLevel = 5
/** The severity floor of a rule no clean machine could measure, below the last level: medium. */
export const UNMEASURED_FLOOR = 2

export interface LevelInfo {
  level: DetectionLevel
  label: string
  /** findings per clean machine a medium rule may raise; doubled per severity step above, halved below */
  budget: number
  /** a severity rank kept on its own whatever its rule's noise (level 4 keeps every medium and higher finding) */
  always?: number
  /** in a sentence, what the level keeps on its own */
  text: string
  /** measured, per clean machine: findings on their own, and lines (those plus one per rule and host folded) */
  measured: { alone: number; perCleanMachine: number }
}

/** The rule measure the level figures were counted on: its date and its clean machines. */
export const MEASURED_ON = { cleanMachines: FIGURES.machines, date: FIGURES.measured }

/** A level's figures, as the generated file gives them. */
function measuredAt(level: DetectionLevel): LevelInfo['measured'] {
  const f = FIGURES.levels.find((l) => l.level === level)
  // the file is written for every level of this list, and a test fails when it is not
  if (!f) throw new Error(`detectionLevels.gen.json has no figures for level ${level}: run tools/level_figures.py`)
  return { alone: f.alone, perCleanMachine: f.lines }
}

export const DETECTION_LEVELS: LevelInfo[] = [
  {
    level: 1,
    label: 'compact',
    budget: 0.1,
    text: 'Only rules that stayed silent on the clean machines raise findings on their own; the findings of every other rule are folded into one per host.',
    measured: measuredAt(1),
  },
  {
    level: 2,
    label: 'balanced',
    budget: 0.5,
    text: 'Also rules that fired a few times across all the clean machines.',
    measured: measuredAt(2),
  },
  {
    level: 3,
    label: 'detailed',
    budget: 5,
    text: 'Also rules that fire up to a few times per clean machine at medium, more at high and critical.',
    measured: measuredAt(3),
  },
  {
    level: 4,
    label: 'broad',
    budget: 5,
    always: 2,
    text: 'Every medium and higher finding on its own, as before levels, and the low findings of rules quiet on the clean machines.',
    measured: measuredAt(4),
  },
  {
    level: 5,
    label: 'every finding',
    budget: Infinity,
    text: 'Every finding of every enabled rule on its own, low and informational included; nothing is folded.',
    measured: measuredAt(5),
  },
]

/** Raising every medium and higher finding and nothing else, the reference before levels, on the same machines. */
export const BEFORE_LEVELS = { perCleanMachine: FIGURES.mediumUp }

const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }
/** No severity of the rule stands on its own. */
export const NEVER = 5

export function levelInfo(level: number | undefined): LevelInfo {
  return DETECTION_LEVELS.find((l) => l.level === level) ?? DETECTION_LEVELS[LEGACY_DETECTION_LEVEL - 1]
}

/** A case's level: the one it was given, or every finding for a case from before levels. */
export function caseLevel(settings: { detectionLevel?: number } | undefined): DetectionLevel {
  const l = settings?.detectionLevel
  return l === 1 || l === 2 || l === 3 || l === 4 || l === 5 ? l : LEGACY_DETECTION_LEVEL
}

/** Findings per clean machine that logs what the rule reads, half a finding added so a rule silent on one machine is not taken as silent on all; null when no clean machine measured it. */
export function ruleNoise(m: RuleMeasure | undefined): number | null {
  if (!m || m.changed || m.settings?.length || !m.clean?.of) return null
  return (m.clean.findings + 0.5) / m.clean.of
}

/** The lowest severity rank (0 info to 4 critical) whose findings the level raises, NEVER when none. */
export function severityFloor(level: DetectionLevel, noise: number | null, origin?: 'bundled' | 'pack' | 'custom'): number {
  const { budget, always = NEVER } = levelInfo(level)
  if (origin === 'custom' || budget === Infinity) return 0
  if (noise == null) return Math.min(UNMEASURED_FLOOR, always)
  const s = Math.max(0, Math.ceil(2 + Math.log2(noise / budget) - 1e-9))
  return Math.min(s > 4 ? NEVER : s, always)
}

export const severityRank = (s: unknown): number => RANK[String(s ?? '').toLowerCase() as Severity] ?? RANK.medium

/** The lowest level that raises a finding of this severity from a rule of this noise. */
export function lowestLevel(severity: Severity, noise: number | null, origin?: 'bundled' | 'pack' | 'custom'): DetectionLevel {
  for (const l of DETECTION_LEVELS) if (severityFloor(l.level, noise, origin) <= RANK[severity]) return l.level
  return 5
}

/** The highest severity a rule's findings can carry: its own, or its follow-up's. */
export function ruleTopSeverity(rule: { severity: Severity; then?: { severity?: Severity } }): Severity {
  const t = rule.then?.severity
  return t && RANK[t] > RANK[rule.severity] ? t : rule.severity
}

export interface LevelRule {
  rule: { id: string; severity: Severity; then?: { severity?: Severity } }
  origin: 'bundled' | 'pack' | 'custom'
  measured?: RuleMeasure
}

/**
 * Each rule's severity floor at the level, by rule id: a run keeps the findings of a rule at or
 * above its floor; a rule whose floor is above its highest severity need not run at all.
 */
export function severityFloors(rules: LevelRule[], level: DetectionLevel): Record<string, number> {
  const out: Record<string, number> = {}
  for (const r of rules) out[r.rule.id] = severityFloor(level, ruleNoise(r.measured), r.origin)
  return out
}

/** Whether any finding of the rule can stand on its own at the level. */
export function ruleRaises(r: LevelRule, floors: Record<string, number>): boolean {
  return (floors[r.rule.id] ?? 0) <= RANK[ruleTopSeverity(r.rule)]
}

/** Whether a finding stands on its own under these floors (a rule without a floor keeps all). */
export function raised(f: { ruleId?: unknown; severity?: unknown }, floors: Record<string, number> | undefined): boolean {
  if (!floors) return true
  const floor = floors[String(f.ruleId ?? '')]
  return floor == null || severityRank(f.severity) >= floor
}

/** What a level costs on the clean machines of the rule measure, in a sentence. */
export function levelMeasured(level: DetectionLevel): string {
  const m = levelInfo(level).measured
  return `On the ${MEASURED_ON.cleanMachines} clean machines of the rule measure of ${MEASURED_ON.date}, this level gives about ${fmtNum(m.perCleanMachine)} lines per clean machine, ${fmtNum(m.alone)} of them findings on their own (every medium and higher finding on its own: ${fmtNum(BEFORE_LEVELS.perCleanMachine)}).`
}

const MAX_FOLDED_REFS = 5000

/** The host a finding is about, for folding: its computer, host or workstation, lowercased. */
const foldHost = (f: Pick<Finding, 'entities'>) => String(f.entities?.computer || f.entities?.host || f.entities?.workstation || '').toLowerCase()

/** A finding's title without what folding added to it. */
const baseTitle = (f: Pick<Finding, 'title' | 'folded'>) => ((f.folded ?? 1) > 1 ? f.title.replace(/ \([\d,]+ findings[^()]*, folded[^()]*\)$/, '') : f.title)

/** The steps of several findings of a sequence rule as one: the rows of each step together, null when a finding has none. */
function foldSteps(findings: Finding[], withKeys: boolean): { steps: FindingStep[]; refs: number[]; recordKeys: string[] } | null {
  if (!findings.every((f) => f.steps?.length)) return null
  const byName = new Map<string, { ts: number | null; rows: Map<number, string> }>()
  for (const f of findings) {
    let at = 0
    for (const s of stepRefs(f)) {
      const step = byName.get(s.name) ?? { ts: s.ts, rows: new Map<number, string>() }
      byName.set(s.name, step)
      if (s.ts != null && (step.ts == null || s.ts < step.ts)) step.ts = s.ts
      for (const id of s.refs) {
        step.rows.set(id, (withKeys && f.recordKeys![at]) || '')
        at++
      }
    }
  }
  const room = Math.floor(MAX_FOLDED_REFS / byName.size)
  const out = { steps: [] as FindingStep[], refs: [] as number[], recordKeys: [] as string[] }
  for (const [name, { ts, rows }] of byName) {
    const kept = [...rows].slice(0, room)
    out.steps.push({ name, rows: kept.length, ts })
    for (const [id, key] of kept) {
      out.refs.push(id)
      if (withKeys) out.recordKeys.push(key)
    }
  }
  return out
}

/**
 * Fold the findings below their rule's floor: the findings of one rule on one host become one,
 * led by the most severe (then the earliest), with their count, time span and the rows they cite
 * (up to 5,000), and `folded` set to how many it stands for. A finding `keep` says so stays on its
 * own (one an analyst decided on). Findings at or above the floor are returned as they are.
 */
export function foldBelowLevel<F extends Finding>(findings: F[], floors: Record<string, number> | undefined, keep: (f: F) => boolean = () => false, why = 'folded at this detection level'): F[] {
  if (!floors) return findings
  const out: F[] = []
  const groups = new Map<string, F[]>()
  for (const f of findings) {
    if (raised(f, floors) || keep(f)) out.push(f)
    else {
      const k = `${f.ruleId}\u0000${foldHost(f)}`
      const g = groups.get(k)
      if (g) g.push(f)
      else groups.set(k, [f])
    }
  }
  for (const g of groups.values()) {
    const lead = g.reduce((a, b) => (severityRank(b.severity) > severityRank(a.severity) || (severityRank(b.severity) === severityRank(a.severity) && (b.ts ?? Infinity) < (a.ts ?? Infinity)) ? b : a))
    if (g.length === 1) {
      out.push({ ...lead, folded: lead.folded ?? 1 })
      continue
    }
    // a finding folded before stands for all it folds
    const n = g.reduce((k, f) => k + (f.folded ?? 1), 0)
    const host = foldHost(lead)
    let first: number | null = null
    let last: number | null = null
    for (const f of g) {
      if (f.ts != null && (first == null || f.ts < first)) first = f.ts
      const end = f.tsEnd ?? f.ts
      if (end != null && (last == null || end > last)) last = end
    }
    const refs: number[] = []
    const recordKeys: string[] = []
    const withKeys = g.every((f) => Array.isArray(f.recordKeys))
    // the findings of a sequence are folded step by step, so that each step still names its rows
    const stepped = foldSteps(g, withKeys)
    if (stepped) {
      refs.push(...stepped.refs)
      recordKeys.push(...stepped.recordKeys)
    }
    for (const f of stepped ? [] : g) {
      for (let i = 0; i < (f.refs?.length ?? 0) && refs.length < MAX_FOLDED_REFS; i++) {
        refs.push(f.refs[i])
        if (withKeys) recordKeys.push(f.recordKeys![i] ?? '')
      }
    }
    out.push({
      ...lead,
      key: `${lead.ruleId}|folded|${host}`,
      title: `${baseTitle(lead)} (${fmtNum(n)} findings${host ? ` on ${host}` : ''}, ${why})`,
      count: g.reduce((n, f) => n + (f.count || 1), 0),
      ts: first ?? lead.ts,
      tsEnd: last ?? lead.tsEnd ?? null,
      refs,
      ...(withKeys ? { recordKeys } : {}),
      ...(stepped ? { steps: stepped.steps } : {}),
      folded: n,
    })
  }
  return out
}

/** A rule's findings fold on the case's own hosts once the case's findings name at least this many hosts. */
export const WIDESPREAD_MIN_HOSTS = 3

/**
 * The case's own machines as the measure of noise: a rule whose findings stand alone on at least
 * half the hosts the case's findings name (at least two, of at least three) is this network's
 * background, whatever the clean machines said, so its undecided findings fold per host where it
 * raised more than one. Rules the level never folds (custom rules, level 5) stay as they are, and
 * so does every finding an analyst has looked at. Nothing is dropped. The thresholds (half the
 * hosts, at least two of at least three) are a judgement: the comparison they were chosen on is not
 * in the repository, so nothing here can reproduce a figure from it. The lines per clean machine of
 * docs/detection.md, which tools/detection_levels.py reproduces, count each machine alone, where
 * this fold never applies.
 */
export function foldWidespread<F extends Finding>(findings: F[], floors: Record<string, number> | undefined, keep: (f: F) => boolean = (f) => f.status !== 'new'): F[] {
  if (!floors) return findings
  const hosts = new Set<string>()
  const ruleHosts = new Map<string, Set<string>>()
  const perPlace = new Map<string, number>()
  for (const f of findings) {
    const h = foldHost(f)
    if (!h || f.ruleId === 'chain') continue
    hosts.add(h)
    ;(ruleHosts.get(f.ruleId) ?? ruleHosts.set(f.ruleId, new Set()).get(f.ruleId)!).add(h)
    const k = `${f.ruleId}\u0000${h}`
    perPlace.set(k, (perPlace.get(k) ?? 0) + (f.folded ?? 1))
  }
  if (hosts.size < WIDESPREAD_MIN_HOSTS) return findings
  const least = Math.max(2, Math.ceil(hosts.size / 2))
  const wide = new Map<string, number>()
  for (const [rid, on] of ruleHosts) if (on.size >= least && (floors[rid] ?? 0) > 0) wide.set(rid, on.size)
  if (!wide.size) return findings
  const out: F[] = []
  const byRule = new Map<string, F[]>()
  for (const f of findings) {
    const h = foldHost(f)
    const fold = wide.has(f.ruleId) && h && !keep(f) && (perPlace.get(`${f.ruleId}\u0000${h}`) ?? 0) > 1
    if (fold) (byRule.get(f.ruleId) ?? byRule.set(f.ruleId, []).get(f.ruleId)!).push(f)
    else out.push(f)
  }
  // a folded finding an analyst decided on keeps its key: the new one gets another
  const taken = new Set(out.map((f) => f.key))
  for (const [rid, list] of byRule) {
    const own = new Map(list.map((f) => [f.key, f]))
    for (const r of foldBelowLevel(list, { [rid]: NEVER }, () => false, `folded, its rule fired on ${wide.get(rid)} of the case's ${hosts.size} hosts`)) {
      // a finding left alone in its group (the others decided) stays the very same finding
      const o = own.get(r.key)
      if (o && (o.folded ?? 1) === r.folded) out.push(o)
      else out.push(taken.has(r.key) ? { ...r, key: `${r.key}|${r.refs[0] ?? r.ts ?? ''}` } : r)
    }
  }
  return out
}
