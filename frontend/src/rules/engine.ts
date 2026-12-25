/**
 * Rule engine for the YAML DSL (see rules/*.yaml). Pure functions: the worker
 * feeds rows, the engine returns findings.
 */
import {
  compileRegex,
  firstChars,
  getPath,
  isOutsideHours,
  localHourAndDay,
  matchCondition,
  RE_VALUE_MAX,
  regexText,
  settingList,
  type Condition,
  type Op,
  type Row,
  type SettingsLike,
} from './filter'
import type { Finding, Severity } from '../db/schema'
import { linkPairs, ruleScope, sequenceFields, sequenceMatches, sequenceProblem, stepsNeeded, stepsOf, stepWhere, type Sequence, type SequenceMatch, type StepRow } from './sequence'

export interface RuleThen {
  where?: RuleCond
  join?: string[]
  within?: string
  severity?: Severity
  title?: string
}
export interface RuleTime {
  outside_business_hours?: boolean
  weekend?: boolean
  hours?: [number, number]
  field?: string
}
export type RuleCond = Record<string, unknown>
export interface Rule {
  id: string
  title: string
  description?: string
  severity: Severity
  confidence?: 'low' | 'medium' | 'high'
  source: 'events' | 'mails'
  attack?: string[]
  tags?: string[]
  enabled?: boolean
  where?: RuleCond
  group_by?: string[]
  window?: string
  threshold?: string | number
  distinct?: string
  then?: RuleThen
  /** several steps within a time window (rules/sequence.ts) */
  sequence?: Sequence
  time?: RuleTime
  exclude?: RuleCond
  entities?: string[]
  then_flags?: Record<string, Severity>[]
  require_setting?: string
  any_in_group?: RuleCond
  max_findings?: number
  /** per-row rules matching more rows than this are collapsed into per-entity findings (default 200) */
  collapse_after?: number
}

export const SEVERITIES: Severity[] = ['info', 'low', 'medium', 'high', 'critical']
export const COLLAPSE_AFTER = 200
/** row ids kept on a finding (both engines): enough for a mailbox-wide burst to stay linked from every mail */
export const MAX_REFS = 5000
/** findings a rule keeps when it sets no max_findings (both engines) */
export const MAX_FINDINGS = 2000
const GROUPABLE: Record<string, string[]> = {
  events: ['computer', 'targetUser', 'subjectUser', 'ipAddress', 'processName', 'serviceName', 'memberName', 'groupName', 'shareName', 'image', 'destinationIp', 'query'],
  mails: ['fromAddr', 'fromDomain', 'fromRegistrable', 'fromNameNorm', 'originIp', 'replyToDomain', 'folder'],
}
export const sevRank = (s: Severity | string | undefined): number => Math.max(0, SEVERITIES.indexOf((s || 'info') as Severity))
export const maxSeverity = (a: Severity, b: Severity | undefined): Severity => (b && sevRank(b) > sevRank(a) ? b : a)

const OPS = new Set<string>([
  'eq',
  'ne',
  'in',
  'nin',
  'contains',
  'not_contains',
  'contains_any',
  'contains_all',
  'startswith',
  'not_startswith',
  'endswith',
  'not_endswith',
  're',
  'not_re',
  're_cs',
  'gt',
  'gte',
  'lt',
  'lte',
  'exists',
  'empty',
  'in_setting',
  'nin_setting',
  'levenshtein',
  'length',
  'contains_cs',
  'startswith_cs',
  'endswith_cs',
])

type Pred = (row: Row) => boolean

/**
 * Compile the YAML "where" object: keys `field|op`, `any_of[_N]`, `all_of`, `not`. Its regular
 * expressions read the first `reMax` characters of a value (RE_VALUE_MAX, as the SQL engine does).
 */
export function compileCond(cond: RuleCond | undefined | null, settings?: SettingsLike, reMax: number = RE_VALUE_MAX): Pred {
  if (!cond || typeof cond !== 'object') return () => true
  const preds: Pred[] = []
  for (const [key, value] of Object.entries(cond)) {
    if (/^any_of(_\d+)?$/.test(key)) {
      const alts = Array.isArray(value) ? value : [value]
      const sub = alts.map((a) => compileCond(a as RuleCond, settings, reMax))
      preds.push((row) => sub.some((p) => p(row)))
      continue
    }
    if (/^all_of(_\d+)?$/.test(key)) {
      const alts = Array.isArray(value) ? value : [value]
      const sub = alts.map((a) => compileCond(a as RuleCond, settings, reMax))
      preds.push((row) => sub.every((p) => p(row)))
      continue
    }
    if (key === 'not') {
      const sub = compileCond(value as RuleCond, settings, reMax)
      preds.push((row) => !sub(row))
      continue
    }
    const [field, opRaw] = key.split('|')
    let op: Op
    if (opRaw && OPS.has(opRaw)) op = opRaw as Op
    else if (opRaw) throw new Error(`unknown operator "${opRaw}" in "${key}"`)
    else op = Array.isArray(value) ? 'in' : 'eq'
    const c: Condition = { field, op, value }
    if (op === 'contains' && Array.isArray(value)) c.op = 'contains_any'
    preds.push((row) => matchCondition(row, c, settings, reMax))
  }
  if (!preds.length) return () => true
  return (row) => preds.every((p) => p(row))
}

export function parseDuration(s: string | number | undefined): number | null {
  if (s == null || s === '') return null
  if (typeof s === 'number') return s * 1000
  // blanks after the unit only when there is one: two runs of blanks side by side were split every
  // way when what follows failed, as services/store/rules.py reads it
  const m = /^\s*(\d+(?:\.\d+)?)\s*(?:(ms|s|m|h|d|w)\s*)?$/i.exec(String(s))
  if (!m) return null
  const n = Number(m[1])
  const unit = (m[2] || 's').toLowerCase()
  const mult: Record<string, number> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000, w: 604_800_000 }
  return n * mult[unit]
}

export function parseThreshold(t: string | number | undefined): ((n: number) => boolean) | null {
  if (t == null || t === '') return null
  if (typeof t === 'number') return (n) => n >= t
  // blanks after the operator only when there is one, as in parseDuration
  const m = /^\s*(?:(>=|<=|==|=|>|<|!=)\s*)?(\d+)\s*$/.exec(String(t))
  if (!m) return null
  const v = Number(m[2])
  switch (m[1] || '>=') {
    case '>=':
      return (n) => n >= v
    case '>':
      return (n) => n > v
    case '<=':
      return (n) => n <= v
    case '<':
      return (n) => n < v
    case '==':
    case '=':
      return (n) => n === v
    case '!=':
      return (n) => n !== v
    default:
      return (n) => n >= v
  }
}

const str = (v: unknown): string => (v == null ? '' : Array.isArray(v) ? v.map(String).join(',') : typeof v === 'object' ? JSON.stringify(v) : String(v))

function groupKey(row: Row, fields: string[]): string {
  return fields.map((f) => str(getPath(row, f)).toLowerCase()).join('')
}

function defaultEntityFields(rule: Rule): string[] {
  if (rule.entities?.length) return rule.entities
  if (rule.group_by?.length) return rule.group_by
  return rule.source === 'mails' ? ['fromAddr', 'fromDomain', 'subject', 'originIp'] : ['computer', 'targetUser', 'subjectUser', 'ipAddress', 'processName', 'serviceName']
}

function entitiesOf(row: Row, fields: string[]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const f of fields) {
    const v = getPath(row, f)
    if (v != null && v !== '' && !(Array.isArray(v) && !v.length)) out[f] = str(v).slice(0, 200)
  }
  return out
}

export function timePred(rule: Rule, settings: SettingsLike | undefined, tsField: string): Pred | null {
  const t = rule.time
  if (!t || (!t.outside_business_hours && !t.weekend && !t.hours)) return null
  const bh = settings?.businessHours ?? { start: 8, end: 19, tz: 'UTC' }
  const [start, end] = t.hours ?? [bh.start, bh.end]
  const weekend = settings?.weekendDays ?? [0, 6]
  const field = t.field || tsField
  return (row) => {
    const ts = row[field]
    if (typeof ts !== 'number') return false
    const { hour, day } = localHourAndDay(ts, bh.tz || 'UTC')
    let ok = false
    if (t.outside_business_hours && isOutsideHours(hour, start, end)) ok = true
    if (t.weekend && weekend.includes(day)) ok = true
    if (!t.outside_business_hours && !t.weekend && t.hours) ok = isOutsideHours(hour, start, end)
    return ok
  }
}

/**
 * Why a rule produced zero findings (emitted through RunOptions.onDiag), that it found more than
 * its cap (`truncated`: how many it left out in `dropped`, which ones it kept in `detail`), or that
 * its regular expressions read some of its rows only in part (`values_cut`: how many in `longValues`).
 */
export interface RuleDiag {
  ruleId: string
  reason: 'missing_setting' | 'no_selector_match' | 'all_excluded' | 'outside_time_window' | 'below_threshold' | 'not_applicable' | 'truncated' | 'values_cut'
  detail?: string
  matched: number
  afterExclude: number
  afterTime: number
  dropped?: number
  longValues?: number
}

/** The fields a rule's regular expressions (re, not_re, re_cs) read in its where, exclude and any_in_group. */
export function regexFields(rule: Rule): string[] {
  const out = new Set<string>()
  const walk = (c: unknown) => {
    if (Array.isArray(c)) c.forEach(walk)
    else if (c && typeof c === 'object')
      for (const [k, v] of Object.entries(c)) {
        if (/^(any_of|all_of)(_\d+)?$/.test(k) || k === 'not') walk(v)
        else if (/\|(re|not_re|re_cs)$/.test(k)) out.add(k.split('|')[0])
      }
  }
  for (const c of [rule.where, rule.exclude, rule.any_in_group, ...stepsOf(rule).flatMap((s) => [s.where, s.exclude])]) walk(c)
  return [...out]
}

/**
 * Whether a row holds a value longer than RE_VALUE_MAX in a field the rule's regular expressions read,
 * which they read only the start of; null for a rule without one. services/store/rules.py counts the same rows.
 */
export function longRegexValue(rule: Rule): ((row: Row) => boolean) | null {
  const fields = regexFields(rule)
  if (!fields.length) return null
  const long = (a: unknown) => {
    const s = regexText(a)
    return s.length > RE_VALUE_MAX && firstChars(s, RE_VALUE_MAX).length < s.length
  }
  return (row) =>
    fields.some((f) => {
      const v = getPath(row, f)
      return Array.isArray(v) ? v.some(long) : long(v)
    })
}

/** What a rule says when its regular expressions read some of its rows only in part (both engines write it). */
export function valuesCutDetail(rows: number): string {
  const n = rows.toLocaleString('en-US')
  const max = RE_VALUE_MAX.toLocaleString('en-US')
  return `${n} row(s) held a value longer than ${max} characters in a field its regular expressions read: they read its first ${max} characters, and a match past them is not found`
}

/** The findings a rule keeps: its max_findings when that is a positive whole number, else MAX_FINDINGS (both engines). */
export function findingCap(rule: Rule): number {
  const n = rule.max_findings
  return typeof n === 'number' && Number.isInteger(n) && n > 0 ? n : MAX_FINDINGS
}

/** Whether a rule counting up to its threshold is about its biggest groups (a burst, a spray), as services/store/rules.py decides. */
function keepsLargest(t: string | number | undefined): boolean {
  if (typeof t === 'number') return Math.trunc(t) > 1
  const m = /^\s*(?:(>=|<=|==|=|>|<|!=)\s*)?(\d+)\s*$/.exec(String(t ?? ''))
  if (!m) return false
  const op = m[1] || '>='
  const v = Number(m[2])
  return (op === '>=' && v > 1) || (op === '>' && v >= 1)
}

/** Settings names referenced by AND-position `in_setting` conditions whose lists are empty (rule can never match). */
export function emptyPositiveSettings(cond: RuleCond | undefined, settings: SettingsLike | undefined, acc: string[] = []): string[] {
  if (!cond) return acc
  for (const [key, value] of Object.entries(cond)) {
    if (/^any_of(_\d+)?$/.test(key) || key === 'not') continue // OR / negated context: not necessarily blocking
    if (/^all_of(_\d+)?$/.test(key)) {
      for (const alt of Array.isArray(value) ? value : [value]) emptyPositiveSettings(alt as RuleCond, settings, acc)
      continue
    }
    const op = key.split('|')[1]
    if (op === 'in_setting' && !settingList(settings, String(value)).length && !acc.includes(String(value))) acc.push(String(value))
  }
  return acc
}

export interface RunOptions {
  settings?: SettingsLike
  /** rows of the rule's source, any order (sorted internally) */
  rows: Row[]
  /** lookup for `then` follow-ups: returns candidate rows of the same source */
  thenRows?: (cond: RuleCond) => Row[]
  now?: number
  idField?: string
  /** called once when the rule yields zero findings, with the reason, or finds more than its cap */
  onDiag?: (d: RuleDiag) => void
}

/** Run one rule and return findings (without caseId/createdAt/status - the worker completes them). */
export function runRule(rule: Rule, opts: RunOptions): Omit<Finding, 'caseId' | 'createdAt' | 'status'>[] {
  const settings = opts.settings
  const tsField = rule.source === 'mails' ? 'date' : 'ts'
  const idField = opts.idField ?? 'id'
  if (
    rule.require_setting &&
    !(
      (settings?.[rule.require_setting] as unknown[] | undefined)?.length || (settings?.[rule.require_setting.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase())] as unknown[] | undefined)?.length
    )
  ) {
    opts.onDiag?.({ ruleId: rule.id, reason: 'missing_setting', detail: `setting "${rule.require_setting}" is empty`, matched: 0, afterExclude: 0, afterTime: 0 })
    return []
  }
  if (rule.sequence) return runSequence(rule, opts)
  const missingSettings = emptyPositiveSettings(rule.where, settings)
  const where = compileCond(rule.where, settings)
  const exclude = rule.exclude ? compileCond(rule.exclude, settings) : null
  const tp = timePred(rule, settings, tsField)
  const entityFields = defaultEntityFields(rule)
  const maxFindings = findingCap(rule)
  const thenFlags = (rule.then_flags ?? []).flatMap((o) => Object.entries(o)) as [string, Severity][]

  const matches: Row[] = []
  let nWhere = 0
  let nExcl = 0
  const long = longRegexValue(rule)
  let nLong = 0
  for (const row of opts.rows) {
    if (long && long(row)) nLong++
    if (!where(row)) continue
    nWhere++
    if (exclude && exclude(row)) continue
    nExcl++
    if (tp && !tp(row)) continue
    matches.push(row)
  }
  const idOf = (r: Row) => Number(r[idField])
  // rows without a time last and rows of the same time by id, as the SQL engine orders them: a
  // finding's first row, its times and the order of the rows it cites are the same on a server case
  const time = (r: Row) => (r[tsField] == null || Number.isNaN(Number(r[tsField])) ? Infinity : Number(r[tsField]))
  matches.sort((a, b) => time(a) - time(b) || idOf(a) - idOf(b))
  // never silent: the rows whose values its regular expressions read only the start of
  if (nLong) opts.onDiag?.({ ruleId: rule.id, reason: 'values_cut', detail: valuesCutDetail(nLong), matched: nWhere, afterExclude: nExcl, afterTime: matches.length, longValues: nLong })
  const findings: Omit<Finding, 'caseId' | 'createdAt' | 'status'>[] = []
  const emitZeroDiag = () => {
    if (!opts.onDiag || findings.length) return
    let reason: RuleDiag['reason']
    let detail: string | undefined
    if (nWhere === 0 && missingSettings.length) {
      reason = 'missing_setting'
      detail = `empty setting(s): ${missingSettings.join(', ')}`
    } else if (nWhere === 0) reason = 'no_selector_match'
    else if (nExcl === 0) reason = 'all_excluded'
    else if (matches.length === 0) reason = 'outside_time_window'
    else {
      reason = 'below_threshold'
      detail = `${matches.length} row(s) matched but no group met ${rule.threshold ?? 'the threshold'}${rule.window ? ` within ${rule.window}` : ''}`
    }
    opts.onDiag({ ruleId: rule.id, reason, detail, matched: nWhere, afterExclude: nExcl, afterTime: matches.length })
  }
  const base = () => ({
    ruleId: rule.id,
    title: rule.title,
    description: rule.description,
    severity: rule.severity,
    confidence: rule.confidence,
    source: rule.source,
    attack: rule.attack ?? [],
    tags: rule.tags ?? [],
  })
  const escalationFor = (rows: Row[]) => {
    let severity = rule.severity
    let escalation: string | undefined
    for (const [flag, s] of thenFlags) {
      if (sevRank(s) > sevRank(severity) && rows.some((r) => Array.isArray(r.flags) && r.flags.includes(flag))) {
        severity = s
        escalation = flag
      }
    }
    let refs = rows.slice(0, MAX_REFS).map(idOf)
    if (escalation) {
      const supporting = rows.find((r) => Array.isArray(r.flags) && r.flags.includes(escalation))!
      if (!refs.includes(idOf(supporting))) refs = [...refs.slice(0, MAX_REFS - 1), idOf(supporting)]
    }
    return { severity, escalation, refs }
  }
  // Past the cap the findings kept are the ones the SQL engine keeps, and the cut is reported with
  // the same words: how many were found, how many left out, which were kept.
  const reportCut = (found: number, how: string) => {
    const n = (x: number) => x.toLocaleString('en-US')
    const detail = `${n(found - maxFindings)} of ${n(found)} findings left out past the cap of ${n(maxFindings)}; kept the ${how}`
    opts.onDiag?.({ ruleId: rule.id, reason: 'truncated', detail, matched: maxFindings, afterExclude: maxFindings, afterTime: maxFindings, dropped: found - maxFindings })
  }

  const threshold = parseThreshold(rule.threshold)
  const groupBy = rule.group_by ?? []
  const windowMs = parseDuration(rule.window)

  if (!groupBy.length && !threshold) {
    const collapseAfter = rule.collapse_after ?? COLLAPSE_AFTER
    if (matches.length > collapseAfter) {
      // too many per-row alerts: collapse into one finding per entity combination
      const groupable = GROUPABLE[rule.source] ?? entityFields
      const keyFields = entityFields.filter((f) => groupable.includes(f))
      const grouped: Rule = { ...rule, group_by: keyFields.length ? keyFields : entityFields.slice(0, 2), threshold: '>= 1' }
      // the same rows again: their values cut were said once, above
      const onDiag = opts.onDiag
      const out = runRule(grouped, { ...opts, onDiag: onDiag && ((d) => d.reason !== 'values_cut' && onDiag(d)) })
      for (const f of out) f.escalation = f.escalation || `collapsed: ${matches.length.toLocaleString('en-US')} matching rows`
      return out
    }
    // one finding per matching row; past the cap the first in time order, a row without a time last, then by id
    const kept = matches.length > maxFindings ? matches.slice(0, maxFindings) : matches
    for (const row of kept) {
      let sev = rule.severity
      let escalation: string | undefined
      const flags = Array.isArray(row.flags) ? (row.flags as string[]) : []
      for (const [flag, s] of thenFlags) {
        if (flags.includes(flag) && sevRank(s) > sevRank(sev)) {
          sev = s
          escalation = flag
        }
      }
      findings.push({
        ...base(),
        severity: sev,
        key: `${rule.id}|${idOf(row)}`,
        ts: (row[tsField] as number) ?? null,
        entities: entitiesOf(row, entityFields),
        count: 1,
        refs: [idOf(row)],
        escalation,
      })
    }
    if (matches.length > maxFindings) reportCut(matches.length, `first ${maxFindings.toLocaleString('en-US')} matching rows in time order`)
    emitZeroDiag()
    return findings
  }

  // grouped / thresholded rules
  const groups = new Map<string, Row[]>()
  for (const row of matches) {
    const k = groupBy.length ? groupKey(row, groupBy) : '*'
    if (groupBy.length && k.split('').every((x) => !x)) continue // all group fields empty
    let g = groups.get(k)
    if (!g) groups.set(k, (g = []))
    g.push(row)
  }
  // what the cap orders grouped findings by: rows in the group, group key, start of a burst
  const rank = new Map<object, { rows: number; key: string; ts: number }>()
  const anyInGroup = rule.any_in_group ? compileCond(rule.any_in_group, settings) : null
  const distinctOf = (rows: Row[]) => (rule.distinct ? new Set(rows.map((r) => str(getPath(r, rule.distinct!)).toLowerCase()).filter(Boolean)).size : rows.length)

  for (const [, rows] of groups) {
    if (anyInGroup && !rows.some((r) => anyInGroup(r))) continue
    if (!windowMs) {
      const n = distinctOf(rows)
      if (threshold && !threshold(n)) continue
      if (!threshold && n < 1) continue
      const first = rows[0]
      // the group's times are those of its rows that have one (the SQL engine's min and max)
      const timed = rows.filter((r) => time(r) !== Infinity)
      const ent = entitiesOf(first, entityFields)
      if (rule.distinct)
        ent[rule.distinct] = Array.from(new Set(rows.map((r) => str(getPath(r, rule.distinct!))).filter(Boolean)))
          .slice(0, 8)
          .join(', ')
      findings.push({
        ...base(),
        ...escalationFor(rows),
        key: `${rule.id}|${groupKey(first, groupBy)}`,
        ts: timed.length ? (timed[0][tsField] as number) : null,
        tsEnd: timed.length ? (timed[timed.length - 1][tsField] as number) : null,
        entities: ent,
        // the number the threshold tested: distinct values when the rule counts them
        count: n,
      })
      rank.set(findings[findings.length - 1], { rows: rows.length, key: groupKey(first, groupBy), ts: 0 })
      continue
    }
    // sliding window: detect bursts; a row without a time is in none, as in the SQL engine
    let open: { rows: Row[]; start: number; last: number; at: Row } | null = null
    const win: Row[] = []
    for (const row of rows) {
      const t = time(row)
      if (t === Infinity) continue
      win.push(row)
      while (win.length && t - time(win[0]) > windowMs) win.shift()
      if (open) {
        if (t - open.last <= windowMs) {
          open.rows.push(row)
          open.last = t
          continue
        }
        // close the burst
        findings.push(makeBurst(open))
        open = null
      }
      const n = distinctOf(win)
      if (threshold ? threshold(n) : n >= 1) {
        open = { rows: [...win], start: time(win[0]), last: t, at: row }
      }
    }
    if (open) findings.push(makeBurst(open))
  }

  function makeBurst(b: { rows: Row[]; start: number; last: number; at: Row }) {
    const first = b.rows[0]
    // the entities of the row that made it a burst, as the SQL engine takes them
    const ent = entitiesOf(b.at, entityFields)
    if (rule.distinct)
      ent[rule.distinct] = Array.from(new Set(b.rows.map((r) => str(getPath(r, rule.distinct!))).filter(Boolean)))
        .slice(0, 8)
        .join(', ')
    const burst = { ...base(), ...escalationFor(b.rows), key: `${rule.id}|${groupKey(first, groupBy)}|${Math.floor(b.start / 60000)}`, ts: b.start, tsEnd: b.last, entities: ent, count: b.rows.length }
    rank.set(burst, { rows: b.rows.length, key: groupKey(first, groupBy), ts: b.start })
    return burst
  }

  // bursts in the order of the grouped fields, then in time; groups by size (largest for a rule
  // counting up to a threshold, rarest otherwise), then by key: the order the SQL engine gives them
  // in, which is the order findings are folded in, and past the cap the ones kept
  const largest = keepsLargest(rule.threshold)
  const by = (f: object) => rank.get(f)!
  const order = windowMs
    ? (a: object, b: object) => (by(a).key < by(b).key ? -1 : by(a).key > by(b).key ? 1 : by(a).ts - by(b).ts)
    : (a: object, b: object) => (largest ? by(b).rows - by(a).rows : by(a).rows - by(b).rows) || (by(a).key < by(b).key ? -1 : by(a).key > by(b).key ? 1 : 0)
  findings.sort(order)
  if (findings.length > maxFindings) {
    const found = findings.length
    findings.splice(maxFindings)
    reportCut(
      found,
      windowMs ? `first ${maxFindings.toLocaleString('en-US')} bursts in the order of the grouped fields` : `${maxFindings.toLocaleString('en-US')} ${largest ? 'largest' : 'rarest'} groups`,
    )
  }

  // follow-up ("then"): escalate when a matching event follows within `within`
  if (rule.then?.where && opts.thenRows) {
    const within = parseDuration(rule.then.within) ?? 0
    const thenPred = compileCond(rule.then.where, settings)
    const candidates = opts.thenRows(rule.then.where).filter(thenPred)
    const join = rule.then.join ?? groupBy
    for (const f of findings) {
      const end = f.tsEnd ?? f.ts ?? 0
      const hit = candidates.find((r) => {
        const t = Number(r[tsField]) || 0
        if (t < (f.ts ?? 0) || t > end + within) return false
        return join.every((j) => {
          const [a, b] = j.includes('=') ? j.split('=') : [j, j]
          const want = f.entities[a] ?? ''
          return want !== '' && str(getPath(r, b)).toLowerCase() === want.toLowerCase()
        })
      })
      if (hit) {
        f.severity = maxSeverity(f.severity, rule.then.severity)
        f.escalation = rule.then.title || 'follow-up matched'
        if (rule.then.title) f.title = `${rule.title} → ${rule.then.title}`
        f.refs = [...f.refs, idOf(hit)]
        f.tsEnd = Math.max(end, Number(hit[tsField]) || 0)
      }
    }
  }
  emitZeroDiag()
  return findings
}

/** A rule with `sequence`: its steps matched in each group of rows, one finding for matches close in time. */
function runSequence(rule: Rule, opts: RunOptions): Omit<Finding, 'caseId' | 'createdAt' | 'status'>[] {
  const tsField = rule.source === 'mails' ? 'date' : 'ts'
  const steps = stepsOf(rule)
  const joined = (row: Row, fields: string[]): string | null => {
    const values = fields.map((f) => str(getPath(row, f)).toLowerCase())
    return values.length && values.every(Boolean) ? values.join('\u0001') : null
  }
  const read = steps.map((s, i) => {
    const where = compileCond(stepWhere(rule, s), opts.settings)
    const excludes = [rule.exclude, s.exclude].filter((c): c is RuleCond => !!c).map((c) => compileCond(c, opts.settings))
    return {
      meets: (row: Row) => where(row) && !excludes.some((x) => x(row)),
      by: s.by ?? rule.sequence!.by ?? [],
      into: linkPairs(s).map(([, b]) => b),
      out: linkPairs(steps[i + 1]).map(([a]) => a),
      value: s.distinct ? [s.distinct] : [],
    }
  })
  const groups = new Map<string, StepRow[]>()
  const met = steps.map(() => 0)
  const long = longRegexValue(rule)
  let nLong = 0
  for (const row of opts.rows) {
    if (long && long(row)) nLong++
    const t = row[tsField]
    if (t == null || Number.isNaN(Number(t))) continue
    read.forEach((s, step) => {
      if (!s.meets(row)) return
      const key = s.by.length ? joined(row, s.by) : ''
      const into = joined(row, s.into)
      if (key == null || (s.into.length && into == null)) return
      met[step]++
      const r: StepRow = { row, id: Number(row[opts.idField ?? 'id']), ts: Number(t), step, into, out: joined(row, s.out), value: joined(row, s.value) }
      const g = groups.get(key)
      if (g) g.push(r)
      else groups.set(key, [r])
    })
  }
  const total = met.reduce((a, b) => a + b, 0)
  if (nLong) opts.onDiag?.({ ruleId: rule.id, reason: 'values_cut', detail: valuesCutDetail(nLong), matched: total, afterExclude: total, afterTime: total, longValues: nLong })
  const need = stepsNeeded(rule)
  const found: { key: string; m: SequenceMatch }[] = []
  for (const key of [...groups.keys()].sort()) {
    const rows = groups.get(key)!
    if (new Set(rows.map((r) => r.step)).size < need) continue
    rows.sort((a, b) => a.ts - b.ts || a.step - b.step || a.id - b.id)
    for (const m of sequenceMatches(rule, rows, parseDuration)) found.push({ key, m })
  }
  if (!found.length) {
    const absent = steps.filter((_, i) => !met[i]).map((s) => s.name)
    const few = steps.length - absent.length < need
    const detail = few
      ? `no row for: ${absent.join(', ')}`
      : `rows matched its steps, but never ${rule.sequence!.ordered !== false ? 'in this order ' : ''}for the same values within ${rule.sequence!.within}`
    opts.onDiag?.({ ruleId: rule.id, reason: few ? 'no_selector_match' : 'below_threshold', detail, matched: total, afterExclude: total, afterTime: total })
    return []
  }
  const cap = findingCap(rule)
  if (found.length > cap) {
    const n = (x: number) => x.toLocaleString('en-US')
    const detail = `${n(found.length - cap)} of ${n(found.length)} findings left out past the cap of ${n(cap)}; kept the first ${n(cap)} sequences in the order of the shared fields`
    opts.onDiag?.({ ruleId: rule.id, reason: 'truncated', detail, matched: cap, afterExclude: cap, afterTime: cap, dropped: found.length - cap })
  }
  // every step keeps some of the rows a finding cites, however many another step has
  const room = Math.max(1, Math.floor(MAX_REFS / steps.length))
  const fields = rule.entities?.length ? rule.entities : rule.sequence!.by?.length ? rule.sequence!.by : ['computer']
  return found.slice(0, cap).map(({ key, m }) => {
    const cited = m.steps.map((s) => [...s.values()].sort((a, b) => a.ts - b.ts || a.id - b.id))
    const entities: Record<string, string> = {}
    for (const s of cited)
      if (s.length) {
        // a value is the first step's that has one, read on that step's first row
        const own = entitiesOf(s[0].row, fields)
        for (const f of fields) if (own[f] != null && entities[f] == null) entities[f] = own[f]
      }
    return {
      ruleId: rule.id,
      title: rule.title,
      description: rule.description,
      severity: rule.severity,
      confidence: rule.confidence,
      source: rule.source,
      attack: rule.attack ?? [],
      tags: rule.tags ?? [],
      key: `${rule.id}|${key}|${Math.floor(m.start / 60000)}`,
      ts: m.start,
      tsEnd: m.end,
      entities,
      count: new Set(cited.flatMap((s) => s.map((r) => r.id))).size,
      // the rows step after step: `steps` says how many of them are each step's
      refs: cited.flatMap((s) => s.slice(0, room).map((r) => r.id)),
      steps: cited.flatMap((s, i) => (s.length ? [{ name: steps[i].name, rows: Math.min(s.length, room), ts: s[0].ts }] : [])),
    }
  })
}

/** Collect the eventIds a rule's `where` pins down (for Dexie index pre-selection). */
export function ruleEventIds(cond: RuleCond | undefined): number[] | null {
  if (!cond) return null
  const direct: number[] = []
  for (const [key, value] of Object.entries(cond)) {
    if (key === 'eventId' || key === 'eventId|eq' || key === 'eventId|in') {
      for (const v of Array.isArray(value) ? value : [value]) {
        const n = Number(v)
        if (Number.isFinite(n)) direct.push(n)
      }
    }
  }
  if (direct.length) return Array.from(new Set(direct))
  // any_of where every alternative pins eventIds
  for (const [key, value] of Object.entries(cond)) {
    if (/^any_of(_\d+)?$/.test(key) && Array.isArray(value)) {
      const all: number[] = []
      for (const alt of value) {
        const ids = ruleEventIds(alt as RuleCond)
        if (!ids) return null
        all.push(...ids)
      }
      if (all.length) return Array.from(new Set(all))
    }
  }
  // all_of: every member must hold, so any member that pins ids bounds the rule (intersect when several do)
  for (const [key, value] of Object.entries(cond)) {
    if (/^all_of(_\d+)?$/.test(key) && Array.isArray(value)) {
      const pinned = value.map((m) => ruleEventIds(m as RuleCond)).filter((ids): ids is number[] => !!ids && ids.length > 0)
      if (pinned.length) {
        const inter = pinned[0].filter((id) => pinned.every((set) => set.includes(id)))
        return inter.length ? inter : pinned[0]
      }
    }
  }
  return null
}

export interface ChannelSelector {
  value: string
  contains: boolean
}

/** Channel conditions a rule's `where` pins down (exact names or distinctive tokens), or null when it does not. */
export function ruleChannels(cond: RuleCond | undefined): ChannelSelector[] | null {
  if (!cond) return null
  const direct: ChannelSelector[] = []
  for (const [key, value] of Object.entries(cond)) {
    const [field, op] = key.split('|')
    if (field !== 'channel') continue
    if (!op || op === 'eq' || op === 'in') for (const v of Array.isArray(value) ? value : [value]) direct.push({ value: String(v).toLowerCase(), contains: false })
    else if (op === 'contains' || op === 'contains_any') for (const v of Array.isArray(value) ? value : [value]) direct.push({ value: String(v).toLowerCase(), contains: true })
  }
  if (direct.length) return direct
  for (const [key, value] of Object.entries(cond)) {
    if (/^any_of(_\d+)?$/.test(key) && Array.isArray(value)) {
      const all: ChannelSelector[] = []
      for (const alt of value) {
        const c = ruleChannels(alt as RuleCond)
        if (!c) return null
        all.push(...c)
      }
      if (all.length) return all
    }
  }
  for (const [key, value] of Object.entries(cond)) {
    if (/^all_of(_\d+)?$/.test(key) && Array.isArray(value)) {
      for (const m of value) {
        const c = ruleChannels(m as RuleCond)
        if (c) return c
      }
    }
  }
  return null
}

export interface PresentSelectors {
  /** distinct event ids of the case (exact) */
  eventIds: Set<number>
  /** distinct channel names, lower-cased; a superset is safe (it can only keep a rule) */
  channels: string[]
}

/**
 * Whether an event rule can match anything in this case: a rule pinned to event ids or channels
 * that the evidence does not contain (most of the Sigma packs on a mail-only or Security-only
 * case) is skipped and reported as not applicable instead of being run and counted as silent.
 */
export function ruleApplicable(rule: Rule, present: PresentSelectors): { ok: true } | { ok: false; detail: string } {
  if (rule.source !== 'events') return { ok: true }
  if (rule.sequence) {
    // each step alone: a step this evidence cannot hold leaves one fewer to match
    const steps = stepsOf(rule)
    const cannot = steps.map((s) => ruleApplicable({ ...rule, sequence: undefined, where: stepWhere(rule, s) }, present)).filter((a): a is { ok: false; detail: string } => !a.ok)
    return steps.length - cannot.length < stepsNeeded(rule) ? cannot[0] : { ok: true }
  }
  const ids = ruleEventIds(rule.where)
  if (ids && ids.length && !ids.some((id) => present.eventIds.has(id)))
    return { ok: false, detail: `no event ${ids.length === 1 ? 'id' : 'ids'} ${ids.slice(0, 6).join(', ')}${ids.length > 6 ? '…' : ''} in this evidence` }
  const chans = ruleChannels(rule.where)
  if (chans && chans.length && !chans.some((c) => present.channels.some((p) => (c.contains ? p.includes(c.value) : p === c.value))))
    return { ok: false, detail: `no "${chans[0].value}" channel in this evidence` }
  return { ok: true }
}

/** Fields a rule reads (to decide whether mail bodies must be joined). */
export function ruleFields(cond: RuleCond | undefined, acc: Set<string> = new Set()): Set<string> {
  if (!cond) return acc
  for (const [key, value] of Object.entries(cond)) {
    if (/^(any_of|all_of)(_\d+)?$/.test(key)) {
      for (const alt of Array.isArray(value) ? value : [value]) ruleFields(alt as RuleCond, acc)
    } else if (key === 'not') ruleFields(value as RuleCond, acc)
    else acc.add(key.split('|')[0])
  }
  return acc
}

/** Every field a rule reads: its conditions, and what it groups, counts and reports on. The rule
 * worker keeps a row's heavy columns (raw, data) only for the fields named here, and a rule
 * grouping or counting by data.X used to get rows without data because only `where` was read. */
export function ruleReadFields(rule: Rule): Set<string> {
  const out = ruleFields(ruleScope(rule))
  for (const f of sequenceFields(rule)) out.add(f)
  for (const cond of [rule.exclude, rule.any_in_group, ...stepsOf(rule).map((s) => s.exclude)]) if (cond) ruleFields(cond, out)
  for (const f of [...(rule.group_by ?? []), ...(rule.entities ?? []), ...(rule.distinct ? [rule.distinct] : [])]) out.add(f)
  return out
}

export function validateRule(r: unknown): { ok: true; rule: Rule } | { ok: false; error: string } {
  if (!r || typeof r !== 'object') return { ok: false, error: 'rule must be a mapping' }
  const rule = r as Rule
  if (!rule.id || typeof rule.id !== 'string') return { ok: false, error: 'missing id' }
  if (!rule.title) return { ok: false, error: `${rule.id}: missing title` }
  if (!SEVERITIES.includes(rule.severity)) return { ok: false, error: `${rule.id}: severity must be one of ${SEVERITIES.join(', ')}` }
  if (rule.source !== 'events' && rule.source !== 'mails') return { ok: false, error: `${rule.id}: source must be events or mails` }
  try {
    compileCond(rule.where)
    if (rule.exclude) compileCond(rule.exclude)
    if (rule.then?.where) compileCond(rule.then.where)
    if (rule.any_in_group) compileCond(rule.any_in_group)
    for (const s of stepsOf(rule)) for (const c of [s.where, s.exclude]) if (c) compileCond(c)
  } catch (e) {
    return { ok: false, error: `${rule.id}: ${(e as Error).message}` }
  }
  if (rule.threshold != null && !parseThreshold(rule.threshold)) return { ok: false, error: `${rule.id}: invalid threshold` }
  if (rule.window && !parseDuration(rule.window)) return { ok: false, error: `${rule.id}: invalid window` }
  // a key the engines would skip without a word is refused, so the author learns the rule does less than it says
  // (mirrors rule_problem in backend/services/store/rules.py)
  if (rule.sequence != null) {
    const why = sequenceProblem(rule, parseDuration)
    if (why) return { ok: false, error: `${rule.id}: ${why}` }
  } else if (!rule.group_by?.length && !parseThreshold(rule.threshold)) {
    const unused = (['then', 'window', 'distinct', 'any_in_group'] as const).filter((k) => rule[k])
    if (unused.length) return { ok: false, error: `${rule.id}: ${unused.join(', ')} need group_by or threshold: without them the rule gives one finding per row` }
  }
  if (rule.then != null && !rule.then.where) return { ok: false, error: `${rule.id}: then needs a where: the follow-up to look for` }
  if (rule.then_flags?.length && rule.source !== 'mails') return { ok: false, error: `${rule.id}: then_flags applies to mail rules only: events carry no flags` }
  // regex sanity
  const walk = (c: RuleCond | undefined) => {
    if (!c) return
    for (const [k, v] of Object.entries(c)) {
      if (/^(any_of|all_of)(_\d+)?$/.test(k)) for (const alt of Array.isArray(v) ? v : [v]) walk(alt as RuleCond)
      else if (k === 'not') walk(v as RuleCond)
      else if (k.endsWith('|re') || k.endsWith('|not_re') || k.endsWith('|re_cs'))
        for (const p of Array.isArray(v) ? v : [v]) if (!compileRegex(String(p))) throw new Error(`${rule.id}: invalid regex ${p}`)
    }
  }
  try {
    walk(rule.where)
    walk(rule.exclude)
    walk(rule.then?.where)
    walk(rule.any_in_group)
    for (const s of stepsOf(rule)) for (const c of [s.where, s.exclude]) walk(c)
  } catch (e) {
    return { ok: false, error: (e as Error).message }
  }
  return { ok: true, rule }
}
