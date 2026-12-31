import yaml from 'js-yaml'
import { getDb, type Case } from '../db/schema'
import { validateRule, type Rule, type RuleDiag } from '../rules/engine'
import { log, toast, useStore } from '../state/store'
import type { DryFinding, RunRequest } from '../workers/rules.worker'
import { RE_VALUE_MAX, type SettingsLike } from '../rules/filter'
import { caseLevel, severityFloors } from './detectionLevel'
import { enabledPackIds, getPackRules } from './packs'
import type { RuleMeasure } from './ruleMeasures'
import { refoldWidespread, replaceFindings } from './findingReviews'
import { reconcileEngineDuplicates } from './engineDuplicates'
import type { RowLoader } from './findingAnchors'
import type { DataSource } from './source'
import { fmtNum } from '../util/format'

export interface LoadedRule {
  rule: Rule
  yaml: string
  file: string
  origin: 'bundled' | 'pack' | 'custom'
  /** community pack id for origin 'pack' */
  pack?: string
  error?: string
  enabled: boolean
  /** how the rule fared on recorded attacks and clean machines, when this rule was measured */
  measured?: RuleMeasure
}

export function parseRuleYaml(text: string): { rules: Rule[]; errors: string[] } {
  const rules: Rule[] = []
  const errors: string[] = []
  let docs: unknown[]
  try {
    docs = yaml.loadAll(text)
  } catch (e) {
    return { rules, errors: [(e as Error).message] }
  }
  for (const d of docs) {
    if (!d || typeof d !== 'object') continue
    const v = validateRule(d)
    if (v.ok) rules.push(v.rule)
    else errors.push(v.error)
  }
  return { rules, errors }
}

export async function loadRules(caseId: number | null, strict = false): Promise<LoadedRule[]> {
  const meta = useStore.getState().meta
  if (strict && !meta) throw new Error('Rule metadata is unavailable; reconnect to the backend and retry')
  const out: LoadedRule[] = []
  const db = getDb()
  const disabled = new Set<string>(((await db.kv.get('disabledRules'))?.value as string[]) ?? [])
  for (const r of meta?.rules ?? []) {
    if (r.error) {
      out.push({ rule: { id: r.file, title: r.file, severity: 'info', source: 'events' }, yaml: r.yaml, file: r.file, origin: 'bundled', error: r.error, enabled: false })
      continue
    }
    const v = validateRule(r.rule)
    if (v.ok) out.push({ rule: v.rule, yaml: r.yaml, file: r.file, origin: 'bundled', enabled: !disabled.has(v.rule.id), measured: r.measured })
    else out.push({ rule: { id: r.file, title: r.file, severity: 'info', source: 'events' }, yaml: r.yaml, file: r.file, origin: 'bundled', error: v.error, enabled: false })
  }
  // community packs (SigmaHQ, Sublime): fetched on demand, only the enabled ones
  const packs = meta?.packs ?? []
  const enabledPacks = await enabledPackIds(packs)
  for (const p of packs) {
    if (!enabledPacks.has(p.id)) continue
    let pr
    try {
      pr = await getPackRules(p.id)
    } catch (e) {
      log('err', `rule pack ${p.id}: ${(e as Error).message}`)
      if (strict) throw new Error(`Could not load enabled rule pack ${p.id}: ${(e as Error).message}`, { cause: e })
      continue
    }
    for (const r of pr.rules) {
      if (r.error || !r.rule) {
        out.push({
          rule: { id: r.file, title: r.file, severity: 'info', source: p.source },
          yaml: r.yaml ?? '',
          file: r.file,
          origin: 'pack',
          pack: p.id,
          error: r.error ?? 'empty rule',
          enabled: false,
        })
        continue
      }
      const v = validateRule(r.rule)
      if (v.ok) out.push({ rule: v.rule, yaml: '', file: r.file, origin: 'pack', pack: p.id, enabled: !disabled.has(v.rule.id), measured: r.measured })
      else out.push({ rule: { id: r.file, title: r.file, severity: 'info', source: p.source }, yaml: '', file: r.file, origin: 'pack', pack: p.id, error: v.error, enabled: false })
    }
  }
  const custom = await db.customRules.filter((c) => c.caseId === null || c.caseId === caseId).toArray()
  for (const c of custom) {
    const { rules, errors } = parseRuleYaml(c.yaml)
    if (rules.length) {
      // custom rules override bundled rules with the same id
      const idx = out.findIndex((x) => x.rule.id === rules[0].id)
      const entry: LoadedRule = { rule: rules[0], yaml: c.yaml, file: `custom:${c.id}`, origin: 'custom', enabled: c.enabled && !disabled.has(rules[0].id) }
      if (idx >= 0) out[idx] = entry
      else out.push(entry)
    } else out.push({ rule: { id: c.ruleId, title: c.ruleId, severity: 'info', source: 'events' }, yaml: c.yaml, file: `custom:${c.id}`, origin: 'custom', error: errors.join('; '), enabled: false })
  }
  if (strict && out.some((r) => r.error)) throw new Error('Some rules could not be loaded. See Rules diagnostics, correct them, and retry.')
  return out
}

/**
 * The enabled rules and the floors of the case's detection level: every enabled rule runs, and the
 * findings below their rule's floor are folded into one per rule and host (detectionLevel.ts).
 */
export function rulesAtLevel(kase: Case, rules: LoadedRule[]): { run: Rule[]; floors: Record<string, number> } {
  const enabled = rules.filter((r) => r.enabled && !r.error)
  return { run: enabled.map((r) => r.rule), floors: severityFloors(enabled, caseLevel(kase.settings)) }
}

export function settingsForRules(kase: Case): SettingsLike {
  const s = kase.settings
  return {
    internal_domains: s.internalDomains,
    expected_countries: (s.expectedCountries ?? []).map((c) => c.trim().toUpperCase()).filter(Boolean),
    vip_names: s.vipNames,
    admin_accounts: s.adminAccounts,
    service_accounts: s.serviceAccounts,
    internal_ips: s.internalIps,
    brands: s.brands,
    trusted_senders: s.trustedSenders ?? [],
    businessHours: s.businessHours,
    weekendDays: s.weekendDays,
  }
}

/** Replace the findings of the given rules, preserving analyst status/notes on findings whose key still exists; with `floors`, only what the case's detection level raises. */
export async function persistFindings(caseId: number, ruleIds: string[], findings: Record<string, unknown>[], load?: RowLoader, floors?: Record<string, number>): Promise<number> {
  return replaceFindings(caseId, ruleIds, findings, load, floors)
}

/** Read a server case's rows by id, for the record keys of its findings; none when the server cannot answer. */
export function serverRowLoader(source: DataSource): RowLoader {
  return async (table, ids) => {
    try {
      const filter = { conditions: [{ field: 'id', op: 'in' as const, value: ids }] }
      const res = table === 'mails' ? await source.searchMails(filter, ids.length) : await source.searchEvents(filter, ids.length)
      return new Map((res.rows as unknown as Record<string, unknown>[]).map((r) => [Number(r.id), r]))
    } catch {
      return new Map()
    }
  }
}

export interface RuleRunSummary {
  total: number
  byRule: Record<string, number>
  errors: string[]
  diagnostics: RuleDiag[]
}

/** Store the last run's per-rule outcome so the Rules view can explain silent rules. */
async function saveDiagnostics(caseId: number, res: RuleRunSummary): Promise<void> {
  await getDb().kv.put({ key: `ruleDiags-${caseId}`, value: { ts: Date.now(), byRule: res.byRule, diagnostics: res.diagnostics, errors: res.errors } })
  for (const d of res.diagnostics) {
    if (d.reason === 'missing_setting') log('warn', `${d.ruleId}: disarmed — ${d.detail}`)
    if (d.reason === 'truncated' || d.reason === 'values_cut') log('warn', `${d.ruleId}: ${d.detail}`)
  }
  // what the analyst lost is the findings left out, not the rules that were cut; a server from
  // before the count was sent gives none, so the sum is then a floor
  const cut = res.diagnostics.filter((d) => d.reason === 'truncated')
  if (cut.length) {
    const lost = cut.reduce((n, d) => n + (d.dropped ?? 0), 0)
    const atLeast = cut.some((d) => d.dropped == null)
    toast('warn', `${atLeast ? 'At least ' : ''}${fmtNum(lost)} finding(s) left out: ${cut.length} rule(s) found more than a run keeps. See the Rules view.`, 9000)
  }
  const long = res.diagnostics.filter((d) => d.reason === 'values_cut').length
  if (long) toast('warn', `${long} rule(s) read values longer than ${fmtNum(RE_VALUE_MAX)} characters only in part, so a match past that point is not found. See the Rules view.`, 9000)
  const noData = res.diagnostics.filter((d) => d.reason === 'no_selector_match').length
  const needSettings = res.diagnostics.filter((d) => d.reason === 'missing_setting').length
  const notApplicable = res.diagnostics.filter((d) => d.reason === 'not_applicable').length
  if (noData || needSettings || notApplicable) {
    toast(
      'info',
      `${res.total} finding(s) · ${notApplicable ? `${notApplicable} rule(s) not applicable to this evidence · ` : ''}${noData} rule(s) had no matching events${needSettings ? ` · ${needSettings} need Settings (internal domains, VIPs…)` : ''} — see the Rules view`,
      9000,
    )
  }
}

/**
 * Run rules on whichever store the case uses and persist the findings in IndexedDB. With `floors`
 * (detectionLevel.severityFloors of the case's level) only the findings the level raises are kept.
 */
export async function runRulesFor(
  kase: Case,
  rules: Rule[],
  onProgress?: (done: number, total: number, ruleId: string, findings: number) => void,
  floors?: Record<string, number>,
): Promise<RuleRunSummary> {
  let res: RuleRunSummary
  if (kase.storage === 'server' && kase.serverKey) {
    const { getSource } = await import('./source')
    log('info', `running ${rules.length} rule(s) on the server store…`)
    const r = await getSource(kase).runRules(rules, onProgress)
    const completed = rules.map((x) => x.id).filter((id) => !r.errors.some((e) => e.startsWith(`${id}:`)))
    const n = await persistFindings(
      kase.id!,
      completed,
      r.findings.filter((f) => completed.includes(String(f.ruleId))),
      serverRowLoader(getSource(kase)),
      floors,
    )
    for (const e of r.errors) log('err', e)
    log('ok', `rules done: ${n} finding(s)`)
    toast('ok', `${n} finding(s) from ${rules.length} rule(s)`)
    useStore.getState().bumpRules()
    res = { total: n, byRule: r.byRule, errors: r.errors, diagnostics: r.diagnostics ?? [] }
  } else {
    res = await runRules(kase, rules, onProgress, floors)
  }
  // the case's own hosts as the measure of noise: a rule firing on most of them folds
  const refolded = await refoldWidespread(kase.id!, floors)
  if (refolded) log('info', `${refolded} finding(s) of rules that fire on most of the case's hosts were folded`)
  // Hayabusa's finding of a Sigma rule the run also fired on the same record joins it, and one whose pair is gone stands alone again
  await reconcileEngineDuplicates(kase.id!)
  await saveDiagnostics(kase.id!, res)
  return res
}

export async function runRules(
  kase: Case,
  rules: Rule[],
  onProgress?: (done: number, total: number, ruleId: string, findings: number) => void,
  floors?: Record<string, number>,
): Promise<RuleRunSummary> {
  const worker = new Worker(new URL('../workers/rules.worker.ts', import.meta.url), { type: 'module' })
  const req: RunRequest = { cmd: 'run', caseId: kase.id!, rules, settings: settingsForRules(kase), floors }
  const errors: string[] = []
  log('info', `running ${rules.length} rule(s)…`)
  return new Promise((resolve) => {
    worker.onmessage = (ev: MessageEvent<Record<string, unknown>>) => {
      const m = ev.data
      if (m.type === 'progress') {
        onProgress?.(Number(m.index), Number(m.total), String(m.ruleId), Number(m.findings))
        if (Number(m.findings) > 0) log('ok', `${m.ruleId}: ${m.findings} finding(s) (${m.rows} rows, ${m.ms} ms)`)
      } else if (m.type === 'rule-error') {
        errors.push(`${m.ruleId}: ${m.error}`)
        log('err', `${m.ruleId}: ${m.error}`)
        onProgress?.(Number(m.index), Number(m.total), String(m.ruleId), 0)
      } else if (m.type === 'done') {
        log('ok', `rules done: ${m.total} finding(s)`)
        toast('ok', `${m.total} finding(s) from ${rules.length} rule(s)`)
        worker.terminate()
        useStore.getState().bumpRules()
        resolve({ total: Number(m.total), byRule: m.byRule as Record<string, number>, errors, diagnostics: (m.diagnostics as RuleDiag[]) ?? [] })
      } else if (m.type === 'error') {
        log('err', `rule worker: ${m.error}`)
        toast('err', `rule engine error: ${m.error}`, 0)
        worker.terminate()
        resolve({ total: 0, byRule: {}, errors: [String(m.error)], diagnostics: [] })
      }
    }
    worker.onerror = (e) => {
      log('err', `rule worker crashed: ${e.message}`)
      worker.terminate()
      resolve({ total: 0, byRule: {}, errors: [e.message], diagnostics: [] })
    }
    worker.postMessage(req)
  })
}

export interface DryRunResult {
  findings: number
  errors: string[]
  diagnostics: RuleDiag[]
  sample: DryFinding[]
}

/** The findings of each rule a dry run gives back at most, and the rows of each. */
const DRY_FINDINGS = 50
const DRY_REFS = 10

/**
 * Run one rule on a case without storing anything (the AI's test_rule and propose_rule): the
 * browser store in a rules worker in dry-run mode, a server store through its rule job, which
 * never writes findings itself.
 */
export async function dryRunRule(kase: Case, rule: Rule, signal?: AbortSignal): Promise<DryRunResult> {
  return (await dryRunRules(kase, [rule], signal)).get(rule.id)!
}

/** Several rules in one dry run, each with its own result: the case is read once for those that read the same events. */
export async function dryRunRules(kase: Case, rules: Rule[], signal?: AbortSignal): Promise<Map<string, DryRunResult>> {
  const out = new Map<string, DryRunResult>(rules.map((r) => [r.id, { findings: 0, errors: [], diagnostics: [], sample: [] }]))
  if (!rules.length) return out
  if (kase.storage === 'server' && kase.serverKey) {
    const { getSource } = await import('./source')
    const r = await getSource(kase).runRules(rules)
    const only = rules.length === 1 ? rules[0].id : ''
    for (const f of r.findings) {
      const res = out.get(String(f.ruleId ?? only))
      if (!res) continue
      res.findings++
      if (res.sample.length < DRY_FINDINGS)
        res.sample.push({
          ruleId: String(f.ruleId ?? only),
          title: String(f.title ?? ''),
          severity: String(f.severity ?? ''),
          key: String(f.key ?? ''),
          ts: typeof f.ts === 'number' ? f.ts : null,
          count: Number(f.count ?? 0),
          refs: ((f.refs as number[] | undefined) ?? []).slice(0, DRY_REFS),
          entities: (f.entities as Record<string, string> | undefined) ?? {},
        })
    }
    for (const [id, res] of out) {
      res.errors = only ? r.errors : r.errors.filter((e) => e.startsWith(`${id}:`))
      res.diagnostics = (r.diagnostics ?? []).filter((d) => only || d.ruleId === id)
    }
    return out
  }
  const worker = new Worker(new URL('../workers/rules.worker.ts', import.meta.url), { type: 'module' })
  const req: RunRequest = { cmd: 'run', caseId: kase.id!, rules, settings: settingsForRules(kase), dryRun: true }
  return new Promise((resolve, reject) => {
    const stop = () => {
      worker.terminate()
      reject(new DOMException('stopped', 'AbortError'))
    }
    signal?.addEventListener('abort', stop, { once: true })
    const end = () => {
      signal?.removeEventListener('abort', stop)
      worker.terminate()
      resolve(out)
    }
    // the worker stopped before its end: no rule of the run has a result
    const fail = (error: string) => {
      for (const r of out.values()) Object.assign(r, { findings: 0, errors: [error], diagnostics: [], sample: [] })
      end()
    }
    worker.onmessage = (ev: MessageEvent<Record<string, unknown>>) => {
      const m = ev.data
      if (m.type === 'rule-error') (out.get(String(m.ruleId)) ?? out.get(rules[0].id)!).errors.push(String(m.error))
      else if (m.type === 'done') {
        const byRule = (m.byRule as Record<string, number> | undefined) ?? {}
        for (const [id, r] of out) {
          r.findings = rules.length === 1 ? Number(m.total) : (byRule[id] ?? 0)
          r.diagnostics = ((m.diagnostics as RuleDiag[]) ?? []).filter((d) => rules.length === 1 || d.ruleId === id)
          r.sample = ((m.findings as DryFinding[]) ?? []).filter((f) => rules.length === 1 || f.ruleId === id)
        }
        end()
      } else if (m.type === 'error') fail(String(m.error))
    }
    worker.onerror = (e) => fail(e.message)
    worker.postMessage(req)
  })
}
