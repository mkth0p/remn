/**
 * `analyze`: evidence in; findings, stories and a report out. Each step is the application's own: the
 * files go through the import of the Evidence page, the rules through the run of the Findings page,
 * the stories through the build of the Stories page, and the report through the Report page's
 * assembly (views/report/headless.ts).
 */
import { existsSync, lstatSync, openAsBlob, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { buildReportDocx } from '../data/reportDocx'
import { holdsFiles, packageCoverageIssues } from '../data/packageCoverage'
import { buildReportHtml, evidenceIssue } from '../data/reportHtml'
import { reportText, type ReportLanguage } from '../data/reportText'
import { effectiveSeverity, SEVERITIES } from '../data/review'
import { startCase } from '../data/cases'
import { DEFAULT_DETECTION_LEVEL } from '../data/detectionLevel'
import { findingsStaleness, runEnabledRules } from '../data/findingsState'
import { detectKind, ingestFiles, looksLikeMail } from '../data/ingest'
import { setPackEnabled } from '../data/packs'
import { parseRuleYaml } from '../data/rules'
import { buildStories, type StoryResult } from '../data/stories'
import { buildSignedReport } from '../data/verifiable/build'
import { readPrivateKey } from '../data/verifiable/key'
import { fingerprintOf, spaced } from '../data/verifiable/signature'
import { defaultSettings, getDb, type Case, type CaseSettings, type Evidence, type Finding, type Severity } from '../db/schema'
import { useStore } from '../state/store'
import { navigatorLayer, timelineRecords, toTimesketchJsonl } from '../util/responderExports'
import { headlessReport } from '../views/report/headless'
import { CliError, print, say } from './output'
import { saveState, selectCase, writeBundle, writeText } from './session'

/** As many entries as the application reads from a dropped folder (data/folder.ts). */
const FOLDER_CAP = 20_000

export interface ReportOptions {
  language?: ReportLanguage
  minSeverity?: Severity
}

export interface AnalyzeOptions extends ReportOptions {
  paths: string[]
  out: string
  name?: string
  store: 'server' | 'browser'
  level?: number
  settings?: string
  rules: string[]
  packs: Record<string, boolean>
  docx: boolean
  exports: boolean
  bundle: boolean
  failOn?: Severity
  json: boolean
}

/** Settings of the application that change how evidence is read or judged; the others are the page's own. */
const OPTIONAL_SETTINGS: Partial<CaseSettings> = {
  trustedArcSealers: [],
  deepAttachments: true,
  keepBodies: true,
  readFileSystem: false,
  detectionLevel: DEFAULT_DETECTION_LEVEL,
}

export function readSettings(file: string): Partial<CaseSettings> {
  let given: unknown
  try {
    given = JSON.parse(readFileSync(file, 'utf-8'))
  } catch (e) {
    throw new CliError(`${file} could not be read as JSON: ${(e as Error).message}`, 2)
  }
  if (!given || typeof given !== 'object' || Array.isArray(given)) throw new CliError(`${file} must hold one JSON object of case settings`, 2)
  const known = { ...defaultSettings(), ...OPTIONAL_SETTINGS } as unknown as Record<string, unknown>
  const shape = (v: unknown) => (Array.isArray(v) ? 'a list' : `a ${typeof v}`)
  for (const [key, value] of Object.entries(given)) {
    // a setting misspelt would otherwise be ignored, and the rules that need it stay silent
    if (!(key in known)) throw new CliError(`${file}: no case setting is called "${key}" (there are ${Object.keys(known).sort().join(', ')})`, 2)
    if (shape(value) !== shape(known[key])) throw new CliError(`${file}: "${key}" must be ${shape(known[key])}`, 2)
  }
  return given as Partial<CaseSettings>
}

/** The files of the paths given: a file as one dropped alone, a folder's files with their paths in it, as a dropped folder. */
export async function gather(paths: string[]): Promise<File[]> {
  const files: File[] = []
  let seen = 0
  const add = async (at: string, relative?: string) => {
    const file = new File([await openAsBlob(at)], path.basename(at), { lastModified: Math.round(lstatSync(at).mtimeMs) })
    if (relative) Object.defineProperty(file, 'webkitRelativePath', { value: relative })
    files.push(file)
  }
  const walk = async (dir: string, relative: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (++seen > FOLDER_CAP) throw new CliError(`the folder holds more than ${FOLDER_CAP.toLocaleString('en-US')} entries: give it as an archive (.zip), or in parts`)
      const at = path.join(dir, entry.name)
      if (entry.isDirectory()) await walk(at, `${relative}/${entry.name}`)
      else if (entry.isFile()) await add(at, `${relative}/${entry.name}`)
      // a link in a collection can point anywhere on this machine
      else say(`warning: ${at} was not read: it is not a regular file`)
    }
  }
  for (const p of paths) {
    if (!existsSync(p)) throw new CliError(`${p} does not exist`, 2)
    const at = path.resolve(p)
    if (statOf(at).isDirectory()) await walk(at, path.basename(at))
    else await add(at)
  }
  if (!files.length) throw new CliError('no file to read', 2)
  return files
}

// a path the user typed may be a link; one met inside a folder is not followed
const statOf = (p: string) => {
  const s = lstatSync(p)
  if (s.isDirectory() || s.isFile()) return s
  throw new CliError(`${p} is not a file or a folder`, 2)
}

async function addRules(kase: Case, files: string[]): Promise<void> {
  for (const file of files) {
    const text = readFileSync(file, 'utf-8')
    const { rules, errors } = parseRuleYaml(text)
    if (errors.length || rules.length !== 1) throw new CliError(`${file}: ${errors[0] ?? `one rule per file (it holds ${rules.length})`}`, 2)
    await getDb().customRules.add({ caseId: kase.id!, ruleId: rules[0].id, yaml: text, enabled: true, updatedAt: Date.now() })
  }
}

// an option the launcher was not given arrives as null: it changes nothing, where a null floor would leave every finding out
const changeOf = (options: ReportOptions) => Object.fromEntries(Object.entries({ language: options.language, minSeverity: options.minSeverity }).filter(([, v]) => v != null))

/** The report as one signed file that checks itself (docs/verifiable-report.md). The key is read, used and not kept. */
export async function writeSignedReport(kase: Case, options: ReportOptions, out: string, sign: { file: string; signer: string; bodies: boolean }): Promise<void> {
  const key = await readPrivateKey(readFileSync(sign.file, 'utf-8')).catch((e: Error) => {
    throw new CliError(`${sign.file}: ${e.message}`, 2)
  })
  const fingerprint = await fingerprintOf(key.publicKey)
  const checker = readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'verify.js'), 'utf-8')
  const { html, payload } = await buildSignedReport(kase, { ...key, fingerprint, signer: sign.signer, createdAt: Date.now(), origin: 'imported' }, checker, {
    bodies: sign.bodies,
    change: changeOf(options),
  })
  await writeText(out, html)
  say(
    `signed as ${sign.signer}, key ${spaced(fingerprint)}: ${payload.claims.length} claims on ${payload.records.length} records${payload.report.status === 'draft' ? '; the report is a draft, and says so' : ''}`,
  )
}

export async function writeReport(kase: Case, options: ReportOptions, html: string | null, docx: string | null): Promise<void> {
  const change = changeOf(options)
  const data = await headlessReport(kase, change)
  if (html) await writeText(html, buildReportHtml(data))
  if (docx) writeFileSync(docx, buildReportDocx(data), { mode: 0o600 })
}

export interface Summary {
  case: string
  evidence: Pick<Evidence, 'name' | 'kind' | 'format' | 'status' | 'count' | 'size' | 'integrity' | 'error'>[]
  counts: { events: number; mails: number; findings: number; stories: number }
  findingsBySeverity: Record<string, number>
  stories: { title: string; severity: string; score: number; from: string; to: string; headline: string }[]
  /** what was not read or not run: an empty list is a complete analysis */
  problems: string[]
  files: string[]
}

export async function summarise(kase: Case, stories: StoryResult, files: string[], skipped: string[]): Promise<Summary> {
  const db = getDb()
  const evidence = await db.evidence.where('caseId').equals(kase.id!).toArray()
  const findings = await db.findings.where('caseId').equals(kase.id!).toArray()
  const { errors } = await findingsStaleness(kase.id!)
  const en = reportText('en')
  const { events, mails } = useStore.getState().counts
  return {
    case: kase.name,
    evidence: evidence.map((e) => ({ name: e.name, kind: e.kind, format: e.format, status: e.status, count: e.count, size: e.size, integrity: e.integrity, error: e.error, sha256: e.sha256Client })),
    counts: { events, mails, findings: findings.length, stories: stories.stories.length },
    findingsBySeverity: Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => effectiveSeverity(f) === s).length])),
    stories: stories.stories.map((s) => ({ title: s.title, severity: s.severity, score: s.score, from: new Date(s.start).toISOString(), to: new Date(s.end).toISOString(), headline: s.headline })),
    problems: [
      ...skipped.map((n) => `${n}: not read, its kind is unknown`),
      ...evidence.filter((e) => e.status !== 'done').map((e) => `${e.name}: ${e.error ?? 'not read'}`),
      // what the report's evidence table calls incomplete
      ...evidence
        .filter((e) => e.status === 'done')
        .flatMap((e) => {
          const issue = holdsFiles(e) ? packageCoverageIssues(e, en).join('; ') : evidenceIssue(e, en)
          return issue ? [`${e.name}: ${issue}`] : []
        }),
      ...evidence.filter((e) => e.integrity === 'mismatch').map((e) => `${e.name}: the bytes parsed are not the bytes of the file`),
      ...errors.map((e) => `rule ${e}`),
    ],
    files,
  }
}

function printSummary(s: Summary): void {
  const n = (v: number) => v.toLocaleString('en-US')
  print(`${s.case}: ${n(s.counts.events)} events and ${n(s.counts.mails)} mails from ${n(s.evidence.length)} file(s)`)
  print(`Findings: ${n(s.counts.findings)} (${SEVERITIES.map((x) => `${s.findingsBySeverity[x]} ${x}`).join(', ')})`)
  print(`Stories: ${n(s.counts.stories)}`)
  for (const x of s.stories.slice(0, 10)) print(`  ${x.severity.padEnd(8)} ${String(Math.round(x.score)).padStart(3)}  ${x.title}  ${x.from.slice(0, 16)}Z`)
  if (s.stories.length > 10) print(`  and ${s.stories.length - 10} more`)
  if (s.problems.length) {
    print(`Not complete, ${s.problems.length} problem(s):`)
    for (const p of s.problems.slice(0, 20)) print(`  ${p}`)
    if (s.problems.length > 20) print(`  and ${s.problems.length - 20} more`)
  }
  print('Written:')
  for (const f of s.files) print(`  ${f}`)
}

const atOrAbove = (findings: Finding[], floor: Severity) => findings.filter((f) => SEVERITIES.indexOf(effectiveSeverity(f)) <= SEVERITIES.indexOf(floor)).length

/** Exit codes: 0 done, 3 a finding at --fail-on or above, 4 something could not be read or run. */
export async function analyze(o: AnalyzeOptions): Promise<number> {
  const settings = o.settings ? readSettings(o.settings) : {}
  const known = new Set((useStore.getState().meta?.packs ?? []).map((p) => p.id))
  for (const id of Object.keys(o.packs)) if (!known.has(id)) throw new CliError(`no rule pack is called "${id}" (there are ${[...known].join(', ')})`, 2)
  const files = await gather(o.paths)
  const level = o.level ?? settings.detectionLevel ?? DEFAULT_DETECTION_LEVEL
  const db = getDb()
  const created = await startCase(o.name ?? path.basename(path.resolve(o.paths[0])), o.store, level)
  // no lookup leaves the machine from here, whatever the file says; the rules run once, below
  await db.cases.update(created.id!, { settings: { ...created.settings, ...settings, detectionLevel: level, networkAllowed: false } })
  const kase = await selectCase(created.id!)
  await addRules(kase, o.rules)
  for (const [id, on] of Object.entries(o.packs)) await setPackEnabled(id, on)

  const mail = new Set<File>()
  const skipped: string[] = []
  for (const f of files)
    if (detectKind(f) === 'unknown') {
      if (await looksLikeMail(f)) mail.add(f)
      else skipped.push(f.name)
    }
  await ingestFiles(files, { ...kase, settings: { ...kase.settings, autoRunRules: false } }, (f) => (mail.has(f) ? 'mail' : detectKind(f)))
  if (!(await db.evidence.where('caseId').equals(kase.id!).toArray()).some((e) => e.status === 'done')) throw new CliError('none of the files could be read')
  await selectCase(kase.id!)
  if (!(await runEnabledRules(kase))) throw new CliError('the rules did not run')
  say('building the stories')
  const stories = await buildStories(kase)
  await selectCase(kase.id!)

  const at = (name: string) => path.join(o.out, name)
  const written: string[] = []
  const put = async (name: string, text: string) => {
    await writeText(at(name), text)
    written.push(at(name))
  }
  say('writing the results')
  await writeReport(kase, o, at('report.html'), o.docx ? at('report.docx') : null)
  written.push(at('report.html'), ...(o.docx ? [at('report.docx')] : []))
  const findings = await db.findings.where('caseId').equals(kase.id!).toArray()
  const rows = findings.map(({ caseId: _case, ...f }) => f)
  await put('findings.json', JSON.stringify({ format: 'remn-findings', version: 1, case: kase.name, findings: rows }, null, 1))
  await put('stories.json', JSON.stringify({ format: 'remn-stories', case: kase.name, ...stories }, null, 1))
  if (o.exports) {
    await put('timeline.jsonl', toTimesketchJsonl(timelineRecords({ findings }).records))
    await put('attack-navigator.json', JSON.stringify(navigatorLayer(kase, findings), null, 1))
  }
  await saveState(kase, at('case'))
  written.push(at('case'))
  if (o.bundle) {
    await writeBundle(kase, at('case.remn.ndjson'))
    written.push(at('case.remn.ndjson'))
  }
  const summary = await summarise(kase, stories, [...written, at('summary.json')], skipped)
  await writeText(at('summary.json'), JSON.stringify(summary, null, 1))
  if (o.json) process.stdout.write(`${JSON.stringify(summary)}\n`)
  else printSummary(summary)
  if (summary.problems.length) return 4
  return o.failOn && atOrAbove(findings, o.failOn) ? 3 : 0
}
