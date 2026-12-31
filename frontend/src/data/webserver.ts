/**
 * Web server: what a web server's process did on its host, tied to the requests of its log
 * (backend/services/analysis/webserver.py builds it; docs/webservers.md explains it).
 *
 * A server case asks the API to read its store. A browser case counts its requests and selects the
 * rows here, as store_stats and build_for_store do in SQL, and posts them. The lists and limits both
 * sides use are compared by a test (tests/backend/test_webserver.py).
 */
import { apiPost } from '../api/client'
import { getDb, type Case, type EventRow, type Severity } from '../db/schema'
import { settingsForRules } from './rules'
import { fitToBudget, slimFinding, storyInputs, STORY_DATA_KEYS, STORY_EVENT_FIELDS, windows, type StoryInputs } from './stories'

export type TieConfidence = 'strong' | 'medium' | 'weak' | 'none'
export interface WebFinding {
  ruleId: string
  title: string
  severity: Severity
}
export interface WebRequest {
  id: string
  ts: number
  start: number
  end: number
  durationKnown: boolean
  method: string | null
  url: string
  decodedUrl: string
  status: string | null
  client: string | null
  forwardedFor: string | null
  userAgent: string | null
  findings: WebFinding[]
  why: string[]
  confidence: 'strong' | 'medium' | 'weak'
}
export interface WebAction {
  id: string
  refs: string[]
  ts: number
  host: string
  kind: 'process' | 'file' | 'connection' | 'lookup' | 'error'
  title: string
  detail: string
  user?: string | null
  pool?: string | null
  /** why a web server does this in the course of its own work; null when it does not */
  routine: string | null
  findings: WebFinding[]
  then: { ref: string; ts: number; kind: string; title: string; detail: string; findings: WebFinding[] }[]
  inProgress?: number
  requests: WebRequest[]
  verdict: string
  confidence: TieConfidence
}
export interface WebFile {
  path: string
  host: string
  ts: number
  how: string
  byServer: boolean
  refs: string[]
  findings: WebFinding[]
  asked: number
  answered: number
  clients: string[]
  first: number | null
  last: number | null
  missingBefore: number
  requestRefs: string[]
  tie: 'path' | 'name' | null
}
export interface WebPage {
  page: string
  host: string
  hits: number
  ok: number
  clients: number
  posts: number
  first: number
  last: number
  sample: string[] | null
  firstId: number | null
  score: number
  reasons: string[]
}
export interface WebServerResult {
  actions: WebAction[]
  files: WebFile[]
  pages: WebPage[]
  hosts: { host: string; requests: number; clients: number; first: number | null; last: number | null; actions: number; basis: string | null }[]
  limits: { kind: string; text: string; host: string }[]
  stats: { requests: number; requestsRead: number; actions: number; tied: number; strong: number; filesFound: number; truncated: string[] }
  builtAt?: number
  inputs?: StoryInputs
}

// --- mirrors of services/analysis/webserver.py
export const WORKERS = [
  'w3wp.exe',
  'httpd.exe',
  'httpd',
  'apache.exe',
  'apache2',
  'nginx.exe',
  'nginx',
  'php-cgi.exe',
  'php-cgi',
  'php-fpm',
  'php.exe',
  'tomcat.exe',
  'tomcat7.exe',
  'tomcat8.exe',
  'tomcat9.exe',
  'tomcat10.exe',
  'tomcat11.exe',
  'ws_tomcatservice.exe',
  'umworkerprocess.exe',
  'wsusservice.exe',
]
export const SCRIPT_EXT = ['php', 'php3', 'php4', 'php5', 'php7', 'phtml', 'phar', 'aspx', 'asp', 'ashx', 'asmx', 'ascx', 'asa', 'cer', 'cshtml', 'soap', 'jsp', 'jspx', 'jspf', 'cfm']
export const WEB_ROOT = [
  '\\inetpub\\', '\\wwwroot\\', '\\htdocs\\', '\\webapps\\', '\\httpdocs\\', '\\public_html\\', '\\aspnet_client\\', '\\web server extensions\\', '\\frontend\\httpproxy\\', '\\clientaccess\\',
  '/var/www/', '/htdocs/', '/webapps/', '/public_html/', '/usr/share/nginx/', '/srv/www/',
] // prettier-ignore
export const ASPNET_ERRORS = [1309, 1310, 1314, 1315, 1316]
export const SLACK_MS = 2_000
export const UNKNOWN_MS = 30_000
export const FOLLOW_MS = 600_000
export const HOST_CAP = 20_000
export const REQUEST_CAP = 50_000
export const PAGE_CAP = 20_000
/** The fields and data keys of a record the build reads beyond those a story reads. */
export const EXTRA_FIELDS = ['url', 'path', 'message', 'accessMask'] as const
export const EXTRA_DATA_KEYS = ['decodedUrl', 'script', 'userAgent', 'referer', 'durationMs', 'forwardedFor', 'timeIs', 'AccessList'] as const

const workers = new Set(WORKERS)
const scripts = new Set(SCRIPT_EXT)
const leaf = (v: unknown) => String(v ?? '').split(/[\\/]/).pop()!.trim().toLowerCase() // prettier-ignore
const lower = (v: unknown) => String(v ?? '').toLowerCase()
const isScript = (path: unknown) => leaf(path).includes('.') && scripts.has(leaf(path).split('.').pop()!)
const guidOf = (v: unknown) => lower(v).replace(/[{}]/g, '')
const isWeb = (e: EventRow) => (e.artifactType === 'iis' || e.artifactType === 'web-access') && e.ts != null
const isSysmon = (e: EventRow) => lower(e.provider).includes('sysmon')
const isProcess = (e: EventRow) => e.eventId === 1 || e.eventId === 4688
const writtenPath = (e: EventRow) => e.path ?? e.targetFilename

/** What a web server's own process did, or an error its application logged. */
function byWorker(e: EventRow): boolean {
  if (e.eventId === 1) return workers.has(leaf(e.parentImage))
  if (e.eventId === 4688) return workers.has(leaf(e.parentProcessName))
  if (e.eventId === 3 || e.eventId === 11 || e.eventId === 22) return isSysmon(e) && workers.has(leaf(e.image))
  if (e.eventId === 4663) return workers.has(leaf(e.processName))
  return e.eventId != null && ASPNET_ERRORS.includes(e.eventId) && lower(e.provider).includes('asp.net')
}

/** A script written, by anything, where a site serves it from. */
function planted(e: EventRow): boolean {
  if (e.artifactType !== 'mft' && e.artifactType !== 'usn' && e.eventId !== 11) return false
  const path = lower(writtenPath(e))
  return isScript(path) && WEB_ROOT.some((r) => path.includes(r))
}

interface HostCount {
  host: string | null
  address: string | null
  requests: number
  first: number
  last: number
  clients: Set<string>
  posts: number
  timed: number
  agents: number
  referers: number
  forwarded: number
  iis: boolean
  access: boolean
  hours: Set<number>
}
interface PageCount {
  host: string | null
  address: string | null
  page: string
  hits: number
  ok: number
  clients: Set<string>
  posts: number
  referers: number
  first: number
  last: number
  missing: number | null
  okFirst: number | null
  sample: string[]
  firstId: number
}
const least = (a: number | null, b: number) => (a == null || b < a ? b : a)

/** What a build needs to know of every request of the case (mirror of store_stats). */
export function requestCounter() {
  const hosts = new Map<string, HostCount>()
  const pages = new Map<string, PageCount>()
  return {
    add(e: EventRow) {
      const d = (e.data ?? {}) as Record<string, unknown>
      const ts = e.ts!
      const host = e.computer ? e.computer.toLowerCase() : null
      const address = !host && e.destinationIp && e.destinationIp !== '::1' && e.destinationIp !== '127.0.0.1' ? e.destinationIp : null
      const key = `${host ?? ''}|${address ?? ''}`
      const status = Number(e.status)
      const answered = (status >= 200 && status <= 299) || status === 500
      const body = /^(post|put)$/i.test(String(e.operation ?? ''))
      let h = hosts.get(key)
      if (!h)
        hosts.set(
          key,
          (h = { host, address, requests: 0, first: ts, last: ts, clients: new Set(), posts: 0, timed: 0, agents: 0, referers: 0, forwarded: 0, iis: false, access: false, hours: new Set() }),
        )
      h.requests++
      h.first = Math.min(h.first, ts)
      h.last = Math.max(h.last, ts)
      if (e.ipAddress) h.clients.add(e.ipAddress)
      if (body) h.posts++
      if (d.durationMs != null) h.timed++
      if (d.userAgent != null) h.agents++
      if (d.referer != null) h.referers++
      if (d.forwardedFor != null) h.forwarded++
      if (e.artifactType === 'iis') h.iis = true
      else h.access = true
      h.hours.add(Math.floor(ts / 3_600_000))
      if (d.script == null) return
      const page = String(d.script)
      let p = pages.get(`${key}|${page}`)
      if (!p)
        pages.set(
          `${key}|${page}`,
          (p = { host, address, page, hits: 0, ok: 0, clients: new Set(), posts: 0, referers: 0, first: ts, last: ts, missing: null, okFirst: null, sample: [], firstId: e.id! }),
        )
      p.hits++
      if (answered) p.ok++
      if (e.ipAddress && (!p.sample.length || ts < p.first)) p.sample = [e.ipAddress]
      if (e.ipAddress) p.clients.add(e.ipAddress)
      if (body) p.posts++
      if (d.referer != null) p.referers++
      p.first = Math.min(p.first, ts)
      p.last = Math.max(p.last, ts)
      p.firstId = Math.min(p.firstId, e.id!)
      if (status === 404) p.missing = least(p.missing, ts)
      if (answered) p.okFirst = least(p.okFirst, ts)
    },
    result() {
      const h = [...hosts.values()].sort((a, b) => b.requests - a.requests).slice(0, 200)
      const p = [...pages.values()].sort((a, b) => a.clients.size - b.clients.size || b.hits - a.hits)
      return {
        requests: h.reduce((n, x) => n + x.requests, 0),
        posts: h.reduce((n, x) => n + x.posts, 0),
        hosts: h.map((x) => ({ ...x, clients: x.clients.size, hours: [...x.hours].sort((a, b) => a - b) })),
        pages: p.slice(0, PAGE_CAP).map((x) => ({ ...x, clients: x.clients.size })),
        truncated: p.length > PAGE_CAP ? ['pages'] : ([] as string[]),
      }
    },
  }
}

const FIELDS = [...STORY_EVENT_FIELDS.filter((f) => f !== 'data'), ...EXTRA_FIELDS]
const DATA_KEYS = [...STORY_DATA_KEYS, ...EXTRA_DATA_KEYS]
function slim(e: EventRow): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const k of FIELDS) if (e[k] != null) out[k] = e[k]
  // an ASP.NET error names its address in the event's own unnamed values
  const all = e.eventId != null && ASPNET_ERRORS.includes(e.eventId)
  const src = e.data ?? {}
  const data: Record<string, unknown> = {}
  for (const k of all ? Object.keys(src) : DATA_KEYS) if (src[k] != null && src[k] !== '') data[k] = src[k]
  if (Object.keys(data).length) out.data = data
  return out
}

/** The rows of a browser case one build reads, and the counts over all its requests (mirror of build_for_store). */
export async function selectWebRows(caseId: number, findings: ReturnType<typeof slimFinding>[]) {
  const db = getDb()
  const counter = requestCounter()
  const truncated = new Set<string>()
  const host = new Map<number, EventRow>()
  const requests = new Map<number, EventRow>()
  const put = (into: Map<number, EventRow>, e: EventRow, cap: number, name: string) => {
    if (into.has(e.id!)) return
    if (into.size >= cap) truncated.add(name)
    else into.set(e.id!, e)
  }
  const done: EventRow[] = []
  let written: EventRow[] = []
  const slow: EventRow[] = []
  const newestFirst = () => (written = written.sort((a, b) => b.ts! - a.ts!).slice(0, HOST_CAP))
  await db.events
    .where('caseId')
    .equals(caseId)
    .each((e) => {
      if (e.ts == null) return
      if (isWeb(e)) {
        counter.add(e)
        if (Number((e.data as Record<string, unknown> | undefined)?.durationMs) > UNKNOWN_MS) {
          if (slow.length < REQUEST_CAP) slow.push(e)
          else truncated.add('requests')
        }
        return
      }
      if (byWorker(e)) {
        if (done.length < HOST_CAP) done.push(e)
        else truncated.add("records of a web server's process")
      }
      if (planted(e)) {
        written.push(e)
        if (written.length > 2 * HOST_CAP) {
          truncated.add('script files on the volume')
          newestFirst()
        }
      }
    })
  if (written.length > HOST_CAP) truncated.add('script files on the volume')
  for (const e of [...done, ...newestFirst()]) put(host, e, 2 * HOST_CAP, 'script files on the volume')

  // the programs started on those hosts around what the web server started, then what those did
  const names = new Set(done.map((e) => lower(e.computer)).filter(Boolean))
  const started = done.filter(isProcess).map((e) => e.ts!)
  const cap = host.size + 2 * HOST_CAP
  if (names.size && started.length) {
    const spans = windows(started, 60_000, FOLLOW_MS)
    const within = async (keep: (e: EventRow) => boolean, name: string) => {
      for (const [from, to] of spans)
        await db.events
          .where('[caseId+ts]')
          .between([caseId, from], [caseId, to], true, true)
          .each((e) => {
            if (keep(e)) put(host, e, cap, name)
          })
    }
    await within((e) => isProcess(e) && names.has(lower(e.computer)), 'programs started on the web servers')
    const under = descendants([...host.values()])
    await within((e) => (e.eventId === 3 || e.eventId === 11 || e.eventId === 22) && isSysmon(e) && under.has(guidOf(e.processGuid)), 'records of what they did')
  }

  const refs = [...new Set(findings.filter((f) => f.source === 'events').flatMap((f) => f.refs.slice(0, 2_000)))].slice(0, REQUEST_CAP)
  for (const e of await db.events.bulkGet(refs)) if (e && e.caseId === caseId && isWeb(e)) put(requests, e, REQUEST_CAP, 'requests')
  const stats = counter.result()
  if (stats.requests) {
    if (done.length) {
      for (const [from, to] of windows(
        done.map((e) => e.ts!),
        UNKNOWN_MS + SLACK_MS,
        UNKNOWN_MS + SLACK_MS,
      ))
        // prettier-ignore
        await db.events
          .where('[caseId+ts]')
          .between([caseId, from], [caseId, to], true, true)
          .each((e) => {
            if (isWeb(e)) put(requests, e, REQUEST_CAP, 'requests')
          })
      for (const e of slow) put(requests, e, REQUEST_CAP, 'requests')
    }
    const files = new Set([...host.values()].flatMap((e) => [e.path, e.targetFilename, e.objectName]).map(leaf).filter((n) => isScript(n))) // prettier-ignore
    if (files.size)
      await db.events
        .where('caseId')
        .equals(caseId)
        .each((e) => {
          if (isWeb(e) && files.has(leaf((e.data as Record<string, unknown> | undefined)?.script))) put(requests, e, REQUEST_CAP, 'requests')
        })
  }
  return { host: [...host.values()].map(slim), requests: [...requests.values()].map(slim), stats: { ...stats, truncated: [...new Set([...stats.truncated, ...truncated])] } }
}

/** The programs a web server's process started and those they started, by their GUIDs. */
function descendants(rows: EventRow[]): Set<string> {
  const children = new Map<string, string[]>()
  const stack: string[] = []
  for (const r of rows) {
    if (r.eventId !== 1 || !r.processGuid) continue
    const guid = guidOf(r.processGuid)
    const parent = guidOf(r.parentProcessGuid)
    children.set(parent, [...(children.get(parent) ?? []), guid])
    if (workers.has(leaf(r.parentImage)) && !workers.has(leaf(r.image))) stack.push(guid)
  }
  const seen = new Set<string>()
  while (stack.length) {
    const guid = stack.pop()!
    if (seen.has(guid)) continue
    seen.add(guid)
    stack.push(...(children.get(guid) ?? []))
  }
  return seen
}

const KEY = (caseId: number) => `webserver-${caseId}`

/** Read the case's web logs beside its hosts' records, and keep the result with what it was built from. */
export async function buildWebServer(kase: Case): Promise<WebServerResult> {
  const db = getDb()
  const inputs = await storyInputs(kase)
  const findings = (await db.findings.where('caseId').equals(kase.id!).toArray()).filter((f) => f.status !== 'false_positive' && f.source !== 'mails').map(slimFinding)
  const settings = settingsForRules(kase)
  let result: WebServerResult
  if (kase.storage === 'server' && kase.serverKey) result = await apiPost<WebServerResult>('/api/webserver/build', { storeKey: kase.serverKey, settings, findings })
  else {
    const rows = await selectWebRows(kase.id!, findings)
    const fixed = JSON.stringify([findings, rows.stats]).length * 2
    const fit = fitToBudget([rows.host, rows.requests], fixed)
    if (fit.dropped) rows.stats.truncated.push('requests')
    result = await apiPost<WebServerResult>('/api/webserver/build', { events: fit.tiers.flat(), stats: rows.stats, findings, settings })
  }
  result.builtAt = Date.now()
  result.inputs = inputs
  await db.kv.put({ key: KEY(kase.id!), value: result })
  return result
}

/** The kept result, or null when there is none or the case has moved past it. */
export async function loadWebServer(kase: Case): Promise<WebServerResult | null> {
  const kept = (await getDb().kv.get(KEY(kase.id!)))?.value as WebServerResult | undefined
  if (!kept?.inputs) return null
  const now = await storyInputs(kase)
  const same = (Object.keys(now) as (keyof StoryInputs)[]).every((k) => kept.inputs![k] === now[k])
  return same ? kept : null
}

/** Row ids of a list of references ("event:12"). */
export const rowIds = (refs: string[]): number[] => refs.map((r) => Number(r.split(':')[1])).filter(Number.isFinite)
