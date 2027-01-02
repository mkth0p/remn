import { useCallback, useEffect, useMemo, useState } from 'react'
import './panel.css'
import { confirmAction } from '../../../components/confirm'
import { Badge, CopyButton, Empty, Sev, Spinner } from '../../../components/ui'
import { hostKey, type CoverageMap } from '../../../data/coverage/analyse'
import { loadCoverage } from '../../../data/coverage/load'
import { ASPECT, SOURCE } from '../../../data/coverage/registry'
import { coverageText } from '../../../data/coverage/text'
import type { Answer, Outcome, Span } from '../../../data/requests/answers'
import { planRequests, type ByHand, type ByHandWhy, type OpenQuestion, type RequestItem, type ScriptKind } from '../../../data/requests/build'
import { forgetRequest, loadAnswers, loadOpenQuestions, loadRequests, makeRequest, progressOf, rewriteScript, type Change, type EvidenceRequest, type Standing } from '../../../data/requests/requests'
import { runLine, scriptName } from '../../../data/requests/script'
import { getDb, type Finding } from '../../../db/schema'
import { toast, useImportsFinished, useStore } from '../../../state/store'
import { downloadBlob, sha256Hex } from '../../../util/export'
import { fmtNum, fmtUtc } from '../../../util/format'
import type { Handoff, PanelProps } from '../../contract'
import { Guide } from '../../Guide'

const text = coverageText('en')
const GROUPS = 25
const SAYS: Record<Outcome, { word: string; sev: string }> = {
  collected: { word: 'collected', sev: 'ok' },
  partial: { word: 'collected in part', sev: 'medium' },
  empty: { word: 'nothing of the period', sev: 'info' },
  absent: { word: 'does not exist there', sev: 'info' },
  off: { word: 'turned off there', sev: 'info' },
  locked: { word: 'locked by Windows', sev: 'medium' },
  failed: { word: 'failed', sev: 'high' },
}
const STANDS: Record<Standing, string> = { full: 'recorded', cut: 'recorded for part of the period', part: 'in part', none: 'not recorded', na: 'not asked' }
const BY_HAND: Record<ByHandWhy, string> = {
  other: 'no script reads it',
  locked: 'Windows keeps it locked: take it from a disk image, or with a forensic tool',
  address: 'the case knows this host by its address only',
  name: 'this host name cannot be written in a script',
}

const sourceName = (id: string) => {
  const name = id === 'settings' ? 'audit settings, as they are now' : (SOURCE.get(id)?.label.en ?? id)
  return name.charAt(0).toUpperCase() + name.slice(1)
}
const aspectName = (id: string) => ASPECT.get(id)?.label.en ?? id
const when = ([a, z]: Span) => (a == null && z == null ? 'all it holds' : `${a == null ? 'the start' : fmtUtc(a).slice(0, 16)} to ${z == null ? 'now' : fmtUtc(z).slice(0, 16)}`)
/** The period most of a host's items share, said once for the host: null when they have none in common. */
function sharedPeriod(list: RequestItem[]): string | null {
  const uses = new Map<string, number>()
  for (const i of list) uses.set(periodOf(i), (uses.get(periodOf(i)) ?? 0) + 1)
  const [best] = [...uses].sort((a, b) => b[1] - a[1])
  return best && best[1] > 1 ? best[0] : null
}
const periodOf = (i: RequestItem) => i.spans.map(when).join(', ')
const sameAsk = (a: RequestItem, b: RequestItem) => a.questions.map((q) => q.id).join() === b.questions.map((q) => q.id).join()
const itemKey = (i: RequestItem) => `${i.host == null ? '' : hostKey(i.host)}|${i.source}`
const groupKey = (i: RequestItem) => (i.host == null ? '' : hostKey(i.host))

interface Read {
  map: CoverageMap
  answers: Answer[]
  requests: EvidenceRequest[]
  questions: OpenQuestion[] | null
  findings: Finding[]
}

/**
 * What another part asks: the open question itself when the investigator kept it, which says more than
 * the handoff does, else one more question for each host it names (or the story's).
 */
function asked(h: Handoff | null, hosts: string[], kept: OpenQuestion[]): OpenQuestion[] {
  if (!h?.sources?.length) return []
  const same = kept.filter((q) => q.ask === h.text && q.from === (h.period?.from ?? null) && q.to === (h.period?.to ?? null))
  if (same.length) return same
  const of = (scope: 'host' | 'tenant') => h.sources!.filter((s) => SOURCE.get(s)?.scope === scope)
  const base = { ask: h.text, from: h.period?.from ?? null, to: h.period?.to ?? null }
  const local = of('host')
  const cloud = of('tenant')
  return [
    ...(local.length ? (h.hosts?.length ? h.hosts : hosts).map((host): OpenQuestion => ({ ...base, id: `handoff:${host}`, scope: 'host', host, sources: local })) : []),
    ...(cloud.length ? [{ ...base, id: 'handoff:tenant', scope: 'tenant' as const, host: null, sources: cloud }] : []),
  ]
}

/** Missing evidence: what the case cannot answer, the scripts that collect it, and what coming back changed. */
export default function EvidenceRequestsPanel({ kase, story, handoff, changed, goOn, did }: PanelProps) {
  const imported = useImportsFinished()
  const rulesVersion = useStore((s) => s.rulesVersion)
  const setView = useStore((s) => s.setView)
  const [read, setRead] = useState<Read | null>(null)
  const [error, setError] = useState('')
  const [wide, setWide] = useState(false)
  const [off, setOff] = useState<Set<string>>(new Set())
  const [shown, setShown] = useState(GROUPS)
  const [writing, setWriting] = useState(false)

  const reload = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const [map, answers, requests, questions, findings] = await Promise.all([
          loadCoverage(kase, undefined, undefined, signal),
          loadAnswers(kase.id!),
          loadRequests(kase),
          loadOpenQuestions(kase.id!),
          getDb().findings.where('caseId').equals(kase.id!).toArray(),
        ])
        if (signal?.aborted) return
        setRead({ map, answers, requests, questions, findings })
        setError('')
      } catch (e) {
        if (!signal?.aborted) setError((e as Error).message)
      }
    },
    [kase],
  )
  useEffect(() => {
    const stop = new AbortController()
    void reload(stop.signal)
    return () => stop.abort()
  }, [reload, imported, rulesVersion])

  const storyHosts = useMemo(() => story?.story.hosts ?? [], [story])
  const wanted = useMemo(() => asked(handoff, storyHosts, read?.questions ?? []), [read, handoff, storyHosts])
  // the same question twice is one: an item lists each question once, by its id
  const plan = useMemo(() => read && planRequests(read.map, read.answers, [...wanted, ...(read.questions ?? [])]), [read, wanted])
  // a story narrows the list to its hosts, and to the tenant when it names an account of one
  const focus = useMemo(() => {
    const keys = [...storyHosts, ...(handoff?.hosts ?? [])].map(hostKey)
    if ((story?.story.accounts ?? []).some((a) => a.includes('@')) || handoff?.accounts?.some((a) => a.includes('@'))) keys.push('')
    return keys.length ? new Set(keys) : null
  }, [story, storyHosts, handoff])
  const within = useCallback((i: RequestItem) => wide || !focus || focus.has(groupKey(i)) || i.questions.length > 0, [wide, focus])

  if (error)
    return (
      <div className="hint" role="alert">
        What is missing could not be read: {error}
      </div>
    )
  if (!read || !plan) return <Spinner />
  const { map, requests } = read
  if (!map.hosts.length && !map.tenant && !requests.length)
    return <Empty title="No evidence to start from" hint="Add evidence first: what is missing is worked out from what the case holds, host by host." />

  const items = plan.items.filter(within)
  const byHand = plan.byHand.filter(within)
  const groups = [...items.reduce((m, i) => m.set(groupKey(i), [...(m.get(groupKey(i)) ?? []), i]), new Map<string, RequestItem[]>())]
  const chosen = (i: RequestItem) => (plan.webOnly.has(groupKey(i)) ? off.has(itemKey(i)) : !off.has(itemKey(i)))
  // a host known by its web logs alone starts unticked: `off` then holds what was ticked
  const set = (list: RequestItem[], on: boolean) =>
    setOff((was) => {
      const next = new Set(was)
      for (const i of list)
        if (on !== plan.webOnly.has(groupKey(i))) next.delete(itemKey(i))
        else next.add(itemKey(i))
      return next
    })
  const picked = items.filter(chosen)
  const windows = picked.filter((i) => i.host != null)
  const tenant = picked.filter((i) => i.host == null)
  const hidden = plan.items.length - items.length
  const waiting = requests.reduce((n, r) => {
    const back = new Set(read.answers.filter((a) => a.id === r.id).map((a) => a.host))
    return n + [...new Set(r.items.map((i) => (i.host == null ? null : hostKey(i.host))))].filter((h) => !back.has(h)).length
  }, 0)

  const write = async (kind: ScriptKind, list: RequestItem[]) => {
    setWriting(true)
    try {
      const made = await makeRequest(kase, kind, list, map, read.findings)
      if (!made) return toast('err', 'nothing of it can be collected any more: the services have deleted the period')
      downloadBlob(scriptName(kind, made.request.id), new Blob([made.script], { type: 'text/plain' }))
      toast('ok', `${scriptName(kind, made.request.id)} written`)
      await reload()
      changed()
      did?.('Script written', () => forgetRequest(kase, made.request.id))
    } catch (e) {
      toast('err', `the script was not written: ${(e as Error).message}`, 0)
    } finally {
      setWriting(false)
    }
  }
  const forget = async (r: EvidenceRequest) => {
    if (
      !(await confirmAction('The evidence it brought back stays in the case. A package still to come imports all the same.', { title: `Forget request ${r.id}?`, action: 'Forget it', danger: true }))
    )
      return
    await forgetRequest(kase, r.id)
    await reload()
    changed()
  }

  return (
    <div className="er">
      {handoff && (
        <div className="card">
          <b>Asked for</b>
          <div>{handoff.text}</div>
          {handoff.sources?.length && !plan.items.concat(plan.byHand).some((i) => i.questions.some((q) => wanted.some((w) => w.id === q.id))) ? (
            <div className="hint">The case holds these records for that time already, or a script looked for them and they are not there.</div>
          ) : null}
        </div>
      )}
      {requests.map((r) => (
        <Request key={r.id} r={r} read={read} forget={() => void forget(r)} />
      ))}
      <div className="panel">
        <div className="panel-h">
          What a script can collect <span className="spacer" />
          {focus && hidden + (wide ? 1 : 0) > 0 && (
            <button className="btn ghost xs" onClick={() => setWide(!wide)}>
              {wide ? 'only the hosts of this story' : `show the ${fmtNum(hidden)} item(s) of other hosts`}
            </button>
          )}
        </div>
        <div className="panel-b col" style={{ gap: 10 }}>
          {groups.length ? (
            <>
              <div>{text.period(map.period)}</div>
              <div>
                {groups.slice(0, shown).map(([key, list], n) => {
                  const common = sharedPeriod(list)
                  return (
                    <details className="er-group" key={key} open={n < 3}>
                      <summary>
                        <input
                          type="checkbox"
                          aria-label={`everything on ${list[0].host ?? 'Microsoft 365'}`}
                          checked={list.every(chosen)}
                          ref={(el) => {
                            if (el) el.indeterminate = list.some(chosen) && !list.every(chosen)
                          }}
                          onChange={(e) => set(list, e.target.checked)}
                        />
                        <b>{list[0].host ?? 'Microsoft 365'}</b>
                        <span className="dim">
                          {fmtNum(list.filter(chosen).length)} of {fmtNum(list.length)} item{list.length === 1 ? '' : 's'}
                        </span>
                        {common && <span className="er-common">{common}</span>}
                        {plan.webOnly.has(key) && <span className="dim">only web server logs in the case: tick it if the host runs Windows</span>}
                      </summary>
                      {list.map((i, n) => (
                        <label className="er-item" key={i.source}>
                          <input type="checkbox" checked={chosen(i)} onChange={(e) => set([i], e.target.checked)} />
                          <span>
                            {sourceName(i.source)} <Sev sev={i.weight} />
                            {i.only && <span className="dim er-ask">only {i.only === 'nonInteractiveUser' ? 'the sign-ins made with a token' : i.only.replace(/,/g, ', ')}</span>}
                          </span>
                          <span className="er-when">
                            {periodOf(i) !== common &&
                              i.spans.map((s, n) => (
                                <span className="er-ask" key={n}>
                                  {when(s)}
                                </span>
                              ))}
                          </span>
                          <span>
                            {n > 0 && i.questions.length > 0 && sameAsk(i, list[n - 1]) ? (
                              <span className="dim er-ask">The same question.</span>
                            ) : (
                              i.questions.map((q) => (
                                <span className="er-ask" key={q.id}>
                                  {q.ask}
                                </span>
                              ))
                            )}
                            {i.aspects.length > 0 && (
                              <span className="dim er-ask">
                                {i.source === 'settings' ? 'Tells whether the absence of a record means anything: ' : 'Helps tell '}
                                {text.list(i.aspects.map(aspectName))}
                              </span>
                            )}
                          </span>
                        </label>
                      ))}
                    </details>
                  )
                })}
              </div>
              {groups.length > shown && (
                <button className="btn xs" style={{ alignSelf: 'flex-start' }} onClick={() => setShown(shown + GROUPS)}>
                  show {fmtNum(Math.min(GROUPS, groups.length - shown))} more of {fmtNum(groups.length)}
                </button>
              )}
            </>
          ) : (
            <div>
              {hidden ? 'Nothing is missing on the hosts of this story that a script could collect.' : 'Nothing is missing that a script could collect.'}
              {read.answers.length > 0 && ' What was asked for and does not exist is not asked for again.'}
            </div>
          )}
        </div>
      </div>
      {byHand.length > 0 && <Hand list={byHand} />}
      <Guide
        tag={waiting ? 'Waiting for files' : 'Next'}
        head={waiting ? `Run the script, then import what comes back` : groups.length ? 'Write the script that collects it' : 'Nothing more to collect'}
        why={
          waiting
            ? `${fmtNum(waiting)} package${waiting === 1 ? ' is' : 's are'} still to come. The line to run is with the request; the files that come back are added on the Evidence page, and the questions they answer close by themselves.`
            : groups.length
              ? 'Ticked below: what the case needs and does not hold. Untick what you do not want to ask for.'
              : 'No script would bring more than the case holds.'
        }
        acts={[
          ...(waiting ? [{ name: 'Import what came back', main: true, run: () => setView('evidence') }] : []),
          ...(groups.some(([k]) => k !== '')
            ? [
                {
                  name: `Write the script for ${fmtNum(new Set(windows.map(groupKey)).size)} Windows host(s)`,
                  main: !waiting,
                  disabled: !windows.length || writing,
                  run: () => void write('windows', windows),
                },
              ]
            : []),
          ...(groups.some(([k]) => k === '')
            ? [{ name: 'Write the script for Microsoft 365', main: !waiting && !windows.length, disabled: !tenant.length || writing, run: () => void write('m365', tenant) }]
            : []),
          ...(goOn ? [{ ...goOn, main: !waiting && !groups.length }] : []),
        ]}
        did={[
          groups.length > 0 && `${fmtNum(items.length)} missing items found on ${fmtNum(groups.length)} ${groups.length === 1 ? 'place' : 'places'}, each with what it would answer`,
          'It writes the script and runs nothing. The script changes no setting, installs nothing, and never reads the SAM, SECURITY or NTDS files',
          'What it copies can hold passwords typed in a command line',
        ]}
      />
    </div>
  )
}

function Hand({ list }: { list: ByHand[] }) {
  const rows = [...list.reduce((m, i) => m.set(`${i.source}|${i.why}`, [...(m.get(`${i.source}|${i.why}`) ?? []), i]), new Map<string, ByHand[]>()).values()]
  const hosts = (g: ByHand[]) => {
    const names = g.flatMap((i) => (i.host == null ? [] : [i.host]))
    return names.length ? ` on ${text.names({ names: names.slice(0, 6), total: names.length })}` : ''
  }
  return (
    <div className="panel">
      <div className="panel-h">
        To collect by hand <span className="spacer" />
        <CopyButton text={rows.map((g) => `- ${sourceName(g[0].source)}${hosts(g)}: ${SOURCE.get(g[0].source)?.collect.en ?? ''} (${BY_HAND[g[0].why]})`).join('\n')} label="copy" />
      </div>
      <div className="panel-b col" style={{ gap: 8 }}>
        {rows.map((g) => (
          <div key={`${g[0].source}|${g[0].why}`}>
            <b>{sourceName(g[0].source)}</b>
            {hosts(g)}: {SOURCE.get(g[0].source)?.collect.en ?? ''}. <span className="dim">{BY_HAND[g[0].why]}.</span>
          </div>
        ))}
      </div>
    </div>
  )
}

function Request({ r, read, forget }: { r: EvidenceRequest; read: Read; forget: () => void }) {
  const p = useMemo(() => progressOf(r, read.answers, read.map, read.findings, read.questions), [r, read])
  const waiting = p.asked.filter((h) => !p.answered.includes(h))
  const again = async () => {
    const { name, text: script } = rewriteScript(r)
    if ((await sha256Hex(script)) !== r.sha256) toast('info', 'this version of REMN writes the script differently: it is not the file first given')
    downloadBlob(name, new Blob([script], { type: 'text/plain' }))
  }
  return (
    <div className="panel">
      <div className="panel-h">
        {r.kind === 'windows' ? 'Windows hosts' : 'Microsoft 365'}, asked {fmtUtc(r.at).slice(0, 16)}
        <Badge sev={waiting.length ? 'medium' : 'ok'}>{waiting.length ? `${fmtNum(p.answered.length)} of ${fmtNum(p.asked.length)} back` : 'all back'}</Badge>
        <span className="spacer" />
        <button className="btn ghost xs" onClick={() => void again()}>
          script again
        </button>
        <button className="btn ghost xs" onClick={forget}>
          forget
        </button>
      </div>
      <div className="panel-b col" style={{ gap: 10 }}>
        {waiting.length > 0 && (
          <>
            <div>
              {r.kind === 'windows'
                ? `Run it from an elevated prompt on ${text.names({ names: waiting.slice(0, 6), total: waiting.length })}:`
                : 'Run it from any computer, with an account that may read the audit logs:'}
            </div>
            <div className="er-run">
              <code>{runLine(r.kind, r.id)}</code>
              <CopyButton text={runLine(r.kind, r.id)} label="copy" />
            </div>
            <div className="small dim" style={{ overflowWrap: 'anywhere' }}>
              Request {r.id} · SHA-256 of the script {r.sha256}
            </div>
            <span className="hint">One ZIP file {r.kind === 'windows' ? 'for each host: add them one by one, or all in one ZIP.' : 'comes back.'}</span>
          </>
        )}
        {p.answered.length > 0 && <Changes list={p.changes} findings={p.findings} />}
        {p.closed.length > 0 && (
          <div>
            <b>No longer open</b>
            {p.closed.map((q) => (
              <div key={q.id}>{q.ask}</div>
            ))}
          </div>
        )}
        {p.items.length > 0 && (
          <details open={p.items.length <= 12}>
            <summary style={{ cursor: 'pointer' }}>
              What came back, item by item ({fmtNum(p.items.length)}
              {p.silent.length ? `, ${fmtNum(p.silent.length)} with no answer` : ''})
            </summary>
            <div className="er-said" style={{ marginTop: 8 }}>
              {p.items.map(({ host, item }, n) => [
                <span key={`${n}h`}>{host ?? 'Microsoft 365'}</span>,
                <span key={`${n}o`}>
                  <Badge sev={SAYS[item.outcome].sev}>{SAYS[item.outcome].word}</Badge>
                </span>,
                <span key={`${n}s`}>
                  {sourceName(item.source)}
                  {item.oldest != null && item.outcome === 'empty' && <span className="dim">, oldest record {fmtUtc(item.oldest)}</span>}
                  {item.detail && <span className="dim">. {item.detail}</span>}
                </span>,
              ])}
            </div>
          </details>
        )}
      </div>
    </div>
  )
}

const RANK: Record<Standing, number> = { na: 0, none: 1, part: 2, cut: 3, full: 4 }
/** What the case can say now and could not when it asked. */
function Changes({ list, findings }: { list: Change[]; findings: number }) {
  const better = list.filter((c) => RANK[c.to] > RANK[c.from])
  const worse = list.filter((c) => RANK[c.to] < RANK[c.from])
  const line = (c: Change) => (
    <div key={`${c.host}|${c.aspect}`}>
      {c.host?.toUpperCase() ?? 'Microsoft 365'}, {aspectName(c.aspect)}: <span className="dim">{STANDS[c.from]}, now</span> <b>{STANDS[c.to]}</b>
    </div>
  )
  return (
    <div className="col" style={{ gap: 4 }}>
      <b>What it changed</b>
      {better.map(line)}
      {worse.map(line)}
      {!list.length && <div>No question of these hosts is better answered than before.</div>}
      {findings !== 0 && (
        <div>
          {fmtNum(Math.abs(findings))} {findings > 0 ? 'more' : 'fewer'} finding(s) of medium severity or higher in the case.
        </div>
      )}
    </div>
  )
}
