import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { AddToTimeline } from '../components/AddToTimeline'
import { IconRefresh } from '../components/Icons'
import { pressable } from '../components/pressable'
import { Badge, Dot, Empty, Spinner, Tabs } from '../components/ui'
import { buildWebServer, loadWebServer, rowIds, type TieConfidence, type WebAction, type WebFile, type WebFinding, type WebRequest, type WebServerResult } from '../data/webserver'
import { useStore } from '../state/store'
import { fmtNum, fmtTs } from '../util/format'

type Tab = 'actions' | 'files' | 'pages' | 'limits'

const TIE: Record<TieConfidence, { label: string; sev: string; title: string }> = {
  strong: { label: 'request known', sev: 'ok', title: 'The request holds what the host recorded' },
  medium: { label: 'likely request', sev: 'accent', title: 'One request in progress could have been the cause, or one was suspicious' },
  weak: { label: 'request not settled', sev: 'info', title: 'Several requests were in progress and the logs do not say which led to this' },
  none: { label: 'no request', sev: 'info', title: 'No logged request was in progress' },
}
const count = (n: number, one: string, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`

function Flags({ findings }: { findings: WebFinding[] }) {
  return (
    <>
      {findings.map((f) => (
        <div key={f.ruleId} className="row" style={{ gap: 6, marginTop: 4 }}>
          <Badge sev={f.severity}>{f.severity}</Badge>
          <span className="small">{f.title}</span>
        </div>
      ))}
    </>
  )
}

/**
 * What a web server's process did on its host, beside the requests of its log: for each action the
 * requests in progress and what ties one to it, the scripts written to the site and who asked for
 * them, the pages used the way a web shell is, and what these logs cannot show.
 */
export function WebServerView() {
  const kase = useStore((s) => s.currentCase)
  const setView = useStore((s) => s.setView)
  const setFocus = useStore((s) => s.setFocus)
  const setEventsFilter = useStore((s) => s.setEventsFilter)
  const setEntity = useStore((s) => s.setEntity)
  // a rule run ends: its findings change what the page says of a request
  const rulesVersion = useStore((s) => s.rulesVersion)
  const [res, setRes] = useState<WebServerResult | null>(null)
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const [tab, setTab] = useState<Tab>('actions')
  const [open, setOpen] = useState<string | null>(null)
  const [routine, setRoutine] = useState(false)

  const read = useCallback(
    async (again: boolean, alive: () => boolean = () => true) => {
      if (!kase?.id) return
      setBusy(true)
      setError('')
      try {
        const r = (again ? null : await loadWebServer(kase)) ?? (await buildWebServer(kase))
        if (!alive()) return
        setRes(r)
        setOpen((was) => (r.actions.some((a) => a.id === was) ? was : (r.actions.find((a) => !a.routine)?.id ?? null)))
        if (!r.actions.some((a) => !a.routine)) setTab(r.files.length ? 'files' : r.pages.length ? 'pages' : r.actions.length ? 'actions' : 'limits')
      } catch (e) {
        if (alive()) setError((e as Error).message)
      } finally {
        if (alive()) setBusy(false)
      }
    },
    [kase],
  )
  useEffect(() => {
    let alive = true
    void read(false, () => alive)
    return () => {
      alive = false
    }
  }, [read, rulesVersion])

  if (!kase) return null

  const openRows = (ids: number[]) => {
    if (!ids.length) return
    if (ids.length === 1) setFocus({ source: 'events', id: ids[0] })
    else setEventsFilter({ conditions: [{ field: 'id', op: 'in', value: ids.slice(0, 500) }], sort: { field: 'ts', dir: 'asc' } })
    setView('events')
  }
  const client = (ip: string | null) =>
    ip ? (
      <button className="btn ghost xs mono" onClick={() => setEntity({ kind: 'ip', value: ip })}>
        {ip}
      </button>
    ) : (
      '-'
    )

  const nothing = res && !res.stats.requests && !res.actions.length && !res.files.length
  const shown = res?.actions.filter((a) => routine || !a.routine) ?? []
  const hidden = (res?.actions.length ?? 0) - (res?.actions.filter((a) => !a.routine).length ?? 0)
  const action = shown.find((a) => a.id === open) ?? null

  return (
    <div className="view">
      <div className="view-header">
        <div className="desc">
          <h1>Web server</h1>
          <span className="sub">
            {res && !nothing
              ? `${count(res.stats.requests, 'request')}, ${count(res.stats.actions, 'action')} of the web server's process, ${fmtNum(res.stats.strong)} with the request known`
              : busy
                ? 'reading the web logs beside the host records'
                : ''}
          </span>
        </div>
        <button className="btn sm" style={{ marginLeft: 'auto' }} disabled={busy} onClick={() => void read(true)}>
          {busy ? <Spinner /> : <IconRefresh />} Read again
        </button>
      </div>
      {error && (
        <div className="empty" role="alert">
          <div className="big">The web logs could not be read against the host records</div>
          <div>{error}</div>
        </div>
      )}
      {nothing && !error && (
        <Empty
          title="No web server in this case"
          hint="Import the access logs of IIS, Apache, nginx or Tomcat, and the Sysmon or Security log of the same host. This page then ties what the web server's process did to the requests that were in progress."
        >
          <button className="btn sm primary" onClick={() => setView('evidence')}>
            Go to Evidence
          </button>
        </Empty>
      )}
      {res && !nothing && !error && (
        <>
          <Tabs<Tab>
            active={tab}
            onChange={setTab}
            tabs={[
              { id: 'actions', label: `What it did (${fmtNum(res.actions.length - hidden)})` },
              { id: 'files', label: `Scripts written (${fmtNum(res.files.length)})` },
              { id: 'pages', label: `Pages few asked for (${fmtNum(res.pages.length)})` },
              { id: 'limits', label: `What the logs cannot show (${fmtNum(res.limits.length)})` },
            ]}
          />
          {tab === 'actions' && (
            <div className="split" style={{ gridTemplateColumns: '360px 1fr', flex: 1, minHeight: 0 }}>
              <div className="left">
                {hidden > 0 && (
                  <label className="row small muted" style={{ padding: '8px 12px', gap: 8 }}>
                    <input type="checkbox" checked={routine} onChange={(e) => setRoutine(e.target.checked)} />
                    show {count(hidden, 'action')} a web server does in its own work
                  </label>
                )}
                {!shown.length && <Empty title="Nothing the web server's process did stands out" hint="What the logs cannot show says which records were missing." />}
                {shown.map((a) => (
                  <ActionRow key={a.id} action={a} active={a.id === open} onOpen={() => setOpen(a.id)} />
                ))}
              </div>
              <div className="right" style={{ overflow: 'auto' }}>
                {action ? <ActionPane action={action} client={client} openRows={openRows} /> : <Empty title="Pick an action" hint="Its candidate requests and what ties them to it open here." />}
              </div>
            </div>
          )}
          {tab === 'files' && <Files files={res.files} client={client} openRows={openRows} />}
          {tab === 'pages' && (
            <Listing none="No page was used the way a web shell is" hint="A page counts here when several signs meet: one or two addresses, no link to it, requests with a body, a folder for uploads.">
              {res.pages.map((p) => (
                <div key={`${p.host}${p.page}`} className="card" style={{ padding: 14 }}>
                  <div className="mono" style={{ color: 'var(--fg-1)', overflowWrap: 'anywhere' }}>
                    {p.page}
                  </div>
                  <div className="small muted">
                    {p.host || 'host not known'} · {count(p.hits, 'request')} · {fmtTs(p.first)} to {fmtTs(p.last)} · first from {p.sample?.[0] ?? '-'}
                  </div>
                  <ul className="small" style={{ margin: '6px 0' }}>
                    {p.reasons.map((r) => (
                      <li key={r}>{r}</li>
                    ))}
                  </ul>
                  <button
                    className="btn sm"
                    onClick={() => {
                      setEventsFilter({ conditions: [{ field: 'url', op: 'contains', value: p.page }], sort: { field: 'ts', dir: 'asc' } })
                      setView('events')
                    }}
                  >
                    Open its requests
                  </button>
                </div>
              ))}
            </Listing>
          )}
          {tab === 'limits' && (
            <Listing none="" hint="">
              {res.limits.map((l, i) => (
                <div key={i} className="card" style={{ padding: 14 }}>
                  {l.text}
                </div>
              ))}
            </Listing>
          )}
        </>
      )}
    </div>
  )
}

function Listing({ children, none, hint }: { children: ReactNode[]; none: string; hint: string }) {
  if (!children.length && none) return <Empty title={none} hint={hint} />
  return (
    <div className="col" style={{ gap: 10, padding: 16, overflow: 'auto', flex: 1, minHeight: 0 }}>
      {children}
    </div>
  )
}

function ActionRow({ action: a, active, onOpen }: { action: WebAction; active: boolean; onOpen: () => void }) {
  return (
    <div {...pressable} className={'story-row' + (active ? ' active' : '')} onClick={onOpen} aria-label={a.title}>
      <Dot sev={a.findings[0]?.severity ?? 'info'} />
      <div style={{ minWidth: 0 }}>
        <div className="ellipsis name">{a.title}</div>
        <div className="ellipsis small mono" style={{ color: 'var(--fg-2)' }} title={a.detail}>
          {a.detail}
        </div>
        <div className="small mono" style={{ color: 'var(--fg-3)' }}>
          {fmtTs(a.ts)} · {a.host || 'host not known'}
        </div>
      </div>
      <div className="meta">
        <Badge sev={TIE[a.confidence].sev} title={TIE[a.confidence].title}>
          {TIE[a.confidence].label}
        </Badge>
      </div>
    </div>
  )
}

function ActionPane({ action: a, client, openRows }: { action: WebAction; client: (ip: string | null) => ReactNode; openRows: (ids: number[]) => void }) {
  const top = a.requests[0]
  const all = rowIds([...a.refs, ...a.then.map((t) => t.ref), ...a.requests.filter((r) => r.confidence !== 'weak').map((r) => r.id)])
  const cause = top && a.confidence !== 'weak' ? ` (${TIE[a.confidence].label}: ${top.method ?? '?'} ${top.url} from ${top.client ?? 'an unknown address'})` : ''
  return (
    <div className="col" style={{ gap: 16, padding: 16 }}>
      <div className="section">
        <h2 style={{ margin: 0, fontSize: 16 }}>{a.title}</h2>
        <div className="mono small" style={{ overflowWrap: 'anywhere', margin: '6px 0' }}>
          {a.detail}
        </div>
        <div className="small muted">
          {fmtTs(a.ts)} · {a.host || 'host not known'}
          {a.user ? ` · as ${a.user}` : ''}
          {a.pool ? ` · application pool ${a.pool}` : ''}
          {a.refs.length > 1 ? ` · ${count(a.refs.length, 'record')}` : ''}
        </div>
        {a.routine && <div className="small">{a.routine}.</div>}
        <Flags findings={a.findings} />
        <div className="row" style={{ gap: 6, marginTop: 8 }}>
          <button className="btn sm" onClick={() => openRows(all)}>
            Open the records
          </button>
          <AddToTimeline key={a.id} ts={a.ts} text={`${a.host}: ${a.title}: ${a.detail.slice(0, 300)}${cause}`} link={{ source: 'events', id: rowIds(a.refs)[0] }} severity={a.findings[0]?.severity} />
        </div>
      </div>
      <div className="section">
        <h3>Which request led to it</h3>
        <p style={{ overflowWrap: 'anywhere' }}>{a.verdict}</p>
        {a.requests.map((r) => (
          <Candidate key={r.id} request={r} at={a.ts} client={client} openRows={openRows} />
        ))}
        {(a.inProgress ?? 0) > a.requests.length && <div className="small muted">{count(a.inProgress! - a.requests.length, 'more request')} in progress, less suspicious, not listed.</div>}
      </div>
      {a.then.length > 0 && (
        <div className="section">
          <h3>What followed from it</h3>
          {a.then.map((t) => (
            <div key={t.ref} {...pressable} className="click" style={{ padding: '6px 0', borderBottom: '1px solid var(--line)' }} onClick={() => openRows(rowIds([t.ref]))}>
              <div>
                <span className="mono small muted">{fmtTs(t.ts)}</span> {t.title}
              </div>
              <div className="mono small" style={{ overflowWrap: 'anywhere' }}>
                {t.detail}
              </div>
              <Flags findings={t.findings} />
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function Candidate({ request: r, at, client, openRows }: { request: WebRequest; at: number; client: (ip: string | null) => ReactNode; openRows: (ids: number[]) => void }) {
  const gap = Math.round((r.ts - at) / 1000)
  return (
    <div className="card" style={{ padding: 12, marginTop: 8 }} data-testid="candidate">
      <div className="row" style={{ gap: 8 }}>
        <Badge sev={TIE[r.confidence].sev}>{r.confidence}</Badge>
        <span className="mono small" style={{ overflowWrap: 'anywhere', flex: 1, minWidth: 0 }}>
          {r.method} {r.decodedUrl || r.url}
        </span>
        <span className="mono small">{r.status}</span>
      </div>
      <div className="small muted row wrap" style={{ gap: 6 }}>
        logged {fmtTs(r.ts)} ({gap === 0 ? 'the same second' : `${Math.abs(gap)} s ${gap > 0 ? 'after' : 'before'}`}){r.durationKnown && <>, took {fmtNum(Math.max(0, r.end - r.start - 999))} ms</>},
        from {client(r.client)}
        {r.forwardedFor && <>passed on for {r.forwardedFor}</>}
      </div>
      <ul className="small" style={{ margin: '6px 0' }}>
        {r.why.map((w) => (
          <li key={w} style={{ overflowWrap: 'anywhere' }}>
            {w}
          </li>
        ))}
      </ul>
      <button className="btn ghost xs" onClick={() => openRows(rowIds([r.id]))}>
        Open the request
      </button>
    </div>
  )
}

function Files({ files, client, openRows }: { files: WebFile[]; client: (ip: string | null) => ReactNode; openRows: (ids: number[]) => void }) {
  return (
    <Listing
      none="No script was seen being written to a site"
      hint="Sysmon 11, object access auditing (4663), the $MFT or the USN journal would show one. Without any of them, this says nothing about whether one was written."
    >
      {files.map((f) => (
        <div key={`${f.host}${f.path}`} className="card" style={{ padding: 14 }}>
          <div className="mono" style={{ color: 'var(--fg-1)', overflowWrap: 'anywhere' }}>
            {f.path}
          </div>
          <div className="small muted">
            {fmtTs(f.ts)} · {f.host || 'host not known'} · {f.how}
          </div>
          <Flags findings={f.findings} />
          <p className="small" style={{ margin: '6px 0' }}>
            {f.asked
              ? `Asked for ${count(f.asked, 'time')} since, ${fmtNum(f.answered)} answered, from ${fmtTs(f.first!)} to ${fmtTs(f.last!)}${f.tie === 'name' ? '. The address matches the name of the file, not its folder, so it may be another file of that name' : ''}.`
              : 'No logged request asked for it since.'}
            {f.missingBefore ? ` Before it was written, ${count(f.missingBefore, 'request')} for it had answered 404.` : ''}
          </p>
          <div className="row wrap" style={{ gap: 6 }}>
            {f.clients.slice(0, 8).map((c) => (
              <span key={c}>{client(c)}</span>
            ))}
          </div>
          <div className="row" style={{ gap: 6, marginTop: 8 }}>
            <button className="btn sm" onClick={() => openRows(rowIds([...f.refs, ...f.requestRefs]))}>
              Open the records
            </button>
            <AddToTimeline ts={f.ts} text={`${f.host}: ${f.path} written (${f.how})`} link={{ source: 'events', id: rowIds(f.refs)[0] }} severity={f.findings[0]?.severity} />
          </div>
        </div>
      ))}
    </Listing>
  )
}
