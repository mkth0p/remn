import { useCallback, useEffect, useMemo, useState } from 'react'
import { pseudonymsOn, shieldFor, type Shield, type TurnRecord } from '../ai/gateway'
import type { MappingEntry } from '../data/anonymize/pseudonyms'
import { getDb } from '../db/schema'
import { toast, useStore } from '../state/store'
import { fmtNum, fmtTs } from '../util/format'

type AiConfig = ReturnType<typeof useStore.getState>['aiConfig']

/** What each kind of pseudonym stands for, as the page names it. */
const KIND: Record<string, string> = {
  user: 'account',
  host: 'computer',
  label: 'organisation name',
  person: 'person',
  term: 'listed word',
  form: 'listed word, joined',
  lookalike: 'imitates the organisation',
  id: 'identifier',
  guid: 'identifier',
  ip: 'address',
  sid: 'SID',
  mac: 'MAC address',
  phone: 'telephone',
  iban: 'IBAN',
}
/** the kinds that are words: one can be left in clear from now on */
const WORDS = new Set(['user', 'host', 'label', 'person', 'id', 'lookalike'])
const ROWS = 400
const lines = (s: string) => s.split(/\r?\n/)

/** What the page reads of a case's shield, copied so that a render shows one state of it. */
interface Snapshot {
  entries: MappingEntry[]
  domains: string[]
  lookalikes: [string, string][]
  known: Record<string, number>
  terms: string[]
  keep: string[]
  log: TurnRecord[]
  lastSent: Shield['lastSent']
}

function snapshot(s: Shield): Snapshot {
  const known: Record<string, number> = {}
  for (const t of s.a.words.values()) known[t] = (known[t] ?? 0) + 1
  return {
    entries: [...s.p.used.values()],
    domains: [...s.a.internalDomains].sort(),
    lookalikes: [...s.a.lookalikes].sort(),
    known,
    terms: s.terms,
    keep: s.keep,
    log: [...s.log].reverse(),
    lastSent: s.lastSent,
  }
}

/**
 * Anonymization: what is chosen for what goes to a model, what the case's names became, how the
 * last turns went (what the second reading caught, what was left in clear, what an
 * answer wrote that no map knows), and the two lists that correct it: the words that must never
 * leave, and the words that are no names and stay in clear. All of it is this case's, kept in this
 * browser with the case and left out of its bundles.
 */
export function AnonymizationView() {
  const kase = useStore((s) => s.currentCase)
  const aiCfg = useStore((s) => s.aiConfig)
  const setAiConfig = useStore((s) => s.setAiConfig)
  const turnAt = useStore((s) => s.aiShield?.at)
  const [snap, setSnap] = useState<Snapshot | null>(null)
  const [error, setError] = useState('')
  const on = pseudonymsOn(aiCfg)

  const reload = useCallback(async () => {
    if (!kase) return
    try {
      setSnap(snapshot(await shieldFor(kase)))
      setError('')
    } catch (e) {
      setError((e as Error).message)
    }
  }, [kase])
  useEffect(() => {
    void reload()
  }, [reload, turnAt, aiCfg.pseudonymExternal, aiCfg.pseudonymStrict])

  const saveAi = async (patch: Partial<AiConfig>) => {
    setAiConfig(patch)
    const db = getDb()
    if (patch.pseudonyms !== undefined) await db.kv.put({ key: 'aiPseudonyms', value: patch.pseudonyms })
    if (patch.pseudonymExternal !== undefined) await db.kv.put({ key: 'aiPseudonymExternal', value: patch.pseudonymExternal })
    if (patch.pseudonymStrict !== undefined) await db.kv.put({ key: 'aiPseudonymStrict', value: patch.pseudonymStrict })
  }
  const setTerms = async (terms: string[]) => {
    if (!kase) return
    const shield = await shieldFor(kase)
    await shield.setTerms(terms)
    await reload()
    toast('ok', `${shield.terms.length} word(s) will never leave this case in clear`)
  }
  const setKeep = async (words: string[]) => {
    if (!kase) return
    const shield = await shieldFor(kase)
    await shield.setKeep(words)
    await reload()
    toast('ok', `${shield.keep.length} word(s) stay in clear`)
  }

  if (!kase) return null
  const last = snap?.log[0]
  return (
    <div className="view">
      <div className="view-header">
        <h1>Anonymization</h1>
        <span className="sub">
          {on ? 'on' : 'off'} for the model chosen in Settings
          {snap ? ` · ${fmtNum(snap.entries.length)} name(s) replaced so far in this case` : ''}
          {last ? ` · last turn ${fmtTs(last.at)}` : ''}
        </span>
      </div>
      <div className="view-body col" style={{ gap: 14, maxWidth: 1200 }}>
        {error && <div className="hint">The case's pseudonyms could not be read: {error}</div>}
        <Choices aiCfg={aiCfg} saveAi={saveAi} />
        {snap && (
          <>
            <Lists key={`${snap.terms.join('\n')}|${snap.keep.join('\n')}`} snap={snap} setTerms={setTerms} setKeep={setKeep} />
            <Known snap={snap} />
            <Turns snap={snap} never={(w) => setTerms([...snap.terms, w])} />
            <Replaced snap={snap} keep={(w) => setKeep([...snap.keep, w])} />
            <LastSent snap={snap} />
            <TryText never={(w) => setTerms([...snap.terms, w])} listed={snap.terms} />
          </>
        )}
      </div>
    </div>
  )
}

function Choices({ aiCfg, saveAi }: { aiCfg: AiConfig; saveAi: (patch: Partial<AiConfig>) => Promise<void> }) {
  const mode = aiCfg.pseudonyms ?? 'auto'
  return (
    <div className="panel">
      <div className="panel-h">What goes to a model</div>
      <div className="panel-b col" style={{ gap: 8 }}>
        <div className="row" style={{ gap: 14, flexWrap: 'wrap' }}>
          {(
            [
              ['auto', 'pseudonyms when the model is outside the organisation (Claude Code)'],
              ['on', 'always'],
              ['off', 'never'],
            ] as const
          ).map(([value, text]) => (
            <label className="checkbox small" key={value}>
              <input type="radio" name="anonymization-mode" checked={mode === value} onChange={() => void saveAi({ pseudonyms: value })} /> <span>{text}</span>
            </label>
          ))}
        </div>
        <label className="row small" style={{ gap: 6 }}>
          <input type="checkbox" checked={!!aiCfg.pseudonymExternal} onChange={(e) => void saveAi({ pseudonymExternal: e.target.checked })} />
          also replace internet addresses and outside domains (the model then cannot recognise a known service or a known bad address)
        </label>
        <label className="row small" style={{ gap: 6 }}>
          <input type="checkbox" checked={!!aiCfg.pseudonymStrict} onChange={(e) => void saveAi({ pseudonymStrict: e.target.checked })} />
          replace the organisation's names inside any longer word too (a name that is also a common word then breaks the words it is part of)
        </label>
        <div className="hint">
          Accounts, computers, the organisation's domains and every name made from them, people, private addresses, SIDs, tenant and object ids, telephone numbers and IBANs are replaced in the
          question, the tool results, the case settings and the agent's memory; the answer is read back in real names, and so is every text the report prints. What names share is kept: one person
          shows one token in an account, a mailbox and a display name; one company in its domains, its tenant and its NetBIOS name. The key and the map stay in this browser, with the case, and are
          left out of case bundles. The anonymized case bundle has its own choices, on the Report page.
        </div>
      </div>
    </div>
  )
}

/** The two lists that correct the replacement: what must never leave, and what is no name. */
function Lists({ snap, setTerms, setKeep }: { snap: Snapshot; setTerms: (t: string[]) => Promise<void>; setKeep: (t: string[]) => Promise<void> }) {
  const [terms, setT] = useState(snap.terms.join('\n'))
  const [keep, setK] = useState(snap.keep.join('\n'))
  return (
    <div className="panel">
      <div className="panel-h">Corrections for this case</div>
      <div className="panel-b grid-2">
        <label className="col small" style={{ gap: 4 }}>
          <span>
            <b>Never leave</b>, one per line: the client's name as people write it, its domains, projects, sites, people no field names
          </span>
          <textarea className="input small" rows={5} value={terms} onChange={(e) => setT(e.target.value)} aria-label="words that never leave" />
          {terms !== snap.terms.join('\n') && (
            <button className="btn xs" style={{ alignSelf: 'flex-start' }} onClick={() => void setTerms(lines(terms))}>
              save the list
            </button>
          )}
        </label>
        <label className="col small" style={{ gap: 4 }}>
          <span>
            <b>Not names</b>, one per line: words the case took for a name and that stay in clear (a town, a product, a common word a domain is made of)
          </span>
          <textarea className="input small" rows={5} value={keep} onChange={(e) => setK(e.target.value)} aria-label="words that stay in clear" />
          {keep !== snap.keep.join('\n') && (
            <button className="btn xs" style={{ alignSelf: 'flex-start' }} onClick={() => void setKeep(lines(keep))}>
              save the list
            </button>
          )}
        </label>
      </div>
    </div>
  )
}

function Known({ snap }: { snap: Snapshot }) {
  const count = (t: string) => fmtNum(snap.known[t] ?? 0)
  return (
    <div className="panel">
      <div className="panel-h">What the case tells</div>
      <div className="panel-b col small" style={{ gap: 6 }}>
        <div>
          {count('user')} account name(s), {count('host')} computer(s), {count('label')} name(s) of the organisation, {count('person')} name(s) of people and {fmtNum(snap.terms.length)} listed
          word(s), read from the case settings, the identity fields of the evidence and every text sent so far.
        </div>
        <div>
          <b>The organisation's domains</b>{' '}
          {snap.domains.length ? (
            <span className="mono">{snap.domains.join('  ')}</span>
          ) : (
            <span className="dim">
              none known: without one, the organisation's accounts and computers cannot be told from anyone else's. Import the evidence, set the internal domains in Settings, or list the client's name
              and domains above.
            </span>
          )}
        </div>
        {snap.lookalikes.length > 0 && (
          <div>
            <b>Names that imitate it</b>{' '}
            <span className="mono">
              {snap.lookalikes
                .slice(0, 40)
                .map(([w, target]) => `${w} (${target})`)
                .join('  ')}
            </span>
            {snap.lookalikes.length > 40 ? ` and ${snap.lookalikes.length - 40} more` : ''}
          </div>
        )}
      </div>
    </div>
  )
}

/** The last turns in figures, and what in them asks for a correction. */
function Turns({ snap, never }: { snap: Snapshot; never: (word: string) => Promise<void> }) {
  if (!snap.log.length)
    return (
      <div className="panel">
        <div className="panel-h">How the last turns went</div>
        <div className="panel-b small dim">Nothing was sent to a model with pseudonyms in this case yet.</div>
      </div>
    )
  const listed = new Set(snap.terms.map((t) => t.toLowerCase()))
  return (
    <div className="panel">
      <div className="panel-h">How the last turns went</div>
      <div className="panel-b col" style={{ gap: 6 }}>
        <div className="hint">
          Each turn is read a second time before it leaves: a name found then is replaced, and the turn is not sent if it cannot be. "Left in clear" is a short name of the organisation met inside
          another word, or a person's name that is also an ordinary word, written in lower case ("will", "mark"); "never leave" lists the word. "Not read back" is what an answer wrote as a pseudonym
          that this case never made: the model made it up or cut it short, and it stays as written.
        </div>
        <table className="table compact">
          <thead>
            <tr>
              <th>sent</th>
              <th>messages</th>
              <th>characters</th>
              <th>names so far</th>
              <th>found by the second reading</th>
              <th>left in clear</th>
              <th>not read back</th>
            </tr>
          </thead>
          <tbody>
            {snap.log.map((t, i) => (
              <tr key={`${t.at}-${i}`}>
                <td>{fmtTs(t.at)}</td>
                <td>{fmtNum(t.messages)}</td>
                <td>{fmtNum(t.chars)}</td>
                <td>{fmtNum(t.names)}</td>
                <td>{t.caught ? fmtNum(t.caught) : <span className="dim">none</span>}</td>
                <td>
                  {t.inside.length ? (
                    t.inside.map(([w, n]) => (
                      <span key={w} className="mono" style={{ marginRight: 10, whiteSpace: 'nowrap' }}>
                        {w} ×{n}{' '}
                        {!listed.has(w) && (
                          <button className="btn xs" onClick={() => void never(w)} title={`list "${w}" among the words that never leave`}>
                            never leave
                          </button>
                        )}
                      </span>
                    ))
                  ) : (
                    <span className="dim">none</span>
                  )}
                </td>
                <td className="mono">{t.unread.length ? t.unread.join('  ') : <span className="dim">none</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** Every name replaced so far and what it became. */
function Replaced({ snap, keep }: { snap: Snapshot; keep: (word: string) => Promise<void> }) {
  const [q, setQ] = useState('')
  const [kind, setKind] = useState('')
  const kinds = useMemo(() => [...new Set(snap.entries.map((e) => e.type))].sort(), [snap.entries])
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return snap.entries.filter((e) => (!kind || e.type === kind) && (!needle || e.original.toLowerCase().includes(needle) || e.pseudonym.toLowerCase().includes(needle)))
  }, [snap.entries, q, kind])
  return (
    <div className="panel">
      <div className="panel-h">What was replaced</div>
      <div className="panel-b col" style={{ gap: 6 }}>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          <input className="input small" style={{ maxWidth: 320 }} placeholder="a name or a pseudonym" value={q} onChange={(e) => setQ(e.target.value)} aria-label="filter the names replaced" />
          <select className="input small" style={{ maxWidth: 220 }} value={kind} onChange={(e) => setKind(e.target.value)} aria-label="kind of name">
            <option value="">every kind</option>
            {kinds.map((k) => (
              <option key={k} value={k}>
                {KIND[k] ?? k}
              </option>
            ))}
          </select>
          <span className="small dim">
            {fmtNum(rows.length)} of {fmtNum(snap.entries.length)}
            {rows.length > ROWS ? `, the first ${ROWS} shown` : ''}
          </span>
        </div>
        {snap.entries.length === 0 ? (
          <div className="small dim">Nothing yet: a name is listed here once it was replaced in a text.</div>
        ) : (
          <table className="table compact">
            <thead>
              <tr>
                <th>kind</th>
                <th>in the case</th>
                <th>as the model reads it</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, ROWS).map((e) => (
                <tr key={`${e.type}\u0000${e.original}`}>
                  <td>{KIND[e.type] ?? e.type}</td>
                  <td className="mono">{e.original}</td>
                  <td className="mono">{e.pseudonym}</td>
                  <td>
                    {WORDS.has(e.type) && (
                      <button className="btn xs" onClick={() => void keep(e.original)} title="this word is no name: leave it in clear from now on">
                        not a name
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

/** The last turn as it left, beside what it was: kept in memory only, gone when the page is closed. */
function LastSent({ snap }: { snap: Snapshot }) {
  if (!snap.lastSent.length) return null
  return (
    <div className="panel">
      <div className="panel-h">The last turn as it left</div>
      <div className="panel-b col" style={{ gap: 6 }}>
        <div className="hint">Each message of the last turn, as the case holds it and as the model received it. Kept in memory only: it is gone when this page is closed or reloaded.</div>
        {snap.lastSent.map((m, i) => (
          <details key={i}>
            <summary className="small">
              {m.role} · {fmtNum(m.sent.length)} characters{m.real === m.sent ? ' · nothing replaced' : ''}
            </summary>
            <div className="grid-2" style={{ marginTop: 4 }}>
              <textarea className="input small mono" rows={8} readOnly value={m.real} aria-label={`message ${i + 1} in the case`} />
              <textarea className="input small mono" rows={8} readOnly value={m.sent} aria-label={`message ${i + 1} as sent`} />
            </div>
          </details>
        ))}
      </div>
    </div>
  )
}

/** The same translation by hand: a text for an assistant REMN does not connect to, and its answer read back. */
function TryText({ never, listed }: { never: (word: string) => Promise<void>; listed: string[] }) {
  const kase = useStore((s) => s.currentCase)
  const [plain, setPlain] = useState('')
  const [masked, setMasked] = useState('')
  const [answer, setAnswer] = useState('')
  const [read, setRead] = useState('')
  const [bare, setBare] = useState(false)
  const [inside, setInside] = useState<[string, number][]>([])
  const mask = async () => {
    try {
      const shield = await shieldFor(kase)
      shield.learn(plain)
      shield.a.finish()
      const [out] = shield.verify([{ text: shield.out(plain) }])
      setMasked(out)
      setBare(shield.a.internalDomains.size === 0)
      setInside(shield.stats.inside)
      await shield.save()
      useStore.getState().setAiShield(shield.stats)
    } catch (e) {
      toast('err', (e as Error).message, 0)
    }
  }
  const unmask = async () => setRead((await shieldFor(kase)).back().text(answer))
  return (
    <div className="panel">
      <div className="panel-h">Try a text, or prepare one for an assistant outside REMN</div>
      <div className="panel-b col" style={{ gap: 6 }}>
        <div className="hint">
          Paste a text to see what would leave, with this case's key. To use an assistant REMN does not connect to, take the rewritten text there, then paste its answer to read it in real names.
          Nothing is sent from here.
        </div>
        <textarea className="input small mono" rows={4} placeholder="text with real names" value={plain} onChange={(e) => setPlain(e.target.value)} />
        <button className="btn xs" style={{ alignSelf: 'flex-start' }} disabled={!plain.trim()} onClick={() => void mask()}>
          rewrite with pseudonyms
        </button>
        {masked && <textarea className="input small mono" rows={4} readOnly value={masked} aria-label="text with pseudonyms" />}
        {masked &&
          inside
            .filter(([w]) => !listed.some((t) => t.toLowerCase() === w))
            .map(([w, n]) => (
              <div key={w} className="small">
                <span className="mono">{w}</span> (×{n}) was left in clear: it is an ordinary word that is also a name here, or a longer word with a name in it.{' '}
                <button className="btn xs" onClick={() => void never(w).then(mask)} title={`list "${w}" among the words that never leave, and rewrite`}>
                  never leave
                </button>
              </div>
            ))}
        {masked && bare && (
          <div className="hint" role="alert">
            Neither this case nor the list above names a domain of the organisation, so its accounts and computers cannot be told from anyone else's: only what a shape gives away was replaced. Import
            the evidence, or list the client's name and its domains above, then rewrite again.
          </div>
        )}
        <textarea className="input small mono" rows={4} placeholder="the assistant's answer, with pseudonyms" value={answer} onChange={(e) => setAnswer(e.target.value)} />
        <button className="btn xs" style={{ alignSelf: 'flex-start' }} disabled={!answer.trim()} onClick={() => void unmask()}>
          read back in real names
        </button>
        {read && <textarea className="input small mono" rows={4} readOnly value={read} aria-label="answer in real names" />}
      </div>
    </div>
  )
}
