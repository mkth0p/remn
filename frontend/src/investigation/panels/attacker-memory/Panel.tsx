import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { confirmAction } from '../../../components/confirm'
import { Badge, CopyButton, Empty, Spinner } from '../../../components/ui'
import { compare, saveLast, type Comparison, type Hit, type Match, type Strength } from '../../../data/attackerMemory/compare'
import { forget, forgetTrait, loadMemory, loadRecord, loadShared, remember, setKeep, setLink, setShared, traitKey, type Link, type Remembered } from '../../../data/attackerMemory/store'
import { readTraits, type Candidate, type Reading } from '../../../data/attackerMemory/traits'
import { KIND_LABEL, shareable } from '../../../data/attackerMemory/words'
import { getDb } from '../../../db/schema'
import { toast } from '../../../state/store'
import { fmtNum } from '../../../util/format'
import type { Paint, PanelProps } from '../../contract'
import { Guide } from '../../Guide'
import { usePaint } from '../../paint'
import { loadPanelState, savePanelState } from '../../panelState'
import './panel.css'
import { subjectKey, type Kept } from './status'

const STRENGTH: Record<Strength, { label: string; sev: string }> = {
  strong: { label: 'strong link', sev: 'high' },
  possible: { label: 'possible link', sev: 'medium' },
  weak: { label: 'weak', sev: 'info' },
}
const day = (ms: number | null) => (ms == null ? 'no date' : new Date(ms).toISOString().slice(0, 10))
const period = (p: { first: number | null; last: number | null }) => (p.first == null || day(p.first) === day(p.last) ? day(p.first) : `${day(p.first)} to ${day(p.last)}`)
const plural = (n: number, one: string, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`
const PROPOSED_SHOWN = 200
const TICKED = { tone: 'mark', label: 'left a trace ticked below' } as const
const isTechnique = (t: { kind: string }) => t.kind === 'technique'

/**
 * Earlier cases of this browser that show the same infrastructure or methods, and what of this case
 * is remembered for later ones (docs/attacker-memory.md). An earlier case's name appears here only:
 * the text offered for a report says nothing of it.
 */
export default function Panel(props: PanelProps) {
  const { kase, story, stories, openRecord, paint, goOn, did } = props
  const caseId = kase.id!
  const [reading, setReading] = useState<Reading | null>(null)
  const [found, setFound] = useState<Comparison | null>(null)
  const [mine, setMine] = useState<Remembered | null>(null)
  const [memory, setMemory] = useState<Remembered[]>([])
  const [shared, setSharedSet] = useState<Set<string>>(new Set())
  const [names, setNames] = useState<Map<number, string>>(new Map())
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [keep, setKeepChoice] = useState(false)
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const alive = useRef(true)
  // the subject as it is now: its rows are read once per opening, and again when asked
  const subject = useRef(props)
  useEffect(() => {
    subject.current = props
  })

  const again = useCallback(
    async (known: Reading | null) => {
      const s = subject.current
      setBusy(true)
      setError('')
      try {
        const kept = await loadPanelState<Kept>('attacker-memory', s)
        const record = kept ? await loadRecord(kept.value.record) : null
        const read = known ?? (await readTraits(kase, s.story, s.stories))
        const c = await compare(kase, read, record?.id ?? null)
        await saveLast(caseId, subjectKey(s), c)
        const all = await loadMemory()
        const said = await loadShared()
        const cases = new Map((await getDb().cases.toArray()).map((k) => [k.id!, k.name]))
        if (!alive.current) return
        setFound(c)
        setMine(record)
        setMemory(all)
        setSharedSet(said)
        setNames(cases)
        if (!known) {
          setReading(read)
          const before = new Set(record?.traits.map(traitKey))
          setPicked(new Set(read.traits.filter((t) => (record ? before.has(traitKey(t)) : t.chosen)).map(traitKey)))
          if (record) setKeepChoice(record.keep)
        }
        s.changed()
      } catch (e) {
        if (alive.current) setError((e as Error).message)
      } finally {
        if (alive.current) setBusy(false)
      }
    },
    [kase, caseId],
  )
  useEffect(() => {
    alive.current = true
    void again(null)
    return () => {
      alive.current = false
    }
  }, [again])

  const painted = useMemo<Paint | null>(() => {
    if (!reading || !story) return null
    const refs = reading.traits.filter((t) => !isTechnique(t) && picked.has(traitKey(t))).flatMap((t) => t.refs)
    return refs.length ? { legend: [TICKED], marks: new Map(refs.map((r) => [r, TICKED])) } : null
  }, [reading, picked, story])
  usePaint(paint, painted)

  const save = async () => {
    if (!reading) return
    const chosen = reading.traits.filter((t) => picked.has(traitKey(t)))
    const traces = chosen.filter((t) => !isTechnique(t)).length
    const was = mine
    const record = await remember(caseId, chosen, keep, was?.id)
    await savePanelState<Kept>('attacker-memory', subject.current, { record: record.id })
    did?.(`${plural(traces, 'trace')} remembered`, async () => {
      if (was) await remember(caseId, was.traits, was.keep, was.id)
      else {
        await forget(record.id)
        await savePanelState('attacker-memory', subject.current, null)
      }
    })
    toast('ok', `${plural(traces, 'trace')} remembered for later cases`)
    await again(reading)
  }
  const drop = async (r: Remembered) => {
    if (!(await confirmAction('Later cases will no longer be compared with it. The case itself is not touched.', { title: 'Forget this attacker', action: 'Forget', danger: true }))) return
    await forget(r.id)
    if (r.id === mine?.id) await savePanelState('attacker-memory', subject.current, null)
    await again(reading)
  }
  const edit = async (work: Promise<unknown>) => {
    await work
    await again(reading)
  }
  const say = async (m: Match, link: Link | null) => {
    const was = m.link
    await edit(setLink(m.record.id, caseId, link))
    did?.(link ? `Marked ${link === 'same' ? 'the same attacker' : 'another attacker'}` : 'The link was taken off', () => setLink(m.record.id, caseId, was ?? null))
  }

  if (error)
    return (
      <div className="view-body">
        <Empty title="The comparison did not finish" hint={error}>
          <button className="btn" onClick={() => void again(null)}>
            Try again
          </button>
        </Empty>
      </div>
    )
  if (!reading || !found)
    return (
      <div className="view-body row">
        <Spinner /> reading what this case shows of its attacker
      </div>
    )
  const links = found.matches.filter((m) => m.strength !== 'weak' && m.link !== 'different')
  const rest = found.matches.filter((m) => !links.includes(m))
  // one at a time: the guide asks about the first link nobody judged
  const asked = links.find((m) => !m.link)
  const traces = reading.traits.filter((t) => picked.has(traitKey(t)) && !isTechnique(t)).length
  const same = !!mine && keep === mine.keep && mine.traits.length === picked.size && mine.traits.every((t) => picked.has(traitKey(t)))
  const compared = [
    found.compared ? `Compared with ${plural(found.compared, 'earlier case')}` : 'No earlier case to compare with yet',
    `${fmtNum(reading.rows)} records read for traces of the attacker`,
  ]
  const label = (r: Remembered) => (r.caseId != null ? (names.get(r.caseId) ?? r.ref) : `${r.ref}, case deleted`)
  return (
    <div className="view-body am-panel">
      <div className="row wrap">
        <div className="am-grow">
          {found.compared ? (
            <>
              Compared with {plural(found.compared, 'earlier case')}:{' '}
              <b>{links.length ? `${plural(links.length, 'shows', 'show')} the same infrastructure or methods` : 'none shows the same infrastructure or methods'}</b>
            </>
          ) : (
            'No earlier case is remembered on this browser yet.'
          )}
        </div>
        {busy && <Spinner />}
        <button className="btn link" disabled={busy} onClick={() => void again(null)}>
          Compare again
        </button>
      </div>
      {(!found.assessed || !reading.assessed) && <div className="am-warn">The server did not answer, so addresses and domains were not weighed. None of them counts in this comparison.</div>}

      {links.map((m) => (
        <MatchCard key={m.record.id} m={m} name={label(m.record)} openRecord={openRecord} onLink={m === asked ? null : (l) => void say(m, l)} onShared={(h) => void edit(setShared(h, true))} />
      ))}
      {rest.length > 0 && (
        <details className="am-fold">
          <summary>{plural(rest.length, 'other case')} with little in common, or set apart by you</summary>
          {rest.map((m) => (
            <MatchCard key={m.record.id} m={m} name={label(m.record)} openRecord={openRecord} onLink={(l) => void say(m, l)} onShared={(h) => void edit(setShared(h, true))} />
          ))}
        </details>
      )}

      <RememberBox reading={reading} picked={picked} setPicked={setPicked} mine={mine} keep={keep} setKeep={setKeepChoice} whole={!story} stories={stories.length} openRecord={openRecord} />

      {memory.length > 0 && (
        <details className="am-fold">
          <summary>What is remembered: {plural(memory.length, 'attacker')}</summary>
          {memory.map((r) => (
            <div className="panel" key={r.id}>
              <div className="panel-h">
                <span className="am-grow">
                  {label(r)} {r.id === mine?.id && <Badge>this one</Badge>}{' '}
                  <span className="muted">
                    {plural(r.traits.filter((t) => !isTechnique(t)).length, 'trace')}, {day(r.savedAt)}
                  </span>
                </span>
                {r.caseId != null && (
                  <label className="row small">
                    <input type="checkbox" checked={r.keep} onChange={(e) => void edit(setKeep(r.id, e.target.checked))} /> keep if the case is deleted
                  </label>
                )}
                <button className="btn sm danger" onClick={() => void drop(r)}>
                  Forget
                </button>
              </div>
              <div className="am-scroll">
                <table className="table">
                  <tbody>
                    {r.traits
                      .filter((t) => !isTechnique(t))
                      .map((t) => (
                        <tr key={traitKey(t)}>
                          <td className="sans muted">{KIND_LABEL[t.kind]}</td>
                          <td className="mono am-value">{t.value}</td>
                          <td className="sans muted">{period(t)}</td>
                          <td className="am-acts">
                            {t.kind !== 'access' && (
                              <button className="btn ghost xs" onClick={() => void edit(setShared(t, !shared.has(traitKey(t))))}>
                                {shared.has(traitKey(t)) ? 'count it again' : 'shared by strangers'}
                              </button>
                            )}
                            <button className="btn ghost xs" aria-label={`forget ${t.value}`} onClick={() => void edit(forgetTrait(r.id, t))}>
                              forget
                            </button>
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </details>
      )}
      {asked ? (
        <Guide
          tag="To decide"
          head={`Is it the attacker of ${label(asked.record)}?`}
          why={sentence(asked.basis)}
          acts={[
            { name: 'Same attacker', disabled: busy, run: () => void say(asked, 'same') },
            { name: 'Another attacker', disabled: busy, run: () => void say(asked, 'different') },
            ...(goOn ? [{ ...goOn, main: false, name: 'Later' }] : []),
          ]}
          did={compared}
        />
      ) : (
        <Guide
          tag={same ? 'Remembered' : 'Next'}
          head={same ? 'This attacker will be recognised' : traces ? `Keep ${plural(traces, 'trace')} for later cases` : 'Nothing to keep yet'}
          why={
            same
              ? 'A later case that shows one of these traces will say so here.'
              : traces
                ? 'The next case with the same address, domain or habit is then recognised on import. Only the ticked traces are kept, on this browser, without a name.'
                : 'Confirm the story or escalate a finding, and its traces are offered here.'
          }
          acts={[
            ...(same || (!traces && !mine)
              ? []
              : [{ name: mine ? `Update: keep ${plural(traces, 'trace')}` : `Remember ${plural(traces, 'trace')}`, main: true, disabled: busy || !traces, run: () => void save() }]),
            ...(goOn ? [{ ...goOn, main: same || !traces }] : []),
          ]}
          did={compared}
        />
      )}
    </div>
  )
}

function MatchCard({ m, name, openRecord, onLink, onShared }: { m: Match; name: string; openRecord: PanelProps['openRecord']; onLink: ((l: Link | null) => void) | null; onShared: (h: Hit) => void }) {
  const counted = m.hits.filter((h) => h.counts === 'own' || h.counts === 'limited')
  const others = m.hits.filter((h) => !counted.includes(h))
  return (
    <section className="panel" aria-label={`Match with ${name}`}>
      <div className="panel-h">
        <Badge sev={STRENGTH[m.strength].sev}>{STRENGTH[m.strength].label}</Badge>
        <span className="am-grow">
          {name} <span className="muted">named on this screen only</span>
        </span>
        {m.link && <Badge sev={m.link === 'same' ? 'accent' : 'info'}>{m.link === 'same' ? 'same attacker' : 'another attacker'}</Badge>}
      </div>
      <div className="panel-b col">
        <div>{sentence(m.basis)}</div>
        {m.sameEvidence > 0 && <div className="am-warn">Both cases hold {plural(m.sameEvidence, 'same evidence file')}: this may be a copy of the case, and then the match says nothing.</div>}
        {m.sameOrganisation && <div className="am-warn">Both cases are about the same organisation: the traces may be one intrusion seen twice.</div>}
        {counted.length > 0 && <Hits hits={counted} openRecord={openRecord} onShared={onShared} />}
        {others.length > 0 && (
          <details className="am-fold">
            <summary>
              {plural(others.length, 'trace')} in both that {others.length === 1 ? 'does' : 'do'} not count
            </summary>
            <Hits hits={others} openRecord={openRecord} />
          </details>
        )}
        {m.techniques.shared.length > 0 && (
          <div className="small muted">
            {m.techniques.shared.length} of this case's {plural(m.techniques.here, 'technique')} also in the earlier one ({m.techniques.shared.join(', ')}). Most intrusions share some, so they count
            for nothing.
          </div>
        )}
        <div className="row wrap">
          {onLink && (
            <>
              <button className={`btn sm ${m.link === 'same' ? 'primary' : ''}`} aria-pressed={m.link === 'same'} onClick={() => onLink(m.link === 'same' ? null : 'same')}>
                Same attacker
              </button>
              <button className={`btn sm ${m.link === 'different' ? 'primary' : ''}`} aria-pressed={m.link === 'different'} onClick={() => onLink(m.link === 'different' ? null : 'different')}>
                Another attacker
              </button>
            </>
          )}
          {counted.length > 0 && m.link !== 'different' && (
            <span className="row am-copy">
              <span className="small muted">Text for a report, without the earlier case:</span>
              <CopyButton label="English" text={shareable(m)} />
              <CopyButton label="French" text={shareable(m, 'fr')} />
            </span>
          )}
        </div>
      </div>
    </section>
  )
}

const sentence = (s: string) => `${s[0].toUpperCase()}${s.slice(1)}.`

function Hits({ hits, openRecord, onShared }: { hits: Hit[]; openRecord: PanelProps['openRecord']; onShared?: (h: Hit) => void }) {
  return (
    <div className="am-scroll">
      <table className="table am-hits">
        <thead>
          <tr>
            <th>Trace</th>
            <th>What it is worth</th>
            <th>In this case</th>
            <th>In the earlier one</th>
          </tr>
        </thead>
        <tbody>
          {hits.map((h) => (
            <tr key={`${h.kind}|${h.value}`}>
              <td>
                <span className="muted small am-kind">{KIND_LABEL[h.kind]}</span>
                <div className="mono am-value">{h.value}</div>
              </td>
              <td className="sans small">
                {h.why}
                {h.network && <div className="muted">{h.network}</div>}
                {onShared && (
                  <div>
                    <button className="btn link small" title="It stops counting in every case" onClick={() => onShared(h)}>
                      mark as shared by strangers
                    </button>
                  </div>
                )}
              </td>
              <td className="sans small">
                {period(h)}
                <div className="muted">{h.where === 'finding' ? 'a finding rests on it' : `in ${plural(h.seen ?? 0, 'record')} no finding cites`}</div>
                {h.refs[0] && (
                  <button className="btn link small" onClick={() => openRecord(h.refs[0])}>
                    open the record
                  </button>
                )}
              </td>
              <td className="sans small">{period(h.before)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function RememberBox({
  reading,
  picked,
  setPicked,
  mine,
  keep,
  setKeep,
  whole,
  stories,
  openRecord,
}: {
  reading: Reading
  picked: Set<string>
  setPicked: (s: Set<string>) => void
  mine: Remembered | null
  keep: boolean
  setKeep: (k: boolean) => void
  whole: boolean
  stories: number
  openRecord: PanelProps['openRecord']
}) {
  const [all, setAll] = useState(false)
  const confirmed = useMemo(() => reading.traits.filter((t) => t.confirmed && !isTechnique(t)), [reading])
  const proposed = useMemo(() => reading.traits.filter((t) => !t.confirmed && !isTechnique(t)), [reading])
  // said for context and never counted: they go along with the rest, on one line
  const techniques = reading.traits.filter((t) => isTechnique(t) && picked.has(traitKey(t))).map((t) => t.value)
  const named = Object.values(reading.named).reduce((n, x) => n + x, 0)
  const toggle = (t: Candidate) => {
    const next = new Set(picked)
    if (!next.delete(traitKey(t))) next.add(traitKey(t))
    setPicked(next)
  }
  // what the record holds and this reading no longer shows would go with an update
  const lost = mine ? mine.traits.filter((t) => !reading.traits.some((c) => traitKey(c) === traitKey(t))).length : 0
  const rows = (list: Candidate[]) =>
    list.map((t) => (
      <tr key={traitKey(t)}>
        <td>
          <input type="checkbox" aria-label={`remember ${KIND_LABEL[t.kind]} ${t.value}`} checked={picked.has(traitKey(t))} onChange={() => toggle(t)} />
        </td>
        <td>
          <span className="muted small am-kind">{KIND_LABEL[t.kind]}</span>
          <div className="mono am-value">{t.value}</div>
        </td>
        <td className="sans small">
          {t.why}
          {t.network && <div className="muted">{t.network}</div>}
          {t.note && <div className="am-note">Check first: {t.note}.</div>}
        </td>
        <td className="sans small">
          {period(t)}
          {t.refs[0] && (
            <button className="btn link small" onClick={() => openRecord(t.refs[0])}>
              open the record
            </button>
          )}
        </td>
      </tr>
    ))
  return (
    <section className="panel" aria-label="Remember this attacker">
      <div className="panel-h">
        <span className="am-grow">{mine ? 'Remembered for later cases' : 'Remember this attacker for later cases'}</span>
      </div>
      <div className="panel-b col">
        <div className="small">
          Only the traces ticked below are kept, on this browser, with the days they were seen. No name, account, machine or title of this case is kept with them, and a case bundle never carries them.
        </div>
        {whole && stories > 1 && <div className="small muted">This is the whole case. If it holds more than one attacker, choose a story first, so that they are remembered apart.</div>}
        {named > 0 && (
          <div className="small muted">
            {plural(named, 'trace')} left out because {named === 1 ? 'it contains' : 'they contain'} a name of this case's organisation, people or machines.
          </div>
        )}
        {reading.cut > 0 && (
          <div className="am-warn">
            {fmtNum(reading.cut)} of the {fmtNum(reading.cut + reading.rows)} records the findings cite were not read.
          </div>
        )}
        {!confirmed.length && !proposed.length ? (
          <div className="muted">Nothing of the attacker to remember yet. Confirm a story or escalate a finding, then compare again.</div>
        ) : (
          <div className="am-scroll am-tall">
            <table className="table">
              <tbody>
                {confirmed.length > 0 && (
                  <tr>
                    <th colSpan={4}>From what you confirmed</th>
                  </tr>
                )}
                {rows(confirmed)}
                {proposed.length > 0 && (
                  <tr>
                    <th colSpan={4}>From findings nobody confirmed yet</th>
                  </tr>
                )}
                {rows(all ? proposed : proposed.slice(0, PROPOSED_SHOWN))}
              </tbody>
            </table>
            {!all && proposed.length > PROPOSED_SHOWN && (
              <button className="btn ghost sm" onClick={() => setAll(true)}>
                show the other {fmtNum(proposed.length - PROPOSED_SHOWN)}
              </button>
            )}
          </div>
        )}
        {techniques.length > 0 && <div className="small muted">Also kept, for context only: the techniques of the confirmed findings ({techniques.join(', ')}).</div>}
        <label className="row small">
          <input type="checkbox" checked={keep} onChange={(e) => setKeep(e.target.checked)} /> Keep them if this case is deleted. They then no longer say which case they came from.
        </label>
        {lost > 0 && (
          <div className="am-warn">
            {plural(lost, 'remembered trace')} no longer in this reading: updating forgets {lost === 1 ? 'it' : 'them'}.
          </div>
        )}
      </div>
    </section>
  )
}
