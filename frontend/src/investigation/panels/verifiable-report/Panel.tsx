import { useCallback, useEffect, useRef, useState } from 'react'
import { confirmAction } from '../../../components/confirm'
import { CopyButton, Toggle } from '../../../components/ui'
import { buildSignedReport, type SignedFile } from '../../../data/verifiable/build'
import { loadChecker } from '../../../data/verifiable/checker'
import { canSign, createSigningKey, forgetSigningKey, importSigningKey, loadSigningKey, renameSigner, type SigningKey } from '../../../data/verifiable/key'
import { spaced } from '../../../data/verifiable/signature'
import { loadReportIssue } from '../../../data/reportPreflight'
import { toast, useStore } from '../../../state/store'
import { downloadBlob, sha256Hex } from '../../../util/export'
import { fmtBytes, fmtNum, fmtTs } from '../../../util/format'
import { drawReportGraphs } from '../../../views/report/useReportContents'
import type { PanelProps } from '../../contract'
import { Guide, type Act } from '../../Guide'
import type { Saved } from '../../panelState'
import { loadMade, saveMade, type Made } from './status'
import './panel.css'

/** The report as one signed file that checks itself, and the key it is signed with. */
export default function VerifiableReport(props: PanelProps) {
  const { kase, changed, goOn } = props
  const setView = useStore((s) => s.setView)
  const [key, setKey] = useState<SigningKey | null | undefined>(undefined)
  const [made, setMade] = useState<Saved<Made> | null>(null)
  const [final, setFinal] = useState(true)
  const [bodies, setBodies] = useState(false)
  const [progress, setProgress] = useState('')
  const [preview, setPreview] = useState<{ file: SignedFile; name: string; size: number } | null>(null)
  // the case as it was when this opened: what is saved is about it
  const subject = useRef(props)
  useEffect(() => {
    subject.current = props
  })
  const reload = useCallback(async () => {
    setKey(await loadSigningKey())
    setMade(await loadMade(subject.current))
    setFinal(!!(await loadReportIssue(kase.id!)).finalAt)
  }, [kase.id])
  useEffect(() => {
    void reload()
  }, [reload])

  const make = async () => {
    if (!key) return
    setProgress('starting')
    setPreview(null)
    try {
      const file = await buildSignedReport(kase, key, await loadChecker(), { bodies, onProgress: setProgress, graphs: (d) => (d.settings.includeGraphs ? drawReportGraphs(d.chains) : {}) })
      const name = `${kase.name.replace(/[^a-z0-9_-]+/gi, '_')}-signed-report.html`
      setPreview({ file, name, size: new Blob([file.html]).size })
    } catch (e) {
      toast('err', `the signed file was not made: ${(e as Error).message}`, 0)
    } finally {
      setProgress('')
    }
  }
  const save = async () => {
    if (!preview) return
    const { file, name } = preview
    downloadBlob(name, new Blob([file.html], { type: 'text/html' }))
    await saveMade(subject.current, {
      name,
      sha256: await sha256Hex(file.html),
      fingerprint: file.payload.signer.keyFingerprint,
      signer: file.payload.signer.name,
      status: file.payload.report.status,
      claims: file.payload.claims.length,
      records: file.payload.records.length,
    })
    setPreview(null)
    await reload()
    changed()
  }

  const signed = !!made && !made.stale.length
  if (key === undefined) return <div className="empty">loading…</div>
  return (
    <div className="vr">
      <div className="vr-main">
        {key && canSign() && (
          <div className="panel">
            <div className="panel-h">Signed file</div>
            <div className="panel-b col" style={{ gap: 10 }}>
              {!final && (
                <div className="small">
                  The report is still a draft, and the file will say so.{' '}
                  <button className="btn link" onClick={() => setView('report')}>
                    Issue it as final on the Report page
                  </button>
                </div>
              )}
              <Toggle on={bodies} onChange={setBodies} name="quote message bodies" label="Quote the bodies of the messages that a rule read" />
              <div className="hint">
                The file holds real names and the whole of each event it cites, for whoever receives it. Message bodies stay out unless you add them; a claim whose rule read a body then says that part
                was not checked. The rest of the case stays out.
              </div>
              {progress && (
                <span className="dim" role="status">
                  {progress}
                </span>
              )}
              {preview && <Ready preview={preview} />}
            </div>
          </div>
        )}
        {!canSign() ? (
          <div className="panel">
            <div className="panel-b small">
              This page cannot sign: the browser gives cryptography only to pages opened over HTTPS or from this machine. Open REMN at an https:// or localhost address.
            </div>
          </div>
        ) : (
          <KeyPanel signingKey={key} onChange={reload} goOn={goOn} />
        )}
        {made && (
          <div className="panel">
            <div className="panel-h">Last signed file</div>
            <div className="panel-b col small" style={{ gap: 6 }} data-testid="last-signed">
              <span>
                {made.value.name}, {fmtTs(made.savedAt)}, signed by {made.value.signer}
                {made.value.status === 'draft' ? ' (draft)' : ''}
              </span>
              {made.stale.length > 0 && <span style={{ color: 'var(--warn)' }}>The case changed since: {made.stale.join('; ')}.</span>}
              <span className="vr-mono">SHA-256 {made.value.sha256}</span>
              <span className="muted">If the date will matter, have this SHA-256 time-stamped by a trusted service or recorded by a bailiff now: the signature alone does not prove when.</span>
            </div>
          </div>
        )}
      </div>
      {key && canSign() && (
        <Guide
          tag={preview ? 'Ready' : signed ? 'Signed' : 'Next'}
          head={preview ? 'Save the signed file' : signed ? 'The report is signed' : made ? 'Sign the report again' : 'Prepare the signed file'}
          why={
            preview
              ? 'Read below what it states before it leaves. Nothing was sent.'
              : signed
                ? 'The case did not change since. Give the reader the fingerprint of your key by another way than the file.'
                : 'One file holding the report, every statement in it and the records each one rests on. The reader checks it offline, without REMN.'
          }
          acts={[
            ...(preview ? [{ name: 'Save the signed file', main: true, run: () => void save() }] : []),
            { name: preview ? 'Prepare again' : 'Prepare the signed file', main: !preview && !signed, disabled: !!progress, run: () => void make() },
            ...(goOn ? [{ ...goOn, main: !preview && signed }] : []),
          ]}
          did={
            preview
              ? [
                  `${fmtNum(preview.file.payload.claims.length)} statements tied to ${fmtNum(preview.file.payload.records.length)} records`,
                  `Signed with the key of ${key.signer}`,
                  `${fmtBytes(preview.size)}, opens in any browser`,
                ]
              : []
          }
        />
      )}
      <aside className="vr-about">
        <p>
          One HTML file holding the report, each claim it makes, and the records each claim rests on, signed. The person who receives it opens it in a browser, offline, and checks each claim against
          their own copy of the evidence. They need neither REMN nor an account.
        </p>
        <div>
          <b>The signature proves</b>
          <ul>
            <li>the file has not changed since you signed it</li>
            <li>it was signed with your key, for a reader who got the key's fingerprint from you</li>
          </ul>
        </div>
        <div>
          <b>It does not prove</b>
          <ul>
            <li>that a conclusion is right</li>
            <li>that the evidence was genuine or complete before you received it</li>
            <li>the date: it is this machine's clock</li>
          </ul>
        </div>
      </aside>
    </div>
  )
}

const CLAIMS = 20

/** What is about to leave, before it does. */
function Ready({ preview: { file, size } }: { preview: { file: SignedFile; size: number } }) {
  const { claims, records, evidence } = file.payload
  const count = (k: string) => claims.filter((c) => c.kind === k).length
  const unhashed = evidence.filter((e) => !e.sha256).length
  const lost = claims.filter((c) => c.refs.includes(0)).length
  return (
    <div className="col small" style={{ gap: 6 }} data-testid="signed-ready">
      <span>
        Signed: {fmtNum(count('finding'))} findings, {fmtNum(count('sequence'))} sequences, {fmtNum(count('text'))} written texts and {fmtNum(count('judgement'))} judgements, resting on{' '}
        {fmtNum(records.length)} quoted records ({fmtNum(records.filter((r) => r.source === 'mails').length)} messages) from {fmtNum(evidence.length)} evidence files. {fmtBytes(size)}.
      </span>
      {unhashed > 0 && <span style={{ color: 'var(--warn)' }}>{fmtNum(unhashed)} evidence files have no SHA-256: the reader cannot match their copy to them.</span>}
      {lost > 0 && <span style={{ color: 'var(--warn)' }}>{fmtNum(lost)} claims cite a record that is no longer in the case, and will show as not borne out.</span>}
      <div className="vr-claims" role="list" aria-label="What the report states">
        {claims.slice(0, CLAIMS).map((c, i) => (
          <div key={i} role="listitem">
            <span>{c.kind === 'text' ? c.text.slice(0, 160) : c.title}</span>
            <span className="dim">{c.refs.length ? `rests on ${fmtNum(c.refs.length)} record${c.refs.length === 1 ? '' : 's'}` : 'your judgement'}</span>
          </div>
        ))}
        {claims.length > CLAIMS && <span className="dim">and {fmtNum(claims.length - CLAIMS)} more, all in the file</span>}
      </div>
    </div>
  )
}

function KeyPanel({ signingKey, onChange, goOn }: { signingKey: SigningKey | null; onChange: () => Promise<void>; goOn?: Act }) {
  const [signer, setSigner] = useState(signingKey?.signer ?? '')
  const file = useRef<HTMLInputElement>(null)
  const run = (what: () => Promise<unknown>) =>
    what()
      .then(onChange)
      .catch((e: Error) => toast('err', e.message, 0))
  const read = async (f: File | undefined) => {
    if (f) await run(async () => importSigningKey(await f.text(), signer.trim()))
    if (file.current) file.current.value = ''
  }
  const name = (
    <label className="vr-field small">
      Signer, as the reader will see it
      <input
        className="input"
        value={signer}
        placeholder="name, organisation"
        onChange={(e) => setSigner(e.target.value)}
        onBlur={() => signingKey && signer.trim() && void run(() => renameSigner(signer.trim()))}
      />
    </label>
  )
  if (!signingKey)
    return (
      <>
        <p className="vr-nokey">
          A key created here cannot be copied to another machine or restored if this browser's data is erased. To sign from several machines, make one with openssl and import it in each: openssl
          genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem
        </p>
        <input ref={file} type="file" accept=".pem,.key" hidden aria-label="private key file" onChange={(e) => void read(e.target.files?.[0])} />
        <Guide
          head="Create your signing key"
          why="Signing needs a key of your own. It stays in this browser, where nothing can read it back, and it is never in a signed file or a case bundle."
          acts={[
            { name: 'Create a key', main: true, disabled: !signer.trim(), run: () => void run(() => createSigningKey(signer.trim())) },
            { name: 'Import a key (PEM)', disabled: !signer.trim(), run: () => file.current?.click() },
            ...(goOn ? [{ ...goOn, main: false }] : []),
          ]}
        >
          {name}
        </Guide>
      </>
    )
  return (
    <div className="panel">
      <div className="panel-h">Signing key</div>
      <div className="panel-b col" style={{ gap: 10 }}>
        {name}
        <div className="col small" style={{ gap: 4 }}>
          <span>Fingerprint</span>
          <span className="vr-mono" data-testid="fingerprint">
            {spaced(signingKey.fingerprint)}
          </span>
          <span className="row">
            <CopyButton text={spaced(signingKey.fingerprint)} label="copy the fingerprint" />
          </span>
          <span className="hint">
            Give it to the people who receive your reports by another way than the file: your website, a letter, a call. Without it they cannot tell your signature from anyone else's.
          </span>
        </div>
        <div className="row">
          <button
            className="btn sm danger"
            onClick={async () => {
              if (
                await confirmAction('Files already signed can still be checked. New ones will need another key, with another fingerprint to give out. The key cannot be brought back.', {
                  title: 'Delete the signing key?',
                  action: 'Delete the key',
                  danger: true,
                })
              )
                void run(forgetSigningKey)
            }}
          >
            delete the key
          </button>
          <span className="small dim">
            {signingKey.origin} {fmtTs(signingKey.createdAt)}
          </span>
        </div>
      </div>
    </div>
  )
}
