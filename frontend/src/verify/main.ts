/**
 * The page that checks a signed report (docs/verifiable-report.md). It is built into one script,
 * carried by every signed file and served alone at /verify.html. It reaches no address: it reads
 * the file it is in, or one the reader opens, and the evidence the reader opens.
 *
 * What it shows comes from a file anyone could have made and signed: every string goes in as text,
 * and the report is shown in a frame where nothing runs.
 */
// built as one script, so the decoder comes as a data: address
import wasm from '../parsers/evtx/evtx.wasm?url'
import { EvtxDecoder } from '../parsers/evtx/decoder'
import { fromBase64, type Payload, type SignedClaim } from '../data/verifiable/format'
import { sameFingerprint, spaced } from '../data/verifiable/signature'
import { reportText, type ReportLanguage } from '../data/reportText'
import { ruleReadFields } from '../rules/engine'
import { fmtBytes } from '../util/format'
import { checkClaims, openReport, type ClaimResult, type Opened, type Why } from './check'
import { checkFile, type FileCheck, type RecordCheck, type RecordState } from './evidence'
import { byHand, WORDS, type Words } from './words'
import css from './style.css?inline'

type Child = Node | string | null | undefined | false
function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag)
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v as EventListener)
    else e.setAttribute(k, v === true ? '' : String(v))
  }
  for (const c of children) if (c) e.append(c)
  return e
}

let decoder: Promise<EvtxDecoder> | null = null
const loadDecoder = async () => {
  if (decoder && (await decoder.catch(() => null))?.trapped) decoder = null
  return (decoder ??= EvtxDecoder.load(fromBase64(wasm.slice(wasm.indexOf(',') + 1))))
}

const root = document.getElementById('checker')!
const embedded = !!document.getElementById('remn-payload')
let language: ReportLanguage = document.documentElement.lang === 'fr' || (!embedded && navigator.language.startsWith('fr')) ? 'fr' : 'en'

const picker = (label: string, multiple: boolean, onFiles: (f: File[]) => void) => {
  const input = el('input', { type: 'file', multiple, onchange: () => input.files?.length && (onFiles([...input.files]), (input.value = '')) })
  return el('label', { class: 'pick' }, label, input)
}

const utc = (ms: number) =>
  new Date(ms)
    .toISOString()
    .replace('T', ' ')
    .replace(/\.\d+Z$/, ' UTC')

function start(message?: string) {
  const w = WORDS[language]
  document.title = w.title
  root.replaceChildren(
    el('h1', {}, w.title),
    el(
      'section',
      {},
      el('h2', {}, w.open),
      el('p', { class: 'hint' }, w.openHint),
      picker(w.open, false, ([f]) => void open(f.text())),
      message && el('p', { class: 'mark bad', role: 'alert', style: 'margin-top:12px' }, message),
    ),
  )
}

async function open(text: Promise<string> | string) {
  if (!globalThis.crypto?.subtle) {
    root.replaceChildren(el('section', { class: 'seal bad' }, el('h1', {}, WORDS[language].invalid), el('p', {}, WORDS[language].noCrypto)), hand(WORDS[language]))
    return
  }
  try {
    show(await openReport(await text))
  } catch (e) {
    start(WORDS[language].notReport((e as Error).message))
  }
}

function hand(w: Words) {
  return el('section', {}, el('h2', {}, w.byHand), el('p', {}, w.byHandText), el('pre', {}, byHand(w.file)), el('p', {}, w.byHandEnd))
}

function show(o: Opened) {
  const p = o.payload
  if (!p) {
    const w = WORDS[language]
    root.replaceChildren(el('section', { class: 'seal bad', 'data-signature': 'invalid' }, el('h1', { role: 'alert' }, w.invalid), el('p', {}, w.invalidText)), hand(w))
    return
  }
  language = p.language === 'fr' ? 'fr' : 'en'
  document.documentElement.lang = language
  const w = WORDS[language]
  document.title = `${w.title} · ${p.case.name}`
  const results = checkClaims(p)
  const records = new Map<number, RecordCheck>()
  const files: FileCheck[] = []

  // ---- who signed
  const answer = el('span', { class: 'mark', role: 'status' })
  const compare = el('input', {
    type: 'text',
    placeholder: w.keyPlaceholder,
    'aria-label': w.keyAsk,
    spellcheck: 'false',
    oninput: () => {
      const v = compare.value.trim()
      const same = sameFingerprint(v, o.fingerprint)
      const whole = v.replace(/^\s*sha-?256\s*[:=]/i, '').replace(/[^0-9a-z]/gi, '').length >= 64
      answer.textContent = !v ? '' : same ? w.keySame : whole ? w.keyOther : w.keyShort
      answer.className = `mark ${same ? 'ok' : whole ? 'bad' : ''}`
    },
  })
  const seal = el(
    'section',
    { class: 'seal', 'data-signature': 'valid' },
    el('h1', {}, w.valid),
    p.report.status !== 'final' && el('p', { class: 'mark warn' }, w.draft),
    el(
      'dl',
      {},
      el('dt', {}, w.caseName),
      el('dd', {}, p.case.name),
      ...(p.case.analyst ? [el('dt', {}, w.analyst), el('dd', {}, p.case.analyst)] : []),
      el('dt', {}, w.signer),
      el('dd', {}, p.signer.name, ' ', el('span', { class: 'dim' }, `(${w.signerSays})`)),
      el('dt', {}, w.signed),
      el('dd', {}, utc(Date.parse(p.createdAt)), ' ', el('span', { class: 'dim' }, `(${w.signedSays})`)),
      el('dt', {}, w.key),
      el('dd', { class: 'mono', id: 'fingerprint' }, spaced(o.fingerprint)),
    ),
    el('h3', {}, w.keyAsk),
    el('p', { class: 'hint' }, w.keyHint),
    compare,
    answer,
  )
  const meaning = el(
    'section',
    {},
    el(
      'div',
      { class: 'columns' },
      el('div', {}, el('h2', {}, w.meaning), el('ul', {}, ...w.proves.map((x) => el('li', {}, x)))),
      el('div', {}, el('h2', {}, w.notProves), el('ul', {}, ...w.notProvesList.map((x) => el('li', {}, x)))),
    ),
    embedded && el('p', { class: 'hint', style: 'margin:12px 0 0' }, w.selfCheck),
  )

  // ---- evidence
  const evidenceBody = el('tbody')
  const evidenceNotes = el('div', { role: 'status' })
  const progress = el('span', { class: 'dim', role: 'status' })
  const drawEvidence = () => {
    evidenceBody.replaceChildren(
      ...p.evidence.map((e) => {
        const quoted = p.records.filter((r) => p.files[r.file]?.sha256 === e.sha256 && p.files[r.file]?.name === e.name).length
        const given = files.some((f) => f.sha256 === e.sha256)
        return el(
          'tr',
          {},
          el('td', {}, e.name, !e.complete && el('span', { class: 'mark warn' }, w.incomplete)),
          el('td', { class: 'size' }, fmtBytes(e.size)),
          el('td', { class: 'mono sha' }, e.sha256 ?? w.noHash),
          el('td', {}, quoted ? quoted.toLocaleString(language) : w.noRecord),
          el('td', {}, el('span', { class: `mark ${given ? 'ok' : ''}` }, given ? w.given : w.notGiven)),
        )
      }),
    )
    evidenceNotes.replaceChildren(
      ...files.flatMap((f) =>
        !f.is
          ? [el('p', { class: 'mark bad' }, w.unknownFile(f.name, f.sha256))]
          : f.unread
            ? [el('p', { class: `mark ${f.unread.why === 'member-hash' ? 'bad' : 'warn'}` }, `${f.unread.what || f.name}: ${w.unread[f.unread.why]}`)]
            : [],
      ),
    )
  }
  const addEvidence = async (given: File[]) => {
    for (const f of given) {
      progress.textContent = `${w.reading} ${f.name}`
      const check = await checkFile(f, p, loadDecoder, (done, total) => (progress.textContent = `${w.reading} ${f.name} ${Math.round((done / Math.max(1, total)) * 100)} %`)).catch((e): FileCheck => ({
        name: f.name,
        sha256: '',
        is: f.name,
        records: new Map(),
        unread: { why: 'error', what: `${f.name}: ${(e as Error).message}` },
      }))
      const before = files.findIndex((x) => x.sha256 && x.sha256 === check.sha256)
      if (before >= 0) files.splice(before, 1)
      files.push(check)
      for (const [n, r] of check.records) records.set(n, r)
    }
    progress.textContent = ''
    drawEvidence()
    drawClaims()
  }
  const evidence = el(
    'section',
    {
      ondragover: (e: DragEvent) => e.preventDefault(),
      ondrop: (e: DragEvent) => {
        e.preventDefault()
        if (e.dataTransfer?.files.length) void addEvidence([...e.dataTransfer.files])
      },
    },
    el('h2', {}, w.evidence),
    el('p', { class: 'hint' }, w.evidenceHint),
    el(
      'div',
      { class: 'row' },
      picker(w.evidenceDrop, true, (f) => void addEvidence(f)),
      progress,
    ),
    evidenceNotes,
    el('div', { class: 'scroll' }, el('table', {}, el('thead', {}, el('tr', {}, ...w.evidenceHead.map((x) => el('th', {}, x)))), evidenceBody)),
  )

  // ---- claims
  type Filter = keyof Words['filter']
  let filter: Filter = 'all'
  const list = el('div')
  const filters = el('div', { class: 'row' })
  const trouble = (r: ClaimResult) => r.verdict === 'absent' || r.verdict === 'contradicted'
  const drawClaims = () => {
    const opened = new Set([...list.querySelectorAll<HTMLDetailsElement>('details.claim[open]')].map((d) => d.dataset.claim))
    const counts = (f: Filter) => p.claims.filter((c) => f === 'all' || (f === 'trouble' ? trouble(results.get(c.id)!) : c.kind === f))
    filters.replaceChildren(
      ...(Object.keys(w.filter) as Filter[]).map((f) =>
        el(
          'button',
          {
            type: 'button',
            'aria-pressed': String(f === filter),
            onclick: () => {
              filter = f
              drawClaims()
            },
          },
          `${w.filter[f]} ${counts(f).length}`,
        ),
      ),
    )
    list.replaceChildren(...counts(filter).map((c) => claim(p, c, results.get(c.id)!, records, w, opened.has(c.id))))
  }
  const all = [...results.values()]
  const claims = el(
    'section',
    {},
    el('h2', {}, w.claims),
    el('p', { class: 'hint' }, w.claimsHint),
    el('p', { id: 'summary' }, w.summary(all.filter((r) => r.verdict === 'holds').length, all.filter(trouble).length, all.filter((r) => r.verdict === 'judgement').length)),
    filters,
    list,
  )
  drawEvidence()
  drawClaims()
  root.replaceChildren(
    seal,
    meaning,
    evidence,
    claims,
    el('section', {}, el('h2', {}, w.report), el('p', { class: 'hint' }, w.reportHint), el('iframe', { sandbox: '', title: w.report, srcdoc: p.report.html })),
    hand(w),
    ...(embedded
      ? []
      : [
          el(
            'div',
            { class: 'row' },
            picker(w.openOther, false, ([f]) => void open(f.text())),
          ),
        ]),
  )
}

const TONE: Record<RecordState, string> = { same: 'ok', found: 'ok', differs: 'bad', missing: 'bad', unread: 'warn' }

function reason(why: Why, w: Words): string {
  switch (why.kind) {
    case 'step':
      return w.step(why.n, why.what, why.said)
    case 'withheld':
      return w.withheld(why.fields.join(', '))
    case 'rule-unread':
      return w.ruleUnread
    case 'more-steps':
      return w.moreSteps(why.more)
    default:
      return reportText(language).claim.reason(why)
  }
}

function titleOf(c: SignedClaim, w: Words): string {
  if (c.kind === 'text') return c.about.kind === 'answer' ? w.answer(c.about.title) : c.about.kind === 'timeline' ? w.timeline(utc(c.about.ts)) : reportText(language).claim.about(c.about)
  if (c.kind === 'sequence') return `${w.about[c.about]}: ${c.title}`
  if (c.kind === 'judgement') return `${c.title}: ${c.decision}`
  return c.title
}

function claim(p: Payload, c: SignedClaim, r: ClaimResult, records: Map<number, RecordCheck>, w: Words, open: boolean): HTMLElement {
  const refs = [...new Set(c.refs)].filter((n) => p.records[n - 1])
  const states = refs.flatMap((n) => records.get(n) ?? [])
  const worst = (['differs', 'missing', 'unread'] as const).find((s) => states.some((x) => x.state === s))
  const found = states.filter((x) => x.state === 'same' || x.state === 'found').length
  const text = reportText(language)
  const rule = c.kind === 'finding' ? p.rules[c.ruleId] : undefined
  const reads = new Set(rule ? [...ruleReadFields(rule)].map((f) => f.split('.')[0]) : [])
  const unread = [...new Set(states.flatMap((x) => x.uncompared ?? []).filter((f) => reads.has(f)))]
  const body = el('div')
  // drawn when it is opened: a report can quote thousands of records
  const draw = () => {
    if (body.childNodes.length) return
    body.append(
      el('p', { class: 'hint' }, w.verdictHint[r.verdict]),
      r.why.length ? el('ul', {}, ...r.why.map((x) => el('li', {}, reason(x, w)))) : '',
      unread.length ? el('p', { class: 'mark warn' }, w.ruleUncompared(unread.join(', '))) : '',
      c.kind === 'text'
        ? el('div', { class: 'said' }, c.text)
        : c.kind === 'judgement' && c.text
          ? el('div', { class: 'said' }, c.text)
          : c.kind === 'finding' && c.description
            ? el('p', {}, c.description)
            : '',
      (c.kind === 'text' || c.kind === 'judgement') && c.by ? el('p', { class: 'dim' }, w.by[c.by]) : '',
      c.kind === 'judgement' && c.claims.length
        ? el(
            'p',
            {},
            `${w.restsOn}: `,
            ...c.claims.flatMap((id, i) => [i ? ', ' : '', el('a', { href: `#${id}`, onclick: () => (document.getElementById(id) as HTMLDetailsElement | null)?.setAttribute('open', '') }, id)]),
          )
        : '',
      c.kind === 'finding' && Object.keys(c.entities).length
        ? fields(Object.entries({ ...(c.ts != null && { time: utc(c.ts) }), ...c.entities, severity: text.sev[c.severity] ?? c.severity, status: text.status[c.status] ?? c.status }))
        : '',
      c.kind === 'sequence'
        ? el(
            'ol',
            {},
            ...c.steps.map((s) =>
              el(
                'li',
                {},
                `${s.ts != null ? utc(s.ts) : ''} ${s.title}`,
                el('span', { class: 'dim' }, ` ${[s.host, s.ip].filter(Boolean).join(' · ')} (${s.ref ? `${w.recordNo} ${s.ref}` : w.gone})`),
              ),
            ),
          )
        : '',
      c.kind === 'finding' && rule
        ? el('details', { class: 'record' }, el('summary', {}, `${w.rule} (${c.ruleId})`), el('p', { class: 'hint' }, w.ruleHint), el('pre', {}, JSON.stringify(rule, null, 2)))
        : '',
      c.kind !== 'judgement' ? el('p', { class: 'dim' }, w.records(r.quoted, c.cited)) : '',
      ...refs.map((n) => record(p, n, records.get(n), w)),
    )
  }
  const node = el(
    'details',
    { class: 'claim', id: c.id, 'data-claim': c.id, 'data-verdict': r.verdict, ontoggle: draw, open },
    el(
      'summary',
      {},
      el('span', { class: 'dim mono' }, c.id),
      el('span', {}, el('span', { class: 'dim' }, `${w.kind[c.kind]} · `), titleOf(c, w)),
      el(
        'span',
        {},
        el('span', { class: `mark ${r.verdict === 'holds' ? 'ok' : r.verdict === 'contradicted' || r.verdict === 'absent' ? 'bad' : ''}` }, w.verdict[r.verdict]),
        refs.length > 0 &&
          el(
            'span',
            { class: `mark ${!states.length ? '' : worst ? TONE[worst] : 'ok'}`, 'data-evidence': !states.length ? 'none' : (worst ?? 'found') },
            states.length ? (worst ? w.state[worst] : w.claimEvidence(found, refs.length)) : w.notOpened,
          ),
      ),
    ),
    body,
  )
  if (open) draw()
  return node
}

const fields = (rows: [string, unknown][]) =>
  el('table', { class: 'fields' }, ...rows.map(([k, v]) => el('tr', {}, el('td', {}, k), el('td', { class: 'mono' }, typeof v === 'string' ? v : JSON.stringify(v)))))

function record(p: Payload, n: number, check: RecordCheck | undefined, w: Words): HTMLElement {
  const r = p.records[n - 1]
  const file = p.files[r.file]
  const where = `${file?.name ?? '?'}${file?.member ? ` › ${file.member}` : ''}, ${reportText(language).record(r.at)}`
  const time = r.fields[r.source === 'mails' ? 'date' : 'ts']
  const body = el('div')
  const draw = () => {
    if (body.childNodes.length) return
    if (check?.differences)
      body.append(
        el(
          'table',
          {},
          el('tr', {}, el('th', {}), el('th', {}, w.asQuoted), el('th', {}, w.asRead)),
          ...check.differences.map(([k, a, b]) => el('tr', {}, el('td', {}, k), el('td', { class: 'mono' }, a), el('td', { class: 'mono' }, b))),
        ),
      )
    if (check?.absent?.length) body.append(el('p', { class: 'hint' }, w.stateFound(check.absent, check.looked ?? 0)))
    if (check?.uncompared?.length) body.append(el('p', { class: 'hint' }, w.uncompared(check.uncompared.join(', '))))
    body.append(fields(Object.entries(r.fields)))
  }
  return el(
    'details',
    { class: 'record', 'data-record': n, 'data-state': check?.state ?? 'none', ontoggle: draw },
    el(
      'summary',
      {},
      `${w.recordNo} ${n}: ${typeof time === 'number' ? `${utc(time)}, ` : ''}${where} `,
      check && el('span', { class: `mark ${TONE[check.state]}`, style: 'display:inline' }, `(${w.state[check.state]})`),
    ),
    body,
  )
}

document.head.append(el('style', {}, css))
if (embedded) void open(document.documentElement.outerHTML)
else start()
