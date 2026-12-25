/** The host checks as a file to hand over: one self-contained HTML page per check, printable to PDF, and a CSV. */
import type { ReportBranding } from '../review'
import { defang, escapeHtml as h } from '../../util/format'
import { safeHref } from '../../util/safe'
import { toCsv } from '../../util/export'
import { VERDICTS, type Cite, type HostResult, type Verdict } from './assess'
import { say, type HostCheck, type Lang } from './checks'
import { cells, words } from './text'

const two = (n: number) => String(n).padStart(2, '0')
/** Always UTC: the page reads the same whoever prints it. */
export function utcFormats(lang: Lang) {
  const day = (ms: number) => {
    const d = new Date(ms)
    return lang === 'fr' ? `${two(d.getUTCDate())}/${two(d.getUTCMonth() + 1)}/${d.getUTCFullYear()}` : `${d.getUTCFullYear()}-${two(d.getUTCMonth() + 1)}-${two(d.getUTCDate())}`
  }
  const time = (ms: number) => `${day(ms)} ${two(new Date(ms).getUTCHours())}:${two(new Date(ms).getUTCMinutes())}`
  return { day, time, num: (n: number) => n.toLocaleString(lang === 'fr' ? 'fr-FR' : 'en-US') }
}

const COLOR: Record<Verdict, string> = { traces: '#a11d2b', exposed: '#b4470f', unknown: '#5b6472', confirm: '#8a6500', fixed: '#3a4452', 'not-concerned': '#5b6472' }

const CSS = `*{box-sizing:border-box}body{font:14px/1.5 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#1c2128;margin:0 auto;padding:32px;max-width:1280px;background:#fff}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 10px}h3{font-size:15px;margin:22px 0 6px}p{margin:4px 0}.muted{color:#5b6472}
.counts{display:flex;flex-wrap:wrap;gap:8px 24px;margin:18px 0}.counts b{font-size:20px;margin-right:6px}
table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{text-align:left;vertical-align:top;padding:7px 9px;border-bottom:1px solid #d8dde4;overflow-wrap:anywhere}th{background:#f3f5f7;font-weight:600}
.v{font-weight:600;white-space:nowrap}td p{margin:0 0 3px}h2,h3{break-after:avoid}.name{white-space:nowrap}
.mono{font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11.5px}ul{margin:4px 0;padding-left:20px}thead{display:table-header-group}tr{break-inside:avoid}
@page{size:A4 landscape;margin:12mm}@media print{body{padding:0;max-width:none;-webkit-print-color-adjust:exact;print-color-adjust:exact}}`

export interface FleetReport {
  caseName: string
  check: HostCheck
  results: HostResult[]
  lang: Lang
  branding?: Pick<ReportBranding, 'firmName'>
  generatedAt: number
}

const paragraphs = (lines: string[]) => lines.map((l) => `<p>${h(l)}</p>`).join('')

export function fleetHtml({ caseName, check, results, lang, branding, generatedAt }: FleetReport): string {
  const w = words(lang)
  const f = utcFormats(lang)
  const count = (v: Verdict) => results.filter((r) => r.verdict === v).length
  const rows = results
    .map((r) => {
      const c = cells(check, r, lang, f)
      return `<tr><td><b${r.named === 'file' ? '' : ' class="name"'}>${h(r.name)}</b>${r.fix.os ? `<p class="muted">${h(r.fix.os.replace(/^Microsoft /, ''))}</p>` : ''}${r.named === 'file' ? `<p class="muted">${h(w.guessed)}</p>` : ''}</td><td class="v" style="color:${COLOR[r.verdict]}">${h(w.verdict[r.verdict])}</td><td>${paragraphs(c.exposure)}</td><td>${paragraphs(c.fix)}</td><td>${paragraphs(c.traces)}</td><td>${paragraphs(c.blind)}</td><td>${paragraphs(c.next)}</td></tr>`
    })
    .join('')
  const cited = (list: Cite[], total: number) =>
    `<table><thead><tr><th style="width:14%">${h(w.report.when)}</th><th>${h(w.report.record)}</th><th style="width:30%">${h(w.report.file)}</th></tr></thead><tbody>${list
      .slice(0, 10)
      .map((c) => `<tr><td>${c.ts != null ? h(f.time(c.ts)) : ''}</td><td class="mono">${h(/^https?:/i.test(c.text) ? defang(c.text) : c.text)}</td><td class="mono">${h(c.file)}</td></tr>`)
      .join('')}</tbody></table>${total > Math.min(10, list.length) ? `<p class="muted">${h(w.report.more(total - Math.min(10, list.length)))}</p>` : ''}`
  const detail = results
    .map((r) => {
      const parts: string[] = []
      for (const t of r.exposure.tests) parts.push(`<p><b>${h(say(t.title, lang))}</b></p>${cited(t.cites, t.count)}`)
      if (r.fix.cites.length || r.fix.boot?.cites.length) {
        const list = [...new Map([...r.fix.cites, ...(r.fix.boot?.cites ?? [])].map((c) => [c.id, c])).values()]
        parts.push(`<p><b>${h(w.columns.fix)}</b></p>${cited(list, list.length)}`)
      }
      for (const t of r.traces) {
        if (t.state === 'found' || t.state === 'dismissed')
          parts.push(
            `<p><b>${h(w.trace({ ...t, title: say(t.title, lang) }, f.num))}</b>${t.state === 'dismissed' ? ` <span class="muted">${h(w.report.dismissed)}${t.note ? `: ${h(t.note)}` : ''}</span>` : ''}</p>${t.explain ? `<p class="muted">${h(say(t.explain, lang))}</p>` : ''}${cited(t.cites, t.count)}`,
          )
        else {
          const listed = t.read.find((x) => x.kind === 'process')
          parts.push(
            `<p>${h(say(t.title, lang))}: <span class="muted">${h(t.state === 'none' ? `${w.noneIn} ` + t.read.map((x) => w.read(x, f.time, f.num)).join('; ') : listed ? w.notCheckedList(listed.rows) : w.notChecked)}</span></p>`,
          )
        }
      }
      for (const b of r.blind) parts.push(`<p><b>${h(say(b.title, lang))}</b></p>${cited(b.cites, b.count)}`)
      return `<section class="host"><h3>${h(r.name)} <span style="color:${COLOR[r.verdict]}">${h(w.verdict[r.verdict])}</span></h3><p class="muted">${h(r.packages.join(', '))}</p>${parts.join('')}</section>`
    })
    .join('')
  const title = `${w.report.title}: ${check.title}`
  return `<!DOCTYPE html><html lang="${lang}"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>${h(title)}</title><style>${CSS}</style></head><body>
<h1>${h(title)}</h1><p class="muted">${[branding?.firmName, caseName, ...check.cves, `${w.report.released} ${f.day(check.released)}`]
    .filter(Boolean)
    .map((s) => h(String(s)))
    .join(' · ')}</p>
<div class="counts"><span><b>${results.length}</b>${h(w.report.counts)}</span>${VERDICTS.filter(count)
    .map((v) => `<span style="color:${COLOR[v]}"><b>${count(v)}</b>${h(w.verdict[v])}</span>`)
    .join('')}</div>
<table><thead><tr>${Object.values(w.columns)
    .map((c) => `<th>${h(c)}</th>`)
    .join('')}</tr></thead><tbody>${rows}</tbody></table>
<h2>${h(w.report.limits)}</h2><ul>${w.report.limitsText.map((l) => `<li>${h(l)}</li>`).join('')}</ul>
<h2>${h(w.report.detail)}</h2>${detail}
${check.references.length ? `<h2>${h(w.report.sources)}</h2><ul>${check.references.map((u) => `<li><a href="${h(safeHref(u) ?? '')}">${h(u)}</a></li>`).join('')}</ul>` : ''}
<p class="muted">${h(w.report.utc)} ${h(w.report.made)} ${h(f.time(generatedAt))}.</p></body></html>`
}

/** The table as CSV, one line per host. */
export function fleetCsv({ check, results, lang }: Pick<FleetReport, 'check' | 'results' | 'lang'>): string {
  const w = words(lang)
  const f = utcFormats(lang)
  return toCsv(
    results.map((r) => {
      const c = cells(check, r, lang, f)
      return {
        [w.columns.host]: r.name,
        [w.columns.verdict]: w.verdict[r.verdict],
        Windows: r.fix.os ?? '',
        [w.columns.exposure]: c.exposure.join(' '),
        [w.columns.fix]: c.fix.join(' '),
        [w.columns.traces]: c.traces.join(' '),
        [w.columns.blind]: c.blind.join(' '),
        [w.columns.next]: c.next.join(' '),
        [w.report.packages]: r.packages.join('; '),
      }
    }),
  )
}
