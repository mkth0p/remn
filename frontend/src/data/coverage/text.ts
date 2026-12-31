/**
 * The coverage map in words, English and French: the interface prints the English, the report its own
 * language, both from the same values (analyse.ts).
 */
import { fmtNum } from '../../util/format'
import { reportText, type ReportLanguage } from '../reportText'
import type { Outcome } from '../requests/answers'
import type { AspectState, CollectItem, CoverageMap, LimitSay, Missing, Names, Period } from './analyse'
import { ASPECT, SOURCE, type Words } from './registry'

interface Language {
  words: (w: Words) => string
  list: (xs: string[]) => string
  or: (xs: string[]) => string
  num: (n: number) => string
  names: (n: Names) => string
  missing: (xs: Missing[]) => string
  limit: (l: LimitSay) => string
  collect: (c: CollectItem) => { what: string; why: string; when: string }
  period: (p: Period | null) => string
  /** the limits a report leaves on the page */
  more: (n: number) => string
  /** what a cell of the map says: whether the thing was recorded, and from or until when if not for the whole period */
  cell: (a: AspectState) => { word: string; note: string; why: string }
  /** the report's section */
  report: (m: CoverageMap) => ReportCoverage
}

/** The coverage as the report prints it, in HTML and in Word. */
export interface ReportCoverage {
  intro: string
  head: string[]
  /** one row per host, then the tenant */
  rows: string[][]
  left: string
  collectTitle: string
  collectHead: string[]
  collect: string[][]
  collectLeft: string
}
/** what the report prints at most: the page has the rest */
const REPORT_HOSTS = 25
const REPORT_COLLECT = 10

const join = (xs: string[], last: string) => (xs.length <= 1 ? (xs[0] ?? '') : `${xs.slice(0, -1).join(', ')} ${last} ${xs[xs.length - 1]}`)
const upper = (t: string) => t.charAt(0).toUpperCase() + t.slice(1)

function build(lang: 'en' | 'fr'): Language {
  const fr = lang === 'fr'
  const words = (w: Words) => w[lang]
  // times as the report writes them in its language
  const ts = (ms: number) => reportText(lang).ts(ms)
  const day = (ms: number) => ts(ms).slice(0, 10)
  const num = (n: number) => (fr ? fmtNum(n).replace(/,/g, '\u202f') : fmtNum(n))
  const list = (xs: string[]) => join(xs, fr ? 'et' : 'and')
  const or = (xs: string[]) => join(xs, fr ? 'ou' : 'or')
  const source = (id: string) => words(SOURCE.get(id)!.label)
  const s = (n: number) => (fr ? (n > 1 ? 's' : '') : n === 1 ? '' : 's')
  const names = (n: Names) =>
    n.total > n.names.length ? `${n.names.join(', ')} ${fr ? `et ${num(n.total - n.names.length)} autre${s(n.total - n.names.length)}` : `and ${num(n.total - n.names.length)} more`}` : list(n.names)
  const rest = (total: number, shown: number) => (total > shown ? (fr ? ` ; ${num(total - shown)} de plus` : `; ${num(total - shown)} more`) : '')
  const ids = (m: Missing) => (m.operations ?? m.events ?? []).join(', ')

  /** a kind of evidence with its article, and whether it takes a plural verb */
  const the = (id: string): { name: string; many: boolean } => {
    const name = source(id)
    const many = fr ? /^journaux/.test(name) : /logs$/.test(name)
    return { name: fr ? `${many ? 'les' : 'le'} ${name}` : `the ${name}`, many }
  }
  const why = (m: Missing): string => {
    const { name, many } = the(m.source)
    const bare = source(m.source)
    const hold = fr ? (many ? 'contiennent' : 'contient') : many ? 'hold' : 'holds'
    switch (m.why) {
      case 'not-recorded':
        return m.operations
          ? fr
            ? `${bare} : présent, sans aucun enregistrement ${or(m.operations)} (non audité, ou laissé hors de l'export)`
            : `the records of the ${bare} are there with no ${or(m.operations)} among them (not audited, or left out of the export)`
          : fr
            ? `${name} ne ${hold} aucun événement ${ids(m)} : ils n'étaient pas enregistrés${m.certain ? '' : ", ou il ne s'en est produit aucun"}`
            : `${name} ${hold} no event ${ids(m)}: they were not being recorded${m.certain ? '' : ', or none happened'}`
      case 'boot-only':
        return fr
          ? `${name} ne ${hold} que les événements ${ids(m)} que Windows écrit à son démarrage : l'audit de la création de processus n'était pas activé`
          : `${name} ${hold} only the events ${ids(m)} Windows writes while it starts: process creation was not audited`
      case 'no-commands':
        return fr
          ? `les événements ${ids(m)} du ${bare} ne donnent pas la ligne de commande (option à part, désactivée par défaut)`
          : `the events ${ids(m)} of ${name} carry no command line (a separate setting, off by default)`
      case 'suspicious-only':
        return fr
          ? `${name} ne ${hold} que les blocs de script que PowerShell juge suspects de lui-même : la journalisation complète n'était pas activée`
          : `${name} ${hold} only the script blocks PowerShell itself finds suspicious: full script block logging was not on`
      case 'interactive-only':
        return fr ? `${name} ne ${hold} aucune connexion non interactive (elles s'exportent à part)` : `${name} ${hold} no non-interactive sign-in (they are exported separately)`
      case 'outside':
        return fr ? `${bare} : hors de la période examinée` : `${name} ${many ? 'lie' : 'lies'} outside the period examined`
      default:
        return bare
    }
  }
  /** what a collection script found where it looked: why the case does not have it, and will not */
  const askedWord = (o: Outcome): string =>
    o === 'absent'
      ? fr
        ? "n'existe pas sur place"
        : 'does not exist there'
      : o === 'off'
        ? fr
          ? 'désactivé sur place'
          : 'turned off there'
        : fr
          ? 'ne contient rien de la période sur place'
          : 'holds nothing of the period there'
  const on = (at: number | null) => (at == null ? '' : fr ? ` le ${day(at)}` : ` on ${day(at)}`)
  const audited = (m: Missing): string =>
    !m.audited
      ? ''
      : fr
        ? ` (réglages lus sur la machine${on(m.audited.at)} : enregistrement ${m.audited.on ? 'activé' : 'désactivé'})`
        : ` (settings read on the host${on(m.audited.at)}: recording is ${m.audited.on ? 'on' : 'off'})`
  const missing = (xs: Missing[]): string => {
    const absent = [...new Set(xs.filter((m) => m.why === 'absent' && !m.asked).map((m) => source(m.source)))]
    const said = xs
      .filter((m) => m.why !== 'absent')
      .map((m) => why(m) + audited(m) + (m.asked ? (fr ? ` (demandé${on(m.asked.at)} : ${askedWord(m.asked.outcome)})` : ` (asked${on(m.asked.at)}: ${askedWord(m.asked.outcome)})`) : ''))
    // the ones asked for and not there, together when the answer is the same
    const settled = new Map<string, string[]>()
    for (const m of xs) {
      if (m.why !== 'absent' || !m.asked) continue
      const key = `${askedWord(m.asked.outcome)} (${fr ? 'demandé' : 'asked'}${on(m.asked.at)})`
      const names = settled.get(key) ?? []
      if (!names.includes(source(m.source))) settled.set(key, [...names, source(m.source)])
    }
    for (const [key, names] of settled) said.push(`${key}${fr ? ' :' : ':'} ${list(names)}`)
    if (absent.length) said.push(fr ? `absent${s(absent.length)} du dossier : ${list(absent)}` : `not in the case: ${list(absent)}`)
    return said.join(' ; ').replace(/ ; /g, fr ? ' ; ' : '; ')
  }
  const at = (n: string | null) => n ?? (fr ? 'le locataire Microsoft 365' : 'the Microsoft 365 tenant')
  const by = (who: string | null) => (who ? (fr ? ` par ${who}` : ` by ${who}`) : '')

  /** why a log starts where it does */
  const reason = (w?: string) =>
    w === 'cleared'
      ? fr
        ? ', où le journal a été effacé'
        : ', where the log was cleared'
      : w === 'overwritten'
        ? fr
          ? ', les enregistrements plus anciens ayant été écrasés'
          : ', older records having been overwritten'
        : w === 'gone'
          ? fr
            ? ', la machine interrogée ne conservant rien de plus ancien'
            : ', the host having been asked and holding nothing older'
          : ''

  const limit = (l: LimitSay): string => {
    switch (l.kind) {
      case 'aspect': {
        const a = ASPECT.get(l.aspect)!
        const what = upper(words(a.label))
        const where = l.where ? (fr ? ` sur ${names(l.where)}` : ` on ${names(l.where)}`) : ''
        if (l.level === 'none')
          return fr
            ? `${what}${where} : les preuves ne permettent pas de le dire (${missing(l.missing)}). ${words(a.so)}`
            : `${what}${where} cannot be told from the evidence (${missing(l.missing)}). ${words(a.so)}`
        const traces = list(l.by.map(source))
        return fr
          ? `${what}${where} : connu en partie seulement, par des traces qui ne gardent pas chaque occurrence : ${traces} (${missing(l.missing)}). ${words(a.so)}`
          : `${what}${where} is known only in part, from traces that do not keep every occurrence: ${traces} (${missing(l.missing)}). ${words(a.so)}`
      }
      case 'late': {
        const what = list(l.aspects.map((a) => words(ASPECT.get(a)!.label)))
        const items =
          l.items.map((i) => (fr ? `${at(i.name)} à partir du ${ts(i.start)}${reason(i.why)}` : `${at(i.name)} from ${ts(i.start)}${reason(i.why)}`)).join('; ') + rest(l.total, l.items.length)
        return fr
          ? `La période examinée commence le ${ts(l.from)}, mais ce qui dirait ${what} ne commence que plus tard : ${items}. Rien ne peut être dit de l'intervalle.`
          : `The period examined starts at ${ts(l.from)}, but the records of ${what} start later: ${items}. Nothing can be said of the time between.`
      }
      case 'early': {
        const what = list(l.aspects.map((a) => words(ASPECT.get(a)!.label)))
        const items = l.items.map((i) => (fr ? `${at(i.name)} jusqu'au ${ts(i.end)}` : `${at(i.name)} until ${ts(i.end)}`)).join('; ') + rest(l.total, l.items.length)
        return fr
          ? `La période examinée va jusqu'au ${ts(l.to)}, mais ce qui dirait ${what} s'arrête avant : ${items}.`
          : `The period examined runs to ${ts(l.to)}, but the records of ${what} stop before: ${items}.`
      }
      case 'cleared': {
        const items = l.items.map((i) => (fr ? `${i.log} le ${ts(i.ts)}${by(i.by)}` : `${i.log} at ${ts(i.ts)}${by(i.by)}`)).join('; ') + rest(l.total, l.items.length)
        return fr
          ? `Des journaux de ${l.host} ont été effacés : ${items}. Ce qu'ils contenaient n'est dans les preuves que si une copie antérieure a été collectée.`
          : `Logs of ${l.host} were cleared: ${items}. What they held before is in the evidence only if an earlier copy was collected.`
      }
      case 'silent': {
        const tenant = l.items.some((i) => i.name == null)
        const items =
          l.items
            .map((i) => {
              const more = i.more ? (fr ? ` (la plus longue de ${num(i.more + 1)} interruptions)` : ` (the longest of ${num(i.more + 1)} silences)`) : ''
              return fr ? `${at(i.name)} du ${ts(i.from)} au ${ts(i.to)}${more}` : `${at(i.name)} from ${ts(i.from)} to ${ts(i.to)}${more}`
            })
            .join('; ') + rest(l.total, l.items.length)
        const other = tenant
          ? fr
            ? "alors que d'autres sources du locataire enregistraient"
            : 'while other sources of the tenant went on recording'
          : fr
            ? 'alors que la machine écrivait dans ses autres journaux'
            : 'while the machine wrote to its other logs'
        return fr
          ? `${upper(source(l.source))} : aucun enregistrement, ${other}, sur ${items}. Enregistrements supprimés, journalisation arrêtée ou export incomplet.`
          : `${upper(source(l.source))}: no record, ${other}, on ${items}. Records were removed, logging was stopped, or an export is incomplete.`
      }
      case 'dark': {
        const items = l.items.map((i) => (fr ? `${i.name} du ${ts(i.from)} au ${ts(i.to)}` : `${i.name} from ${ts(i.from)} to ${ts(i.to)}`)).join('; ') + rest(l.total, l.items.length)
        const stopped = l.items[0].stopped
        const so = stopped
          ? fr
            ? 'Un arrêt ou une mise en veille est enregistré juste avant.'
            : 'A shutdown or sleep is recorded just before.'
          : stopped === false
            ? fr
              ? "Aucun arrêt n'est enregistré juste avant : machine éteinte brutalement, ou journaux manquants."
              : 'No shutdown is recorded just before: the machine lost power, or logs are missing.'
            : fr
              ? 'Machine éteinte, ou journaux manquants : le journal System, qui le dirait, est absent du dossier.'
              : 'The machine was off, or logs are missing: the System log, which would say, is not in the case.'
        return fr ? `Aucun enregistrement, dans aucun journal : ${items}. ${so}` : `No record in any log: ${items}. ${so}`
      }
      case 'thin':
        return fr
          ? `${upper(source(l.source))} : moins de 20 enregistrements sur ${names(l.where)}. Extrait, ou journal vidé : ce qui n'y figure pas ne prouve rien.`
          : `${upper(source(l.source))}: fewer than 20 records on ${names(l.where)}. An extract, or a log that was emptied: what it does not hold proves nothing.`
      case 'more-hosts': {
        const what = {
          cleared: fr ? 'Des journaux ont aussi été effacés' : 'Logs were cleared too',
          'audit-off': fr ? "L'audit a aussi été désactivé" : 'Auditing was turned off too',
          'audit-lost': fr ? 'Le journal Security a aussi perdu des événements' : 'The Security log lost events too',
        }[l.of]
        return `${what} ${fr ? 'sur' : 'on'} ${names(l.where)}.`
      }
      case 'audit-off': {
        const items =
          l.items.map((i) => (fr ? `« ${words(i.subcategory)} » le ${ts(i.ts)}${by(i.by)}` : `"${words(i.subcategory)}" at ${ts(i.ts)}${by(i.by)}`)).join('; ') + rest(l.total, l.items.length)
        return fr
          ? `Sur ${l.host}, l'audit a été désactivé : ${items}. Le journal Security n'enregistre plus ces actions ensuite.`
          : `On ${l.host}, auditing was turned off: ${items}. The Security log does not record those actions afterwards.`
      }
      case 'audit-lost':
        return fr
          ? `Le journal Security de ${l.host} a perdu des événements ${l.full ? '(journal plein)' : ''} à partir du ${ts(l.ts)} (${num(l.count)} avis) : ils n'y ont jamais été écrits.`.replace(
              '  ',
              ' ',
            )
          : `The Security log of ${l.host} lost events ${l.full ? '(it was full) ' : ''}from ${ts(l.ts)} (${num(l.count)} notice${s(l.count)}): they were never written to it.`
      case 'tenant-audit-off': {
        const what =
          l.operation === 'Set-Mailbox'
            ? fr
              ? `L'audit de la boîte ${l.target ?? ''}`
              : `Auditing of the mailbox ${l.target ?? ''}`
            : l.operation === 'Set-MailboxAuditBypassAssociation'
              ? fr
                ? `L'audit des accès aux boîtes par ${l.target ?? 'un compte'}`
                : `Auditing of mailbox access by ${l.target ?? 'an account'}`
              : l.operation === 'Set-OrganizationConfig'
                ? fr
                  ? "L'audit des boîtes de toute l'organisation"
                  : 'Mailbox auditing of the whole organisation'
                : fr
                  ? "L'enregistrement dans le journal d'audit unifié"
                  : 'Recording to the Unified Audit Log'
        const until = l.until ? (fr ? ` et rétabli le ${ts(l.until)}` : ` and turned back on at ${ts(l.until)}`) : ''
        return fr
          ? `${what.trim()} a été désactivé le ${ts(l.ts)}${by(l.by)}${until}. L'absence d'enregistrement ${l.until ? 'entre les deux' : 'ensuite'} ne prouve rien.`
          : `${what.trim()} was turned off at ${ts(l.ts)}${by(l.by)}${until}. The absence of a record ${l.until ? 'between the two' : 'after that'} proves nothing.`
      }
      case 'quiet-accounts': {
        const what = l.aspect === 'mail-read' ? (fr ? 'consultation de message (MailItemsAccessed)' : 'message access (MailItemsAccessed)') : fr ? 'connexion' : 'sign-in'
        return fr
          ? `Aucune ${what} n'est enregistrée pour ${names(l.where)}, alors que le locataire en a pour d'autres comptes : il n'y en a pas eu, le compte n'est pas audité, ou l'export l'a laissé de côté.`
          : `No ${what} is recorded for ${names(l.where)}, though the tenant has some for other accounts: there was none, the account is not audited, or the export left it out.`
      }
      case 'reach': {
        const items =
          l.items.map((i) => (fr ? `${at(i.name)} du ${ts(i.first)} au ${ts(i.last)}${reason(i.why)}` : `${at(i.name)} from ${ts(i.first)} to ${ts(i.last)}${reason(i.why)}`)).join('; ') +
          rest(l.total, l.items.length)
        return fr ? `Les journaux couvrent ${items}. Rien n'est affirmé en dehors de ces dates.` : `The logs cover ${items}. Nothing is said of what happened outside those dates.`
      }
      case 'no-host':
        return fr
          ? `${num(l.rows)} ligne${s(l.rows)} ne nomme${l.rows > 1 ? 'nt' : ''} aucune machine et ne compte${l.rows > 1 ? 'nt' : ''} pour aucun hôte.`
          : `${num(l.rows)} row${s(l.rows)} name${l.rows === 1 ? 's' : ''} no computer and count${l.rows === 1 ? 's' : ''} for no host.`
      case 'cut':
        return fr
          ? 'Le dossier contient plus de journaux que la carte de couverture ne peut en lire : elle est incomplète.'
          : 'The case holds more logs than the coverage map reads: the map is incomplete.'
    }
  }

  const collect = (c: CollectItem) => {
    const src = SOURCE.get(c.source)!
    const where = c.where ? (fr ? ` sur ${names(c.where)}` : ` on ${names(c.where)}`) : ''
    const labels = list(c.aspects.map((a) => words(ASPECT.get(a)!.label)))
    const what =
      c.kind === 'enable'
        ? fr
          ? upper(`${where.trim()}, activer : ${words(c.need!.enable!)}`)
          : upper(`${where.trim()}, turn on: ${words(c.need!.enable!)}`)
        : c.kind === 'extend'
          ? fr
            ? `${upper(words(src.label))}${where}, depuis le début de la période : ${words(src.collect)}`
            : `${upper(words(src.label))}${where}, from the start of the period: ${words(src.collect)}`
          : `${upper(words(src.label))}${where}: ${words(src.collect)}`.replace(': ', fr ? ' : ' : ': ')
    const why =
      c.kind === 'enable'
        ? fr
          ? `Pour la suite : le passé ne se récupère pas. Aide à savoir ${labels}.`
          : `For what comes next: the past cannot be recovered. Helps tell ${labels}.`
        : fr
          ? `Aide à savoir ${labels}.`
          : `Helps tell ${labels}.`
    const when =
      c.before != null
        ? fr
          ? `avant le ${day(c.before)} : le début de la période expire ensuite`
          : `before ${day(c.before)}: the start of the period expires then`
        : c.since != null
          ? c.gone
            ? fr
              ? `la période n'est plus conservée par défaut (rien d'antérieur au ${day(c.since)}) : une copie archivée, s'il y en a une`
              : `the period is no longer kept by default (nothing older than ${day(c.since)}): an archived copy, if there is one`
            : fr
              ? `rien d'antérieur au ${day(c.since)} n'est encore conservé par défaut`
              : `nothing older than ${day(c.since)} is still kept by default`
          : ''
    return { what, why, when }
  }

  const period = (p: Period | null): string =>
    !p
      ? fr
        ? "Aucune période n'est fixée et aucun constat n'est daté : la carte montre tout ce que les preuves couvrent."
        : 'No period is set and no finding has a time: the map shows all the evidence covers.'
      : fr
        ? `Période examinée : du ${ts(p.from)} au ${ts(p.to)}, ${p.by === 'analyst' ? "fixée par l'analyste" : 'du premier au dernier constat de gravité moyenne ou plus'}.`
        : `Period examined: ${ts(p.from)} to ${ts(p.to)}, ${p.by === 'analyst' ? 'set by the analyst' : 'from the first to the last finding of medium severity or more'}.`

  const cell = (a: AspectState) => {
    const word =
      a.level === 'na'
        ? fr
          ? 'sans objet'
          : 'not asked'
        : a.level === 'full'
          ? fr
            ? 'enregistré'
            : 'recorded'
          : a.level === 'part'
            ? fr
              ? 'en partie'
              : 'in part'
            : fr
              ? 'non enregistré'
              : 'not recorded'
    const cuts: string[] = []
    if (a.late && a.first != null) cuts.push(fr ? `depuis le ${ts(a.first)}` : `from ${ts(a.first)}`)
    if (a.early && a.last != null) cuts.push(fr ? `jusqu'au ${ts(a.last)}` : `until ${ts(a.last)}`)
    const from = a.by.length ? (fr ? `D'après : ${list(a.by.map(source))}.` : `From: ${list(a.by.map(source))}.`) : ''
    const lack = a.missing.length ? `${upper(missing(a.missing))}.` : ''
    return { word, note: cuts.join(', '), why: [from, lack].filter(Boolean).join(' ') }
  }

  const report = (m: CoverageMap): ReportCoverage => {
    const row = (name: string, aspects: AspectState[], held: { first: number | null; last: number | null }[]) => {
      const of = (level: AspectState['level']) =>
        upper(
          aspects
            .filter((a) => a.level === level)
            .map((a) => {
              const { note } = cell(a)
              return words(ASPECT.get(a.aspect)!.label) + (note ? ` (${note})` : '')
            })
            .join('; '),
        ) || '–'
      const dated = held.filter((h) => h.first != null && h.last != null)
      const span = dated.length ? `${ts(Math.min(...dated.map((h) => h.first!)))} – ${ts(Math.max(...dated.map((h) => h.last!)))}` : '–'
      return [name, span, of('full'), of('part'), of('none')]
    }
    const left = m.hosts.length - REPORT_HOSTS
    const more = m.collect.length - REPORT_COLLECT
    return {
      intro: `${fr ? "Ce que les preuves du dossier permettent d'établir, par machine et pour Microsoft 365. Ce qui n'a pas été enregistré ne peut être ni constaté ni exclu." : 'What the evidence of the case can establish, for each host and for Microsoft 365. What was not recorded can be neither found nor ruled out.'} ${period(m.period)}`,
      head: fr ? ['Machine', 'Période couverte (UTC)', 'Enregistré', 'En partie', 'Non enregistré'] : ['Host', 'Period covered (UTC)', 'Recorded', 'In part', 'Not recorded'],
      rows: [...m.hosts.slice(0, REPORT_HOSTS).map((h) => row(h.name, h.aspects, h.held)), ...(m.tenant ? [row('Microsoft 365', m.tenant.aspects, m.tenant.held)] : [])],
      left: left > 0 ? (fr ? `${num(left)} autre${s(left)} machine${s(left)} dans la page Coverage du dossier.` : `${num(left)} more host${s(left)} on the case's Coverage page.`) : '',
      collectTitle: fr ? 'À collecter ou à activer ensuite' : 'To collect or turn on next',
      collectHead: fr ? ['Quoi et où', 'Pourquoi', 'Délai'] : ['What and where', 'Why', 'Time limit'],
      collect: m.collect.slice(0, REPORT_COLLECT).map((c) => {
        const x = collect(c)
        return [x.what, x.why, x.when || '–']
      }),
      collectLeft: more > 0 ? (fr ? `${num(more)} autre${s(more)} dans la page Coverage du dossier.` : `${num(more)} more on the case's Coverage page.`) : '',
    }
  }

  return {
    cell,
    report,
    more: (n) => (fr ? `${num(n)} autre${s(n)} limite${s(n)} dans la page Coverage du dossier.` : `${num(n)} more limit${s(n)} on the case's Coverage page.`),
    words,
    list,
    or,
    num,
    names,
    missing,
    limit,
    collect,
    period,
  }
}

const EN = build('en')
const FR = build('fr')
export const coverageText = (language: ReportLanguage | undefined): Language => (language === 'fr' ? FR : EN)
