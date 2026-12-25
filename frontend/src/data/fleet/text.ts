/** The words of the host checks: the page reads them in English, the export in the language of the case's report. */
import type { Boot, Exposure, FixResult, Gap, HostResult, Step, TraceResult, Verdict } from './assess'
import { say, type HostCheck, type Lang, type SourceKind } from './checks'

type Time = (ms: number) => string

interface Words {
  verdict: Record<Verdict, string>
  verdictMeans: Record<Verdict, string>
  source: Record<SourceKind, string>
  /** the same, as something to go and get */
  collect: Partial<Record<SourceKind, string>>
  columns: { host: string; verdict: string; exposure: string; fix: string; traces: string; blind: string; next: string }
  noRole: string
  exposure: Record<Exposure['reason'], string>
  fix: (f: FixResult, day: Time) => string
  boot: (b: Boot | null, restarted: FixResult['restarted'], day: Time, time: Time, released: number) => string
  trace: (t: TraceResult, num: (n: number) => string) => string
  read: (r: TraceResult['read'][number], time: Time, num: (n: number) => string) => string
  gap: (g: Gap, time: Time) => string
  noTrace: (checked: number, all: number) => string
  noneIn: string
  notChecked: string
  notCheckedList: (processes: number) => string
  leads: (n: number) => string
  missing: (names: string[]) => string
  unread: (file: string, reason: string) => string
  step: (s: Step) => string
  noStep: string
  guessed: string
  report: {
    title: string
    released: string
    packages: string
    counts: string
    evidence: string
    detail: string
    limits: string
    limitsText: string[]
    file: string
    record: string
    when: string
    sources: string
    made: string
    utc: string
    dismissed: string
    more: (n: number) => string
  }
}

const joined = (xs: string[], and: string) => (xs.length < 2 ? (xs[0] ?? '') : `${xs.slice(0, -1).join(', ')} ${and} ${xs.at(-1)}`)
const os = (f: FixResult) => f.os?.replace(/^Microsoft /, '') ?? ''
const ranges = (b: Boot, time: Time, or: string) => b.ranges.map((r) => (r.to - r.from > 0 && Number.isFinite(r.to) ? time((r.from + r.to) / 2) : time(r.from))).join(` ${or} `)

const en: Words = {
  verdict: { traces: 'Traces found', exposed: 'Exposed', unknown: 'Unknown', confirm: 'Fix to confirm', fixed: 'Fix active', 'not-concerned': 'Not concerned' },
  verdictMeans: {
    traces: 'A strong trace of an attack was found and has to be read first.',
    exposed: 'The role is there and the fix is missing, or installed but not active yet.',
    unknown: 'The package does not hold what is needed to tell.',
    confirm: 'An update is installed, but the package does not show that it is enough or that Windows restarted after it.',
    fixed: 'The fix is installed and active. It does not say what happened before.',
    'not-concerned': 'The list that would name the role was read whole and does not name it.',
  },
  source: {
    system: 'system information',
    process: 'process list',
    service: 'service list',
    task: 'scheduled tasks',
    connection: 'network connections',
    account: 'users and groups',
    autorun: 'autoruns',
    program: 'installed programs',
    'temp-files': 'temporary folder listings',
    defender: 'Defender logs',
    'security-log': 'Security log',
    'system-log': 'System log',
    'process-audit': 'process creation records (4688)',
    'object-audit': 'file access records (4663)',
    sysmon: 'Sysmon log',
    edr: 'Defender for Endpoint timeline',
    'iis-log': 'IIS logs',
  },
  collect: {
    'iis-log': 'Collect the IIS logs since the fix came out (inetpub\\logs\\LogFiles).',
    'process-audit': 'Export the Defender for Endpoint timeline of this host: process creation was not recorded in its Security log.',
  },
  columns: { host: 'Host', verdict: 'Status', exposure: 'Exposure', fix: 'Fix and restart', traces: 'Traces', blind: 'What the package cannot show', next: 'Next step' },
  noRole: 'Role not found',
  exposure: {
    found: '',
    absent: 'Not in the service list, which was read whole.',
    'not-read': 'Unknown: the package has no list to look for the role in.',
    'read-in-part': 'Unknown: the list was read only in part and does not name the role.',
  },
  fix: (f, day) => {
    const kb = joined(f.installed, 'and')
    switch (f.reason) {
      case 'none-exists':
        return `${os(f)}: no fix is published for this version.`
      case 'no-system':
        return 'Unknown: no system information in the package.'
      case 'no-update-list':
        return 'Unknown: the system information lists no installed update.'
      case 'build-not-listed':
        return `Unknown: the check lists no fix for ${os(f) || 'this version'} (build ${f.build}).`
      case 'list-outdated':
        return `Unknown: ${f.wanted.length > 1 ? `none of ${joined(f.wanted, 'or')} is` : `${f.wanted[0]} is not`} listed, but a later update may carry the fix under another number.`
      case 'collected-before':
        return `Unknown: the package dates from ${day(f.collected!)}, before the fix came out.`
      case 'not-listed':
        return `Missing: ${f.wanted.length > 1 ? `none of ${joined(f.wanted, 'or')} is` : `${f.wanted[0]} is not`} in the installed updates.`
      default:
        return f.state === 'active'
          ? `${kb} installed and active.`
          : f.state === 'inactive'
            ? `${kb} installed but not active: Windows has not restarted since.`
            : f.state === 'order-unknown'
              ? `${kb} installed, before or after the last start: the package does not say.`
              : `${kb} installed.`
    }
  },
  boot: (b, restarted, day, time, released) =>
    !b
      ? 'Last start unknown.'
      : `Last start ${ranges(b, time, 'or')}, ${restarted === 'since' ? 'after' : restarted === 'before' ? 'before' : 'which may be before or after'} the fix came out on ${day(released)}.`,
  trace: (t, num) => `${say(t.title)}: ${num(t.count)}`,
  read: (r, time, num) => `${en.source[r.kind]}, ${num(r.rows)} ${r.rows === 1 ? 'record' : 'records'}${r.from != null && r.to != null ? ` from ${time(r.from)} to ${time(r.to)}` : ''}`,
  gap: (g, time) =>
    g.kind === 'starts-late'
      ? `The ${en.source[g.source]} start${/s$|\)$/.test(en.source[g.source]) ? '' : 's'} on ${time(g.from)}: what happened between the fix coming out and then is not in the package.`
      : g.kind === 'partial'
        ? `The ${en.source[g.source]} were read only in part: ${g.reason}.`
        : g.kind === 'too-many'
          ? 'Too many records to test them all: there may be more than shown.'
          : `The ${en.source[g.source]} shows only the moment of collection.`,
  noTrace: (checked, all) => (checked ? `None seen by ${checked} of ${all} tests` : 'Not checked: nothing to look in'),
  noneIn: 'none seen in',
  notChecked: 'Not checked: the package has none of what this test reads',
  notCheckedList: (n) => `Not checked over time: only the ${n} processes running at collection were listed, and none matched`,
  leads: (n) => `${n} to read`,
  missing: (names) => `Not in the package: ${joined(names, 'and')}.`,
  unread: (file, reason) => `${file} was not read: ${reason}.`,
  step: (s) => {
    switch (s.kind) {
      case 'investigate':
        return 'Read the traces found and treat the host as compromised until they are explained.'
      case 'read-leads':
        return 'Read the leads and set aside those that are normal here.'
      case 'install':
        return `Install ${joined(s.kb, 'or')}${s.kb.length > 1 ? ', whichever applies' : ''}, then restart.`
      case 'no-fix':
        return 'Take the host off the network or replace it: no fix is published for its Windows version.'
      case 'restart':
        return `Restart to activate ${joined(s.kb, 'and')}.`
      case 'confirm-order':
        return `Compare the installation date of ${joined(s.kb, 'and')} (Get-HotFix) with the last start, and restart if the update is newer.`
      case 'confirm-fix':
        return say(s.text)
      case 'find-updates':
        return `List the installed updates on the host (Get-HotFix)${s.kb.length ? ` and look for ${joined(s.kb, 'or')} or a later cumulative update` : " and check them against the vendor's advisory"}.`
      case 'collect-again':
        return 'Collect a new package: this one is older than the fix.'
      case 'find-role':
        return 'Check on the host whether the role is installed.'
      case 'collect':
        return en.collect[s.source] ?? `Collect the ${en.source[s.source]}.`
    }
  },
  noStep: 'Nothing for this vulnerability.',
  guessed: "name taken from the package's file name",
  report: {
    title: 'Host check',
    released: 'fix published on',
    packages: 'packages',
    counts: 'hosts',
    evidence: 'Evidence',
    detail: 'Host by host',
    limits: 'Limits',
    limitsText: [
      'A package shows one moment of a host. That no trace was seen does not show that the host was not attacked.',
      '"Unknown" means that the evidence needed to answer is missing or was read only in part.',
      '"Fix active" says nothing of what happened between the publication of the flaw and the installation of the fix.',
    ],
    file: 'File',
    record: 'Record',
    when: 'Time',
    sources: 'References',
    made: 'Made with REMN on',
    utc: 'Times are UTC.',
    dismissed: 'Set aside by the analyst',
    more: (n) => `and ${n} more`,
  },
}

const fr: Words = {
  verdict: { traces: 'Traces trouvées', exposed: 'Exposé', unknown: 'Inconnu', confirm: 'Correctif à confirmer', fixed: 'Correctif actif', 'not-concerned': 'Non concerné' },
  verdictMeans: {
    traces: "Une trace forte d'attaque a été trouvée ; elle est à lire en premier.",
    exposed: 'Le rôle est présent et le correctif manque, ou il est installé mais pas encore actif.',
    unknown: "Le paquet ne contient pas ce qu'il faut pour répondre.",
    confirm: "Une mise à jour est installée, mais le paquet ne montre pas qu'elle suffit ou que Windows a redémarré ensuite.",
    fixed: "Le correctif est installé et actif. Cela ne dit rien de ce qui s'est passé avant.",
    'not-concerned': 'La liste où le rôle figurerait a été lue en entier et ne le contient pas.',
  },
  source: {
    system: 'informations système',
    process: 'liste des processus',
    service: 'liste des services',
    task: 'tâches planifiées',
    connection: 'connexions réseau',
    account: 'utilisateurs et groupes',
    autorun: 'démarrages automatiques',
    program: 'programmes installés',
    'temp-files': 'contenu des dossiers temporaires',
    defender: 'journaux Defender',
    'security-log': 'journal Sécurité',
    'system-log': 'journal Système',
    'process-audit': 'créations de processus (4688)',
    'object-audit': 'accès aux fichiers (4663)',
    sysmon: 'journal Sysmon',
    edr: 'chronologie Defender for Endpoint',
    'iis-log': 'journaux IIS',
  },
  collect: {
    'iis-log': 'Récupérer les journaux IIS depuis la publication du correctif (inetpub\\logs\\LogFiles).',
    'process-audit': "Exporter la chronologie Defender for Endpoint de ce serveur : son journal Sécurité n'enregistre pas les créations de processus.",
  },
  columns: { host: 'Serveur', verdict: 'Statut', exposure: 'Exposition', fix: 'Correctif et redémarrage', traces: 'Traces', blind: 'Ce que le paquet ne montre pas', next: 'À faire' },
  noRole: 'Rôle absent',
  exposure: {
    found: '',
    absent: 'Absent de la liste des services, lue en entier.',
    'not-read': 'Inconnu : le paquet ne contient aucune liste où chercher le rôle.',
    'read-in-part': "Inconnu : la liste n'a été lue qu'en partie et ne nomme pas le rôle.",
  },
  fix: (f, day) => {
    const kb = joined(f.installed, 'et')
    switch (f.reason) {
      case 'none-exists':
        return `${os(f)} : aucun correctif n'est publié pour cette version.`
      case 'no-system':
        return 'Inconnu : pas d’informations système dans le paquet.'
      case 'no-update-list':
        return 'Inconnu : les informations système ne listent aucune mise à jour.'
      case 'build-not-listed':
        return `Inconnu : le contrôle ne connaît pas de correctif pour ${os(f) || 'cette version'} (build ${f.build}).`
      case 'list-outdated':
        return `Inconnu : ${joined(f.wanted, 'et')} ${f.wanted.length > 1 ? "n'apparaissent" : "n'apparaît"} pas, mais une mise à jour plus récente peut contenir le correctif sous un autre numéro.`
      case 'collected-before':
        return `Inconnu : le paquet date du ${day(f.collected!)}, avant la publication du correctif.`
      case 'not-listed':
        return f.wanted.length > 1 ? `Manquant : aucune mise à jour parmi ${joined(f.wanted, 'et')} n'est installée.` : `Manquant : ${f.wanted[0]} n'est pas installée.`
      default:
        return f.state === 'active'
          ? `${kb} installé et actif.`
          : f.state === 'inactive'
            ? `${kb} installé mais inactif : Windows n'a pas redémarré depuis.`
            : f.state === 'order-unknown'
              ? `${kb} installé, avant ou après le dernier démarrage : le paquet ne le dit pas.`
              : `${kb} installé.`
    }
  },
  boot: (b, restarted, day, time, released) =>
    !b
      ? 'Dernier démarrage inconnu.'
      : `Dernier démarrage le ${ranges(b, time, 'ou')}, ${restarted === 'since' ? 'après' : restarted === 'before' ? 'avant' : 'peut-être avant, peut-être après'} la publication du correctif le ${day(released)}.`,
  trace: (t, num) => `${say(t.title, 'fr')} : ${num(t.count)}`,
  read: (r, time, num) => `${fr.source[r.kind]}, ${num(r.rows)} ${r.rows < 2 ? 'enregistrement' : 'enregistrements'}${r.from != null && r.to != null ? ` du ${time(r.from)} au ${time(r.to)}` : ''}`,
  gap: (g, time) =>
    g.kind === 'starts-late'
      ? `Début des données (${fr.source[g.source]}) le ${time(g.from)} : ce qui s'est passé entre la publication du correctif et cette date n'est pas dans le paquet.`
      : g.kind === 'partial'
        ? `Lecture partielle (${fr.source[g.source]}) : ${g.reason}.`
        : g.kind === 'too-many'
          ? "Trop d'enregistrements pour tous les tester : il peut y en avoir plus que ceux affichés."
          : `Une photo au moment de la collecte seulement (${fr.source[g.source]}).`,
  noTrace: (checked, all) => (checked ? `Rien vu par ${checked} tests sur ${all}` : 'Non vérifié : rien à examiner'),
  noneIn: 'rien vu dans',
  notChecked: "Non vérifié : le paquet n'a rien de ce que ce test lit",
  notCheckedList: (n) => `Non vérifié dans la durée : seuls les ${n} processus en cours à la collecte étaient listés, aucun ne correspond`,
  leads: (n) => `${n} à lire`,
  missing: (names) => `Absents du paquet : ${joined(names, 'et')}.`,
  unread: (file, reason) => `${file} n'a pas été lu : ${reason}.`,
  step: (s) => {
    switch (s.kind) {
      case 'investigate':
        return "Lire les traces trouvées et considérer le serveur comme compromis tant qu'elles ne sont pas expliquées."
      case 'read-leads':
        return 'Lire les indices et écarter ceux qui sont normaux ici.'
      case 'install':
        return `Installer ${joined(s.kb, 'ou')}${s.kb.length > 1 ? ' selon le cas' : ''}, puis redémarrer.`
      case 'no-fix':
        return "Isoler ou remplacer le serveur : aucun correctif n'est publié pour sa version de Windows."
      case 'restart':
        return `Redémarrer pour activer ${joined(s.kb, 'et')}.`
      case 'confirm-order':
        return `Comparer la date d'installation de ${joined(s.kb, 'et')} (Get-HotFix) au dernier démarrage, et redémarrer si la mise à jour est plus récente.`
      case 'confirm-fix':
        return say(s.text, 'fr')
      case 'find-updates':
        return `Lister les mises à jour du serveur (Get-HotFix)${s.kb.length ? ` et chercher ${joined(s.kb, 'ou')} ou un cumulatif plus récent` : " et les comparer à l'avis de l'éditeur"}.`
      case 'collect-again':
        return 'Collecter un nouveau paquet : celui-ci est antérieur au correctif.'
      case 'find-role':
        return 'Vérifier sur le serveur si le rôle est installé.'
      case 'collect':
        return fr.collect[s.source] ?? `Récupérer : ${fr.source[s.source]}.`
    }
  },
  noStep: 'Rien pour cette vulnérabilité.',
  guessed: 'nom tiré du nom de fichier du paquet',
  report: {
    title: 'Contrôle des serveurs',
    released: 'correctif publié le',
    packages: 'paquets',
    counts: 'serveurs',
    evidence: 'Preuves',
    detail: 'Serveur par serveur',
    limits: 'Limites',
    limitsText: [
      "Un paquet montre un serveur à un instant donné. L'absence de trace ne prouve pas l'absence d'attaque.",
      "« Inconnu » signifie que l'élément nécessaire manque ou n'a été lu qu'en partie.",
      "« Correctif actif » ne dit rien de ce qui s'est passé entre la publication de la faille et l'installation du correctif.",
    ],
    file: 'Fichier',
    record: 'Enregistrement',
    when: 'Heure',
    sources: 'Références',
    made: 'Produit avec REMN le',
    utc: 'Les heures sont en UTC.',
    dismissed: "Écarté par l'analyste",
    more: (n) => `et ${n} de plus`,
  },
}

export const words = (lang: Lang): Words => (lang === 'fr' ? fr : en)

/** One host's cells as lines of text: what the table, the CSV and the report print. */
export interface Cells {
  exposure: string[]
  fix: string[]
  traces: string[]
  blind: string[]
  next: string[]
}

export function cells(check: HostCheck, r: HostResult, lang: Lang, fmt: { day: Time; time: Time; num: (n: number) => string }): Cells {
  const w = words(lang)
  const found = r.traces.filter((t) => t.state === 'found')
  const checked = r.traces.filter((t) => t.state === 'none').length
  const none = r.exposure.state === 'no'
  const gaps = [...new Set(r.traces.flatMap((t) => t.gaps.map((g) => w.gap(g, fmt.time))))]
  const name = (k: SourceKind) => w.source[k]
  return {
    exposure:
      r.exposure.state === 'yes' ? [say(check.role, lang), ...r.exposure.tests.map((t) => say(t.title, lang))] : none ? [w.noRole, w.exposure[r.exposure.reason]] : [w.exposure[r.exposure.reason]],
    fix: [
      w.fix(r.fix, fmt.day),
      ...(r.fix.confirm ? [say(r.fix.confirm, lang)] : []),
      ...(r.fix.reason === 'no-system' && !r.fix.boot ? [] : [w.boot(r.fix.boot, r.fix.restarted, fmt.day, fmt.time, check.released)]),
    ],
    traces: [...found.map((t) => w.trace({ ...t, title: say(t.title, lang) }, fmt.num)), w.noTrace(checked, r.traces.length)],
    blind: [
      ...(r.missing.length ? [w.missing(r.missing.map(name))] : []),
      ...r.blind.map((b) => `${say(b.title, lang)}. ${say(b.effect, lang)}`),
      ...gaps,
      ...(r.exposure.state === 'yes' && check.note ? [say(check.note, lang)] : []),
      ...r.unread.map((u) => w.unread(u.file, u.reason)),
    ],
    next: r.steps.length ? [...r.steps.map(w.step), ...(r.verdict === 'traces' && check.ifCompromised ? [say(check.ifCompromised, lang)] : [])] : [w.noStep],
  }
}
