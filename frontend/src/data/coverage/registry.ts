/**
 * The kinds of evidence the coverage map knows, and what each lets an analyst say.
 *
 * To add a kind of evidence: one entry in SOURCES (how its rows are recognised, how to collect it),
 * then its id in the `full` or `part` needs of the ASPECTS it can answer. Nothing else changes: the
 * map, the limits, the report and the collection list all read these two tables.
 */
import { MDE_SOURCE } from './scan'

/** A text in the two languages of the report; the interface prints the English. */
export interface Words {
  en: string
  fr: string
}
export type Scope = 'host' | 'tenant'
export type Role = 'web' | 'dc'

export interface SourceDef {
  id: string
  scope: Scope
  label: Words
  /** how its rows are recognised: any of these is enough (case-insensitive) */
  channels?: string[]
  channelPrefixes?: string[]
  categories?: string[]
  categoryPrefixes?: string[]
  /** a log a running machine or tenant writes to all day: hours of silence that mean something while others go on */
  steadyHours?: number
  /** how to collect it */
  collect: Words
  /** days the service keeps it, for what expires; the longest a standard licence gives */
  keepsDays?: number
}

/** What a source must hold to answer: some event ids of a log, or any row. */
export interface Need {
  source: string
  events?: number[]
  /** the cloud operations it must hold: an audit log can hold Exchange records and not one MailItemsAccessed */
  operations?: string[]
  /**
   * 'beyond': processes past those of Windows' own start; 'commands': with a command line; 'verbose':
   * script blocks past the suspicious ones; 'token': sign-ins the user took no part in
   */
  when?: 'beyond' | 'commands' | 'verbose' | 'token'
  /** a running machine writes these all the time: a log without any did not record them */
  constant?: boolean
  /** what to turn on when the log is there and these records are not */
  enable?: Words
}

export interface AspectDef {
  id: string
  scope: Scope
  /** completes "… cannot be told from the evidence" */
  label: Words
  /** the column head of the map */
  short: Words
  /** records of each occurrence: any one answers */
  full: Need[]
  /** traces that answer in part */
  part: Need[]
  weight: 'high' | 'medium' | 'low'
  /** what the absence means for a result that found nothing */
  so: Words
  /** the sources to collect next, best first */
  collect: string[]
  /** asked only of a host with this role */
  role?: Role
  /** said only when this other aspect is fully answered (it would repeat it otherwise) */
  after?: string
}

const w = (en: string, fr: string): Words => ({ en, fr })
const SYSMON = 'Microsoft-Windows-Sysmon/Operational'
const POWERSHELL = 'Microsoft-Windows-PowerShell/Operational'
const snapshot = (id: string, category: string | string[], label: Words, collect: Words): SourceDef => ({
  id,
  scope: 'host',
  categories: [category].flat().map((c) => `collection:${c}`),
  label,
  collect,
})

export const SOURCES: SourceDef[] = [
  // ---- a Windows host
  {
    id: 'security',
    scope: 'host',
    channels: ['Security'],
    steadyHours: 24,
    label: w('Security log', 'journal Security'),
    collect: w('wevtutil epl Security Security.evtx, as administrator, with any archived Security logs', 'wevtutil epl Security Security.evtx, en administrateur, avec les journaux Security archivés'),
  },
  {
    id: 'system',
    scope: 'host',
    channels: ['System'],
    steadyHours: 48,
    label: w('System log', 'journal System'),
    collect: w('wevtutil epl System System.evtx', 'wevtutil epl System System.evtx'),
  },
  {
    id: 'sysmon',
    scope: 'host',
    channels: [SYSMON],
    steadyHours: 24,
    label: w('Sysmon log', 'journal Sysmon'),
    collect: w(`wevtutil epl ${SYSMON} Sysmon.evtx, where Sysmon is installed`, `wevtutil epl ${SYSMON} Sysmon.evtx, si Sysmon est installé`),
  },
  {
    id: 'mde',
    scope: 'host',
    channels: [MDE_SOURCE],
    label: w('Defender for Endpoint timeline', 'chronologie Defender for Endpoint'),
    collect: w(
      'if the device is onboarded, its Timeline in the Defender portal, exported for the whole period',
      "si l'appareil est intégré, sa chronologie dans le portail Defender, exportée sur toute la période",
    ),
    keepsDays: 180,
  },
  {
    id: 'powershell',
    scope: 'host',
    channels: [POWERSHELL, 'PowerShellCore/Operational', 'Windows PowerShell'],
    label: w('PowerShell logs', 'journaux PowerShell'),
    collect: w(`wevtutil epl ${POWERSHELL} PowerShell.evtx, and the "Windows PowerShell" log`, `wevtutil epl ${POWERSHELL} PowerShell.evtx, et le journal « Windows PowerShell »`),
  },
  {
    id: 'task-scheduler',
    scope: 'host',
    channels: ['Microsoft-Windows-TaskScheduler/Operational'],
    label: w('Task Scheduler log', 'journal du planificateur de tâches'),
    collect: w('wevtutil epl Microsoft-Windows-TaskScheduler/Operational Tasks.evtx', 'wevtutil epl Microsoft-Windows-TaskScheduler/Operational Tasks.evtx'),
  },
  {
    id: 'rdp',
    scope: 'host',
    channelPrefixes: ['Microsoft-Windows-TerminalServices-', 'Microsoft-Windows-RemoteDesktopServices-'],
    label: w('Remote Desktop logs', 'journaux du Bureau à distance'),
    collect: w('the Microsoft-Windows-TerminalServices-* logs', 'les journaux Microsoft-Windows-TerminalServices-*'),
  },
  {
    id: 'defender',
    scope: 'host',
    channels: ['Microsoft-Windows-Windows Defender/Operational'],
    categories: ['collection:defender'],
    label: w('Defender Antivirus logs', "journaux de l'antivirus Defender"),
    collect: w(
      'the "Microsoft-Windows-Windows Defender/Operational" log and MPLog (C:\\ProgramData\\Microsoft\\Windows Defender\\Support)',
      'le journal « Microsoft-Windows-Windows Defender/Operational » et MPLog (C:\\ProgramData\\Microsoft\\Windows Defender\\Support)',
    ),
  },
  {
    id: 'dns-client',
    scope: 'host',
    channels: ['Microsoft-Windows-DNS-Client/Operational'],
    label: w('DNS Client log', 'journal du client DNS'),
    collect: w('the Microsoft-Windows-DNS-Client/Operational log, where it is on', "le journal Microsoft-Windows-DNS-Client/Operational, s'il est activé"),
  },
  {
    id: 'web',
    scope: 'host',
    channelPrefixes: ['IIS', 'Web access', 'Apache', 'nginx', 'HTTPERR', 'Tomcat'],
    categoryPrefixes: ['collection:iis', 'collection:web', 'web access', 'web server'],
    label: w('web server logs', 'journaux du serveur web'),
    collect: w(
      'the access logs of every site: C:\\inetpub\\logs\\LogFiles for IIS (and HTTPERR in C:\\Windows\\System32\\LogFiles), the access and error logs for Apache or nginx',
      "les journaux d'accès de chaque site : C:\\inetpub\\logs\\LogFiles pour IIS (et HTTPERR dans C:\\Windows\\System32\\LogFiles), les journaux access et error pour Apache ou nginx",
    ),
  },
  snapshot('prefetch', 'prefetch', w('Prefetch', 'Prefetch'), w('C:\\Windows\\Prefetch (off by default on Windows Server)', 'C:\\Windows\\Prefetch (désactivé par défaut sur Windows Server)')),
  snapshot(
    'amcache',
    'amcache',
    w('Amcache', 'Amcache'),
    w('C:\\Windows\\appcompat\\Programs\\Amcache.hve with its .LOG files', 'C:\\Windows\\appcompat\\Programs\\Amcache.hve avec ses fichiers .LOG'),
  ),
  snapshot('shimcache', 'shimcache', w('ShimCache', 'ShimCache'), w('the SYSTEM registry hive', 'la ruche de registre SYSTEM')),
  snapshot('bam', ['bam', 'userassist'], w('BAM and UserAssist', 'BAM et UserAssist'), w("the SYSTEM hive and each user's NTUSER.DAT", 'la ruche SYSTEM et le NTUSER.DAT de chaque utilisateur')),
  snapshot(
    'srum',
    'sru',
    w('SRUM', 'SRUM'),
    w('C:\\Windows\\System32\\sru\\SRUDB.dat (bytes sent by each program, about 30 days)', 'C:\\Windows\\System32\\sru\\SRUDB.dat (octets envoyés par chaque programme, environ 30 jours)'),
  ),
  snapshot('ps-history', 'powershell-history', w('PowerShell history', 'historique PowerShell'), w("each user's ConsoleHost_history.txt", 'le ConsoleHost_history.txt de chaque utilisateur')),
  snapshot('processes', 'process', w('process list', 'liste des processus'), w('the list of running processes', 'la liste des processus en cours')),
  snapshot('connections', ['connection', 'smb-session'], w('connection list', 'liste des connexions réseau'), w('netstat -ano', 'netstat -ano')),
  snapshot('services', 'service', w('service list', 'liste des services'), w('the list of services', 'la liste des services')),
  snapshot('tasks', 'task', w('scheduled task list', 'liste des tâches planifiées'), w('C:\\Windows\\System32\\Tasks', 'C:\\Windows\\System32\\Tasks')),
  snapshot(
    'registry',
    ['autorun', 'registry'],
    w('autoruns and registry', 'démarrage automatique et registre'),
    w('the SYSTEM and SOFTWARE hives and each NTUSER.DAT, or Autoruns output', 'les ruches SYSTEM et SOFTWARE et chaque NTUSER.DAT, ou la sortie d’Autoruns'),
  ),
  snapshot('mft', ['mft', 'file'], w('$MFT and file lists', '$MFT et listes de fichiers'), w('the $MFT', 'la $MFT')),
  snapshot('usn', 'usn', w('USN journal', 'journal USN'), w('$Extend\\$UsnJrnl:$J (often a few days only)', '$Extend\\$UsnJrnl:$J (souvent quelques jours seulement)')),
  // ---- a Microsoft 365 tenant
  {
    id: 'entra-signin',
    scope: 'tenant',
    channels: ['Entra SignIn'],
    steadyHours: 24,
    label: w('Entra sign-in logs', 'journaux de connexion Entra'),
    collect: w(
      'Entra sign-in logs, interactive and non-interactive, from the admin centre or Get-MgAuditLogSignIn (kept 7 days without a P1 or P2 licence, 30 with one)',
      "les journaux de connexion Entra, interactifs et non interactifs, depuis le centre d'administration ou Get-MgAuditLogSignIn (conservés 7 jours sans licence P1 ou P2, 30 avec)",
    ),
    keepsDays: 30,
  },
  {
    id: 'entra-audit',
    scope: 'tenant',
    channels: ['Entra Audit'],
    label: w('Entra audit log', "journal d'audit Entra"),
    collect: w('the Entra directory audit log (kept 7 days without a P1 or P2 licence, 30 with one)', "le journal d'audit de l'annuaire Entra (conservé 7 jours sans licence P1 ou P2, 30 avec)"),
    keepsDays: 30,
  },
  {
    id: 'ual-entra',
    scope: 'tenant',
    categories: ['M365 Entra'],
    label: w('Unified Audit Log (Entra)', 'journal d’audit unifié (Entra)'),
    collect: w(
      'the Unified Audit Log, for every workload and operation (kept 180 days, a year for Entra, Exchange and SharePoint with Audit Premium)',
      "le journal d'audit unifié, pour toutes les charges de travail et opérations (conservé 180 jours, un an pour Entra, Exchange et SharePoint avec Audit Premium)",
    ),
    keepsDays: 180,
  },
  {
    id: 'ual-exchange',
    scope: 'tenant',
    categories: ['M365 Exchange'],
    label: w('Unified Audit Log (Exchange)', 'journal d’audit unifié (Exchange)'),
    collect: w(
      'the Unified Audit Log for Exchange, every record type and operation (kept 180 days, a year with Audit Premium)',
      "le journal d'audit unifié pour Exchange, tous types d'enregistrement et opérations (conservé 180 jours, un an avec Audit Premium)",
    ),
    keepsDays: 180,
  },
  {
    id: 'ual-files',
    scope: 'tenant',
    categories: ['M365 SharePoint', 'M365 OneDrive'],
    label: w('Unified Audit Log (SharePoint and OneDrive)', 'journal d’audit unifié (SharePoint et OneDrive)'),
    collect: w(
      'the Unified Audit Log for SharePoint and OneDrive (kept 180 days, a year with Audit Premium)',
      "le journal d'audit unifié pour SharePoint et OneDrive (conservé 180 jours, un an avec Audit Premium)",
    ),
    keepsDays: 180,
  },
  {
    id: 'message-trace',
    scope: 'tenant',
    channels: ['Exchange MessageTrace'],
    label: w('message trace', 'suivi des messages'),
    collect: w('the Exchange message trace: Get-MessageTraceV2, ten days a query (kept 90 days)', 'le suivi des messages Exchange : Get-MessageTraceV2, dix jours par requête (conservé 90 jours)'),
    keepsDays: 90,
  },
  {
    id: 'mailbox',
    scope: 'tenant',
    label: w('mailbox contents', 'contenu des boîtes aux lettres'),
    collect: w('an export of the mailboxes concerned, Recoverable Items included', 'un export des boîtes concernées, éléments récupérables compris'),
  },
]

const audit = (sub: Words): Words => ({ en: `Audit Policy: "${sub.en}", success and failure`, fr: `stratégie d’audit : « ${sub.fr} », réussites et échecs` })

export const ASPECTS: AspectDef[] = [
  {
    id: 'logons',
    scope: 'host',
    label: w('who logged on, from where and when', "qui s'est connecté, d'où et quand"),
    short: w('Logons', 'Connexions'),
    full: [{ source: 'security', events: [4624, 4625], constant: true, enable: audit(w('Logon', 'Ouvrir la session')) }],
    part: [{ source: 'mde', events: [4624, 4625] }, { source: 'rdp' }],
    weight: 'high',
    so: w('A stolen account used there would not show.', "L'usage d'un compte volé n'y apparaîtrait pas."),
    collect: ['security', 'rdp', 'mde'],
  },
  {
    id: 'programs',
    scope: 'host',
    label: w('which programs ran', 'quels programmes ont été exécutés'),
    short: w('Programs', 'Programmes'),
    full: [
      { source: 'security', events: [4688], when: 'beyond', constant: true, enable: audit(w('Process Creation', 'Création du processus')) },
      { source: 'sysmon', events: [1], constant: true },
    ],
    part: [{ source: 'mde', events: [1] }, { source: 'prefetch' }, { source: 'amcache' }, { source: 'shimcache' }, { source: 'bam' }, { source: 'srum' }, { source: 'processes' }],
    weight: 'high',
    so: w('Finding nothing there does not rule out that an attacker ran something.', "N'y rien trouver n'exclut pas qu'un attaquant y ait exécuté quelque chose."),
    collect: ['sysmon', 'mde', 'prefetch', 'amcache', 'shimcache', 'srum'],
  },
  {
    id: 'commands',
    scope: 'host',
    after: 'programs',
    label: w('the command lines programs ran with', 'les lignes de commande des programmes exécutés'),
    short: w('Command lines', 'Commandes'),
    full: [
      {
        source: 'security',
        events: [4688],
        when: 'commands',
        constant: true,
        enable: w(
          'Administrative Templates, System, Audit Process Creation: "Include command line in process creation events"',
          'Modèles d’administration, Système, Auditer la création de processus : « Inclure une ligne de commande dans les événements de création de processus »',
        ),
      },
      { source: 'sysmon', events: [1], constant: true },
    ],
    part: [{ source: 'mde', events: [1] }, { source: 'ps-history' }],
    weight: 'medium',
    so: w('A Windows tool used by an attacker looks there like its everyday use.', 'Un outil Windows détourné par un attaquant y ressemble à son usage courant.'),
    collect: ['sysmon', 'mde', 'ps-history'],
  },
  {
    id: 'scripts',
    scope: 'host',
    label: w('which PowerShell scripts ran', 'quels scripts PowerShell ont été exécutés'),
    short: w('PowerShell', 'PowerShell'),
    full: [
      {
        source: 'powershell',
        events: [4104],
        when: 'verbose',
        enable: w(
          'Administrative Templates, Windows PowerShell: "Turn on PowerShell Script Block Logging"',
          'Modèles d’administration, Windows PowerShell : « Activer la journalisation de blocs de scripts PowerShell »',
        ),
      },
    ],
    part: [{ source: 'powershell', events: [4104, 4103, 400, 800] }, { source: 'ps-history' }],
    weight: 'medium',
    so: w('A script PowerShell itself did not find suspicious would leave no trace of its content.', "Un script que PowerShell n'a pas jugé suspect n'y laisserait pas trace de son contenu."),
    collect: ['powershell', 'ps-history'],
  },
  {
    id: 'web',
    scope: 'host',
    role: 'web',
    label: w('which web requests were received', 'quelles requêtes web ont été reçues'),
    short: w('Web requests', 'Requêtes web'),
    full: [{ source: 'web' }],
    part: [],
    weight: 'high',
    so: w('This host runs a web server: an attack through one of its sites cannot be ruled out.', "Cet hôte exécute un serveur web : une attaque passant par l'un de ses sites ne peut être exclue."),
    collect: ['web'],
  },
  {
    id: 'kerberos',
    scope: 'host',
    role: 'dc',
    label: w('which Kerberos tickets the domain controller gave', 'quels tickets Kerberos le contrôleur de domaine a délivrés'),
    short: w('Kerberos', 'Kerberos'),
    full: [
      {
        source: 'security',
        events: [4768, 4769],
        enable: audit(w('Kerberos Authentication Service" and "Kerberos Service Ticket Operations', 'Service d’authentification Kerberos » et « Opérations de ticket du service Kerberos')),
      },
    ],
    part: [],
    weight: 'high',
    so: w('Ticket theft and password guessing against the domain would not show.', 'Le vol de tickets et la recherche de mots de passe du domaine n’y apparaîtraient pas.'),
    collect: ['security'],
  },
  {
    id: 'network',
    scope: 'host',
    label: w('which addresses programs connected to', 'à quelles adresses les programmes se sont connectés'),
    short: w('Connections', 'Réseau'),
    full: [
      { source: 'sysmon', events: [3], enable: w('NetworkConnect in the Sysmon configuration', 'NetworkConnect dans la configuration de Sysmon') },
      { source: 'security', events: [5156] },
    ],
    part: [{ source: 'mde', events: [3] }, { source: 'dns-client' }, { source: 'connections' }, { source: 'srum' }],
    weight: 'medium',
    so: w('A link to an attacker’s server, or data sent to one, would not show there.', 'Une liaison vers le serveur d’un attaquant, ou un envoi de données, n’y apparaîtrait pas.'),
    collect: ['sysmon', 'mde', 'srum', 'dns-client'],
  },
  {
    id: 'services',
    scope: 'host',
    label: w('which services were installed', 'quels services ont été installés'),
    short: w('Services', 'Services'),
    full: [{ source: 'system' }, { source: 'security', events: [4697] }],
    part: [{ source: 'services' }, { source: 'registry' }],
    weight: 'medium',
    so: w('A service installed and removed since would not show.', "Un service installé puis supprimé n'apparaîtrait pas."),
    collect: ['system', 'services'],
  },
  {
    id: 'tasks',
    scope: 'host',
    label: w('which scheduled tasks were created', 'quelles tâches planifiées ont été créées'),
    short: w('Tasks', 'Tâches'),
    full: [{ source: 'task-scheduler' }, { source: 'security', events: [4698], enable: audit(w('Other Object Access Events', 'Autres événements d’accès à l’objet')) }],
    part: [{ source: 'tasks' }],
    weight: 'low',
    so: w('A task created and removed since would not show.', "Une tâche créée puis supprimée n'apparaîtrait pas."),
    collect: ['task-scheduler', 'tasks'],
  },
  {
    id: 'files',
    scope: 'host',
    label: w('which files were created or deleted', 'quels fichiers ont été créés ou supprimés'),
    short: w('Files', 'Fichiers'),
    full: [{ source: 'sysmon', events: [11] }],
    part: [{ source: 'mde', events: [11, 23] }, { source: 'usn' }, { source: 'mft' }],
    weight: 'low',
    so: w('Tools dropped and removed, or data gathered before it left, would not show.', "Des outils déposés puis supprimés, ou des données rassemblées avant leur sortie, n'y apparaîtraient pas."),
    collect: ['usn', 'mft', 'mde'],
  },
  {
    id: 'malware',
    scope: 'host',
    label: w('what the antivirus detected', "ce que l'antivirus a détecté"),
    short: w('Antivirus', 'Antivirus'),
    full: [{ source: 'defender' }],
    part: [{ source: 'mde' }],
    weight: 'low',
    so: w('A detection already cleaned up would not be known.', 'Une détection déjà nettoyée ne serait pas connue.'),
    collect: ['defender'],
  },
  // ---- a tenant
  {
    id: 'signins',
    scope: 'tenant',
    label: w('who signed in, from where and how', "qui s'est connecté, d'où et comment"),
    short: w('Sign-ins', 'Connexions'),
    full: [{ source: 'entra-signin' }],
    part: [{ source: 'ual-entra', operations: ['UserLoggedIn', 'UserLoginFailed'] }],
    weight: 'high',
    so: w('How and since when an account was entered cannot be established.', 'Comment et depuis quand un compte a été pris ne peut être établi.'),
    collect: ['entra-signin', 'ual-entra'],
  },
  {
    id: 'token-signins',
    scope: 'tenant',
    after: 'signins',
    label: w('sign-ins made with a token, without the user (non-interactive)', "les connexions faites avec un jeton, sans l'utilisateur (non interactives)"),
    short: w('Token sign-ins', 'Par jeton'),
    full: [{ source: 'entra-signin', when: 'token' }],
    part: [],
    weight: 'medium',
    so: w('A stolen session used again from another address would not show.', "Une session volée réutilisée depuis une autre adresse n'apparaîtrait pas."),
    collect: ['entra-signin'],
  },
  {
    id: 'mail-read',
    scope: 'tenant',
    label: w('which messages were opened', 'quels messages ont été consultés'),
    short: w('Mail read', 'Lecture'),
    full: [{ source: 'ual-exchange', operations: ['MailItemsAccessed'] }],
    part: [],
    weight: 'high',
    so: w('That no reading is recorded does not mean that nothing was read.', "L'absence de lecture enregistrée ne signifie pas que rien n'a été lu."),
    collect: ['ual-exchange'],
  },
  {
    id: 'mail-sent',
    scope: 'tenant',
    label: w('which messages were sent', 'quels messages ont été envoyés'),
    short: w('Mail sent', 'Envoi'),
    full: [{ source: 'message-trace' }, { source: 'ual-exchange', operations: ['Send', 'SendAs', 'SendOnBehalf'] }],
    part: [{ source: 'mailbox' }],
    weight: 'medium',
    so: w('Mail an attacker sent and then deleted would not show.', "Un message envoyé puis supprimé par un attaquant n'apparaîtrait pas."),
    collect: ['message-trace', 'ual-exchange', 'mailbox'],
  },
  {
    id: 'mail-rules',
    scope: 'tenant',
    label: w('which inbox rules, forwards and mailbox permissions were set', 'quelles règles de boîte, redirections et délégations ont été créées'),
    short: w('Mailbox changes', 'Boîtes'),
    full: [{ source: 'ual-exchange' }],
    part: [],
    weight: 'high',
    so: w('A rule that hides or forwards mail would not show.', "Une règle qui masque ou redirige le courrier n'apparaîtrait pas."),
    collect: ['ual-exchange'],
  },
  {
    id: 'cloud-files',
    scope: 'tenant',
    label: w('which SharePoint and OneDrive files were opened or downloaded', 'quels fichiers SharePoint et OneDrive ont été ouverts ou téléchargés'),
    short: w('Files', 'Fichiers'),
    full: [{ source: 'ual-files' }],
    part: [],
    weight: 'medium',
    so: w('Files taken from there would not show.', 'Des fichiers qui en auraient été sortis n’apparaîtraient pas.'),
    collect: ['ual-files'],
  },
  {
    id: 'directory',
    scope: 'tenant',
    label: w('which roles, applications and sign-in methods were changed', 'quels rôles, applications et méthodes de connexion ont été modifiés'),
    short: w('Directory', 'Annuaire'),
    full: [{ source: 'entra-audit' }, { source: 'ual-entra' }],
    part: [],
    weight: 'high',
    so: w('A way back in left by an attacker (an application, a role, a second factor) would not show.', "Un accès laissé par un attaquant (application, rôle, second facteur) n'apparaîtrait pas."),
    collect: ['entra-audit', 'ual-entra'],
  },
]

export const SOURCE = new Map(SOURCES.map((s) => [s.id, s]))
export const ASPECT = new Map(ASPECTS.map((a) => [a.id, a]))

const has = (list: string[] | undefined, v: string) => !!list?.some((x) => x.toLowerCase() === v)
const starts = (list: string[] | undefined, v: string) => !!list?.some((x) => v.startsWith(x.toLowerCase()))

/** The kind of evidence a log or a category is, if the map knows it. */
export function sourceOf(channel: string, category: string | null): SourceDef | undefined {
  const c = channel.toLowerCase()
  const k = (category ?? '').toLowerCase()
  return SOURCES.find((s) => (c && (has(s.channels, c) || starts(s.channelPrefixes, c))) || (k && (has(s.categories, k) || starts(s.categoryPrefixes, k))))
}

/** The channels whose runs of activity the map draws and checks for silences. */
export const RUN_CHANNELS = [...new Set(SOURCES.filter((s) => s.scope === 'host').flatMap((s) => s.channels ?? []))]
const NEEDS = ASPECTS.flatMap((a) => [...a.full, ...a.part])
/** The logs counted by event id. */
export const AUDITED_CHANNELS = [...new Set(NEEDS.filter((n) => n.events).flatMap((n) => SOURCE.get(n.source)?.channels ?? []))].filter((c) => c !== MDE_SOURCE)
/** The cloud operations counted for the tenant and for each account. */
export const OPERATIONS = [...new Set(NEEDS.flatMap((n) => n.operations ?? []))]
