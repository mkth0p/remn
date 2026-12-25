/**
 * The sentences of the mailbox exposure, in English and French: the page, the report's section and
 * the article 33 draft say the same thing with the same words. Times and numbers are written by the
 * caller, so the page follows the display setting and the report stays in UTC.
 */
import type { Answer, Limit, Way } from './exposure'
import type { CategoryId } from './personalData'

export interface Fmt {
  ts: (ms: number | null | undefined) => string
  num: (n: number | null | undefined) => string
}

export interface ExposureWords {
  title: string
  answer: Record<Answer, string>
  way: Record<Way, string>
  /** what each way rests on */
  wayNote: Record<Way, string>
  category: Record<CategoryId, string>
  limit: (l: Limit, f: Fmt) => string
  established: string
  possible: string
  report: {
    intro: string
    calculated: (at: string) => string
    stale: string
    attacker: (addresses: string[], sessions: number, apps: number, window: string) => string
    window: (from: string | null, to: string | null) => string
    mailboxHead: string[]
    noMailbox: string
    unknownHead: string
    noLimits: string
    dataHead: string
    dataIntro: (read: string, notRead: string) => string
    categoryHead: string[]
    noData: string
    special: string
    subject: string
    correspondents: (established: string, all: string) => string
    attachments: (total: string, unread: string) => string
    methodHead: string
    method: string[]
    list: string
  }
  draft: {
    title: string
    status: string
    fill: (what: string) => string
    mailbox: (n: number) => string
    h: { nature: string; data: string; contact: string; consequences: string; measures: string; unknown: string; basis: string }
    nature: (boxes: string, first: string, last: string) => string
    aware: string
    deadline: string
    boxes: (read: string, possible: string, unknown: string, none: string) => string
    records: (established: string, possible: string) => string
    persons: (lowest: string | null) => string
    phases: string
    /** what the controller completes, in square brackets */
    blank: Record<'time' | 'how' | 'aware' | 'persons' | 'contact' | 'consequences' | 'measures', string>
  }
}

const en: ExposureWords = {
  title: 'Mailbox exposure',
  answer: { read: 'messages reached', possible: 'possibly read', unknown: 'unknown', 'none-recorded': 'no read recorded' },
  way: { read: 'opened', sent: 'sent', forwarded: 'forwarded', synced: 'synchronised', handled: 'moved or deleted', 'in-forward-period': 'received while a forward stood' },
  wayNote: {
    read: 'A MailItemsAccessed record names the message: the server handed it over to the client. A preview is recorded the same way as an opening.',
    sent: 'A Send record of the attacker names the message.',
    forwarded: "The message trace shows it delivered to the address the attacker's forward names.",
    synced: "Its folder was synchronised to the attacker's client. The record names the folder, not its messages; Microsoft advises treating all of them as read.",
    handled: 'The attacker moved, changed or deleted it. The record does not say it was opened.',
    'in-forward-period': 'It arrived while a forward set by the attacker stood. Unless the message trace names it as well, no record says whether it was sent on.',
  },
  category: {
    'national-id': 'French social security numbers',
    'identity-document': 'Identity document numbers',
    bank: 'Bank account numbers',
    card: 'Payment card numbers',
    password: 'Passwords',
    'birth-date': 'Dates of birth',
    'postal-address': 'Postal addresses',
    phone: 'Telephone numbers',
    email: 'E-mail addresses in the text',
    health: 'Health',
    union: 'Trade union membership',
    beliefs: 'Religious, political or philosophical beliefs, ethnic origin',
    'private-life': 'Sex life or sexual orientation',
    justice: 'Offences and convictions',
    'pay-tax': 'Pay and tax',
    employment: 'Employment files',
  },
  limit: (l, f) => {
    const at = (ts: number | null) => (ts == null ? 'at a time the record does not give' : `on ${f.ts(ts)}`)
    const n = (k: number, one: string, many = `${one}s`) => `${f.num(k)} ${k === 1 ? one : many}`
    switch (l.kind) {
      case 'throttled':
        return `A record says Exchange was limiting the recording of reads on this mailbox. Reads may be missing from ${f.ts(l.from)} to ${f.ts(l.to)}. ${l.attackerPresent ? 'The attacker had reached the account by then: what they read in that period is unknown.' : "The attacker's known activity falls outside that period."}`
      case 'no-records':
        return `The evidence holds no record of reads for this mailbox${l.elsewhere ? ', although it does for others: recording may be off for it, or the export left it out' : ': the export may lack the MailItemsAccessed operation, or the tenant did not record it'}. ${l.from != null ? `The attacker was active on the account ${l.from === l.to ? `on ${f.ts(l.from)}` : `from ${f.ts(l.from)} to ${f.ts(l.to)}`}; whether` : 'Whether'} they read mail is unknown.`
      case 'starts-late':
        return `Reads are recorded from ${f.ts(l.first)}, but the attacker was active from ${f.ts(l.attacker)}: what they read before is unknown.`
      case 'ends-early':
        return `The last recorded read is of ${f.ts(l.last)}, but the attacker was active until ${f.ts(l.attacker)}: what they read after is unknown.`
      case 'export-cut':
        return `The export ${l.file} was cut short${l.records != null ? ` at ${n(l.records, 'record')}` : ''}: records of reads may be missing.`
      case 'undecided':
        return `${n(l.records, 'access record')} from ${n(l.sources, 'source')} ${l.records === 1 ? 'is' : 'are'} attributed neither to the attacker nor to the owner, and ${l.records === 1 ? 'is' : 'are'} not counted.`
      case 'unattributable':
        return `${n(l.records, 'access record')} ${l.records === 1 ? 'carries' : 'carry'} neither an address nor a session: whose ${l.records === 1 ? 'it is' : 'they are'} cannot be told.`
      case 'ids-not-kept':
        return `The attacker's records name ${n(l.messages, 'more message')} whose identifiers were not kept: they are not in the list.`
      case 'items-unnamed':
        return `The attacker's records list ${n(l.items, 'item')} without a message identifier (a draft or a calendar item, for example): the records do not say which.`
      case 'synced-offline':
        return `The attacker's client synchronised ${l.folders.join(', ')}${l.last != null ? ` (last ${at(l.last)})` : ''}. A synchronised copy is read offline, which leaves no record.`
      case 'folder-not-held':
        return `The case's copy of the mailbox does not hold the synchronised ${l.folders.length === 1 ? 'folder' : 'folders'} ${l.folders.join(', ')}: the messages in ${l.folders.length === 1 ? 'it' : 'them'} are not counted.`
      case 'mailbox-not-held':
        return `The case holds no copy of this mailbox: ${l.messages ? `the content of ${n(l.messages, 'message')} was not examined, and ` : ''}the messages of synchronised folders cannot be listed.`
      case 'messages-not-held':
        return `${n(l.messages, 'exposed message')} ${l.messages === 1 ? 'is' : 'are'} not in the case's copy of the mailbox (deleted since, or never exported): the content was not examined.`
      case 'forward-open':
        return `A forward to ${l.to.join(', ') || 'an address the record does not give'} was set ${at(l.from)} and ${l.until != null ? `removed on ${f.ts(l.until)}` : 'no record shows it removed'}. ${l.conditional ? 'It applied only to messages matching its conditions. ' : ''}${l.traced ? 'The message trace names those delivered there; the others received in that time are listed as possible.' : 'The case holds no message trace to that address: every message received in that time is listed as possible.'}`
      case 'mailbox-export':
        return `The attacker ran ${l.operation} ${at(l.ts)}: mail may have been exported in bulk, and the record does not list the messages.`
      case 'permission':
        return `The attacker changed access rights to the mailbox (${l.operation}) ${at(l.ts)}: another account may have read it.`
      case 'audit-changed':
        return `Audit recording was changed (${l.operation}${l.mailbox ? `, ${l.mailbox}` : ''}) ${at(l.ts)}: reads after it may not be recorded.`
      case 'rows-cut':
        return `More ${l.what} match than are read at once: the count covers the first ${f.num(l.kept)}.`
    }
  },
  established: 'established',
  possible: 'possible',
  report: {
    intro:
      "Which messages the attacker reached, from the mailbox audit records. Established: a record names the message as opened or sent by the attacker, or delivered to the attacker's address. Possible: a record covers the message without naming it as read, for instance because its folder was synchronised. A mailbox without a trace is marked unknown wherever the records could not have shown one.",
    calculated: (at) => `Worked out on ${at}.`,
    stale: 'Out of date: the evidence or the attribution changed since. Work the exposure out again before relying on these figures.',
    attacker: (addresses, sessions, apps, window) =>
      `Taken as the attacker's: ${[addresses.length ? `addresses ${addresses.join(', ')}` : '', sessions ? `${sessions} session${sessions === 1 ? '' : 's'}` : '', apps ? `${apps} application${apps === 1 ? '' : 's'}` : ''].filter(Boolean).join('; ')}${window}. The analyst decided this attribution, and every figure below depends on it.`,
    window: (from, to) => (from && to ? `, from ${from} to ${to}` : from ? `, from ${from}` : to ? `, until ${to}` : ''),
    mailboxHead: ['mailbox', 'answer', 'established', 'opened', 'sent', 'forwarded', 'possible', 'first and last activity'],
    noMailbox: 'No record ties the attacker to a mailbox.',
    unknownHead: 'What the records cannot tell',
    noLimits: 'No gap was found in the records of these mailboxes for the time the attacker was active.',
    dataHead: 'Personal data in these messages',
    dataIntro: (read, notRead) =>
      `The text of ${read} exposed messages was examined; ${notRead} could not be, because the case does not hold them. Only counts are kept: no value and no person's name is listed.`,
    categoryHead: ['category', 'messages, established', 'messages, possible', 'distinct values, established', 'distinct values, all'],
    noData: 'No personal data of the categories searched was found in the messages examined.',
    special: 'special category or offence data (GDPR, articles 9 and 10)',
    subject: 'by its words, to confirm by reading',
    correspondents: (e, a) =>
      `${e} distinct e-mail addresses write or are written to in the established messages, ${a} in all. An address is not a person: one person can have several, and some belong to services.`,
    attachments: (t, u) => `${t} attached files, of which ${u} could not be read as text (images, scans, older Office formats, encrypted files): what they hold is not counted.`,
    methodHead: 'How to read these figures',
    method: [
      'A recorded access means the server handed the message over, not that a person read it. Within an hour, repeated accesses to one message are recorded once.',
      'Numbers are recognised by their form and, where they have one, their check digits; subjects by French and English words. Other languages, scans and nested messages are not examined, so the counts are a minimum.',
      'Files opened in SharePoint, OneDrive or Teams are not part of this section.',
    ],
    list: 'The list of messages with the records behind each is exported as CSV from the Mailbox exposure page.',
  },
  draft: {
    title: 'Draft notification of a personal data breach (GDPR, article 33)',
    status:
      'Draft made from the figures of the investigation. It is not legal advice. Text in square brackets is to be completed; whether to notify, and whether to inform the persons (article 34), is for the controller to decide.',
    fill: (what) => `[to complete: ${what}]`,
    mailbox: (n) => `Mailbox ${n}`,
    h: {
      nature: '1. Nature of the breach',
      data: '2. Categories and approximate numbers of persons and records',
      contact: '3. Data protection officer or other contact',
      consequences: '4. Likely consequences',
      measures: '5. Measures taken or proposed',
      unknown: '6. What is not known at this stage',
      basis: '7. How the figures were obtained',
    },
    nature: (b, first, last) =>
      `Loss of confidentiality: an unauthorised person had access to ${b} Microsoft 365 mailbox(es). First recorded activity: ${first}. Last recorded activity: ${last}. Times are UTC.`,
    aware: 'The controller became aware of the breach on',
    deadline: 'Article 33(1) sets 72 hours from that time where feasible; a later notification states the reasons for the delay.',
    boxes: (r, p, u, none) =>
      `Mailboxes with messages reached: ${r}. Mailboxes possibly read: ${p}. Mailboxes for which the records cannot tell: ${u}. Mailboxes with complete records and no read by the unauthorised person: ${none}.`,
    records: (e, p) => `Messages: ${e} established as accessed, sent or forwarded; ${p} more possibly accessed.`,
    persons: (n) =>
      n ? `At least ${n} persons, the number of distinct social security numbers found. The actual number is probably higher.` : 'The number of persons cannot be derived from the messages alone.',
    phases: 'Article 33(4) allows the information to be given in phases. The points below are open.',
    blank: {
      time: 'time',
      how: 'how the account was compromised',
      aware: 'date and time',
      persons: 'approximate number and categories of persons, such as customers, staff or suppliers',
      contact: 'name and contact details',
      consequences: 'consequences for the persons, given the categories above, such as fraud, impersonation or disclosure',
      measures: 'measures taken to end the access and limit its effects, such as sessions revoked, passwords changed, rules and forwards removed, persons informed',
    },
  },
}

const p = (k: number, one: string, many = `${one}s`) => (k < 2 ? one : many)

const fr: ExposureWords = {
  title: 'Exposition des boîtes aux lettres',
  answer: { read: 'messages atteints', possible: 'lecture possible', unknown: 'inconnu', 'none-recorded': 'aucune lecture enregistrée' },
  way: { read: 'ouvert', sent: 'envoyé', forwarded: 'transféré', synced: 'synchronisé', handled: 'déplacé ou supprimé', 'in-forward-period': 'reçu pendant un transfert' },
  wayNote: {
    read: "Un enregistrement MailItemsAccessed nomme le message : le serveur l'a remis au client. Un aperçu est enregistré comme une ouverture.",
    sent: "Un enregistrement Send de l'attaquant nomme le message.",
    forwarded: "Le suivi des messages le montre remis à l'adresse que nomme le transfert de l'attaquant.",
    synced: "Son dossier a été synchronisé sur le client de l'attaquant. L'enregistrement nomme le dossier, pas ses messages ; Microsoft conseille de les considérer tous comme lus.",
    handled: "L'attaquant l'a déplacé, modifié ou supprimé. L'enregistrement ne dit pas qu'il a été ouvert.",
    'in-forward-period': "Il est arrivé pendant un transfert mis en place par l'attaquant. Sauf si le suivi des messages le nomme aussi, aucun enregistrement ne dit s'il a été transmis.",
  },
  category: {
    'national-id': 'Numéros de sécurité sociale français',
    'identity-document': "Numéros de documents d'identité",
    bank: 'Numéros de compte bancaire',
    card: 'Numéros de carte de paiement',
    password: 'Mots de passe',
    'birth-date': 'Dates de naissance',
    'postal-address': 'Adresses postales',
    phone: 'Numéros de téléphone',
    email: 'Adresses électroniques dans le texte',
    health: 'Santé',
    union: 'Appartenance syndicale',
    beliefs: 'Convictions religieuses, politiques ou philosophiques, origine ethnique',
    'private-life': 'Vie ou orientation sexuelle',
    justice: 'Infractions et condamnations',
    'pay-tax': 'Rémunération et fiscalité',
    employment: 'Dossiers du personnel',
  },
  limit: (l, f) => {
    const at = (ts: number | null) => (ts == null ? "à une date que l'enregistrement ne donne pas" : `le ${f.ts(ts)}`)
    const n = (k: number, one: string, many?: string) => `${f.num(k)} ${p(k, one, many)}`
    switch (l.kind) {
      case 'throttled':
        return `Un enregistrement indique qu'Exchange limitait l'enregistrement des lectures de cette boîte. Des lectures peuvent manquer du ${f.ts(l.from)} au ${f.ts(l.to)}. ${l.attackerPresent ? "L'attaquant avait déjà atteint le compte : ce qu'il a lu pendant cette période est inconnu." : "L'activité connue de l'attaquant est en dehors de cette période."}`
      case 'no-records':
        return `Les preuves ne contiennent aucun enregistrement de lecture pour cette boîte${l.elsewhere ? ", alors qu'elles en contiennent pour d'autres : l'enregistrement peut y être désactivé, ou l'export l'a laissée de côté" : " : l'opération MailItemsAccessed peut manquer à l'export, ou l'organisation ne l'enregistrait pas"}. ${l.from != null ? `L'attaquant a été actif sur le compte ${l.from === l.to ? `le ${f.ts(l.from)}` : `du ${f.ts(l.from)} au ${f.ts(l.to)}`} ; on ne sait pas s'il` : "On ne sait pas si l'attaquant"} a lu des messages.`
      case 'starts-late':
        return `Les lectures sont enregistrées à partir du ${f.ts(l.first)}, mais l'attaquant était actif dès le ${f.ts(l.attacker)} : ce qu'il a lu avant est inconnu.`
      case 'ends-early':
        return `La dernière lecture enregistrée est du ${f.ts(l.last)}, mais l'attaquant est resté actif jusqu'au ${f.ts(l.attacker)} : ce qu'il a lu après est inconnu.`
      case 'export-cut':
        return `L'export ${l.file} a été interrompu${l.records != null ? ` à ${n(l.records, 'enregistrement')}` : ''} : des enregistrements de lecture peuvent manquer.`
      case 'undecided':
        return `${n(l.records, "enregistrement d'accès", "enregistrements d'accès")} de ${n(l.sources, 'source')} ${p(l.records, "n'est attribué", 'ne sont attribués')} ni à l'attaquant ni au titulaire, et ${p(l.records, "n'est pas compté", 'ne sont pas comptés')}.`
      case 'unattributable':
        return `${n(l.records, "enregistrement d'accès", "enregistrements d'accès")} ne ${p(l.records, 'porte', 'portent')} ni adresse ni session : on ne peut pas dire de qui ${p(l.records, 'il vient', 'ils viennent')}.`
      case 'ids-not-kept':
        return `Les enregistrements de l'attaquant nomment ${n(l.messages, 'autre message', 'autres messages')} dont l'identifiant n'a pas été conservé : la liste ne ${p(l.messages, 'le', 'les')} contient pas.`
      case 'items-unnamed':
        return `Les enregistrements de l'attaquant citent ${n(l.items, 'élément')} sans identifiant de message (un brouillon ou un élément de calendrier, par exemple) : on ne sait pas ${p(l.items, 'lequel', 'lesquels')}.`
      case 'synced-offline':
        return `Le client de l'attaquant a synchronisé ${l.folders.join(', ')}${l.last != null ? ` (dernière fois ${at(l.last)})` : ''}. Une copie synchronisée se lit hors ligne, sans laisser d'enregistrement.`
      case 'folder-not-held':
        return `La copie de la boîte versée au dossier ne contient pas ${l.folders.length === 1 ? 'le dossier synchronisé' : 'les dossiers synchronisés'} ${l.folders.join(', ')} : ${l.folders.length === 1 ? 'ses' : 'leurs'} messages ne sont pas comptés.`
      case 'mailbox-not-held':
        return `Le dossier ne contient pas de copie de cette boîte : ${l.messages ? `le contenu de ${n(l.messages, 'message')} n'a pas été examiné, et ` : ''}les messages des dossiers synchronisés ne peuvent pas être listés.`
      case 'messages-not-held':
        return `${n(l.messages, 'message exposé', 'messages exposés')} ne ${p(l.messages, 'figure', 'figurent')} pas dans la copie de la boîte (supprimé depuis, ou jamais exporté) : le contenu n'a pas été examiné.`
      case 'forward-open':
        return `Un transfert vers ${l.to.join(', ') || "une adresse que l'enregistrement ne donne pas"} a été mis en place ${at(l.from)} ; ${l.until != null ? `il a été retiré le ${f.ts(l.until)}` : 'aucun enregistrement ne montre son retrait'}. ${l.conditional ? 'Il ne visait que les messages répondant à ses conditions. ' : ''}${l.traced ? 'Le suivi des messages nomme ceux qui y ont été remis ; les autres messages reçus pendant ce temps sont listés comme possibles.' : 'Le dossier ne contient pas de suivi des messages vers cette adresse : tous les messages reçus pendant ce temps sont listés comme possibles.'}`
      case 'mailbox-export':
        return `L'attaquant a exécuté ${l.operation} ${at(l.ts)} : des messages ont pu être exportés en masse, et l'enregistrement ne les liste pas.`
      case 'permission':
        return `L'attaquant a modifié les droits d'accès à la boîte (${l.operation}) ${at(l.ts)} : un autre compte a pu la lire.`
      case 'audit-changed':
        return `L'enregistrement d'audit a été modifié (${l.operation}${l.mailbox ? `, ${l.mailbox}` : ''}) ${at(l.ts)} : les lectures suivantes peuvent ne pas être enregistrées.`
      case 'rows-cut':
        return `Il y a plus ${l.what === 'records' ? "d'enregistrements" : 'de messages'} que ce qui est lu en une fois : le compte porte sur les ${f.num(l.kept)} premiers.`
    }
  },
  established: 'établi',
  possible: 'possible',
  report: {
    intro:
      "Les messages que l'attaquant a atteints, d'après les enregistrements d'audit des boîtes. Établi : un enregistrement nomme le message comme ouvert ou envoyé par l'attaquant, ou remis à son adresse. Possible : un enregistrement couvre le message sans le dire lu, par exemple parce que son dossier a été synchronisé. Une boîte sans trace est dite inconnue chaque fois que les enregistrements n'auraient pas pu en montrer une.",
    calculated: (at) => `Calculé le ${at}.`,
    stale: "Périmé : les preuves ou l'attribution ont changé depuis. Recalculez l'exposition avant de vous appuyer sur ces chiffres.",
    attacker: (addresses, sessions, apps, window) =>
      `Attribué à l'attaquant : ${[addresses.length ? `${p(addresses.length, 'adresse')} ${addresses.join(', ')}` : '', sessions ? `${sessions} ${p(sessions, 'session')}` : '', apps ? `${apps} ${p(apps, 'application')}` : ''].filter(Boolean).join(' ; ')}${window}. L'analyste a décidé de cette attribution, et tous les chiffres ci-dessous en dépendent.`,
    window: (from, to) => (from && to ? `, du ${from} au ${to}` : from ? `, à partir du ${from}` : to ? `, jusqu'au ${to}` : ''),
    mailboxHead: ['boîte', 'réponse', 'établis', 'ouverts', 'envoyés', 'transférés', 'possibles', 'première et dernière activité'],
    noMailbox: "Aucun enregistrement ne relie l'attaquant à une boîte.",
    unknownHead: 'Ce que les enregistrements ne disent pas',
    noLimits: "Aucune lacune n'a été trouvée dans les enregistrements de ces boîtes pour la période d'activité de l'attaquant.",
    dataHead: 'Données personnelles dans ces messages',
    dataIntro: (read, notRead) =>
      `Messages exposés dont le texte a été examiné : ${read} ; non examinés, faute de figurer au dossier : ${notRead}. Seuls des comptes sont conservés : aucune valeur et aucun nom de personne n'est listé.`,
    categoryHead: ['catégorie', 'messages, établis', 'messages, possibles', 'valeurs distinctes, établies', 'valeurs distinctes, toutes'],
    noData: "Aucune donnée personnelle des catégories recherchées n'a été trouvée dans les messages examinés.",
    special: "catégorie particulière ou données d'infraction (RGPD, articles 9 et 10)",
    subject: "d'après les mots employés, à confirmer par lecture",
    correspondents: (e, a) =>
      `Adresses électroniques distinctes en expéditeur ou destinataire : ${e} dans les messages établis, ${a} au total. Une adresse n'est pas une personne : une personne peut en avoir plusieurs, et certaines sont celles de services.`,
    attachments: (t, u) => `Pièces jointes : ${t}, dont ${u} illisibles en texte (images, numérisations, anciens formats Office, fichiers chiffrés) : leur contenu n'est pas compté.`,
    methodHead: 'Comment lire ces chiffres',
    method: [
      "Un accès enregistré signifie que le serveur a remis le message, pas qu'une personne l'a lu. Dans une même heure, des accès répétés à un message sont enregistrés une seule fois.",
      'Les numéros sont reconnus à leur forme et, quand ils en ont une, à leur clé de contrôle ; les sujets à des mots français et anglais. Les autres langues, les numérisations et les messages imbriqués ne sont pas examinés : les comptes sont un minimum.',
      'Les fichiers ouverts dans SharePoint, OneDrive ou Teams ne font pas partie de cette section.',
    ],
    list: "La liste des messages, avec les enregistrements qui fondent chacun, s'exporte en CSV depuis la page Mailbox exposure.",
  },
  draft: {
    title: 'Projet de notification de violation de données personnelles (RGPD, article 33)',
    status:
      "Projet établi à partir des chiffres de l'investigation. Il ne constitue pas un avis juridique. Le texte entre crochets est à compléter ; la décision de notifier, et celle d'informer les personnes (article 34), revient au responsable de traitement.",
    fill: (what) => `[à compléter : ${what}]`,
    mailbox: (n) => `Boîte ${n}`,
    h: {
      nature: '1. Nature de la violation',
      data: "2. Catégories et nombres approximatifs de personnes et d'enregistrements",
      contact: '3. Délégué à la protection des données ou autre point de contact',
      consequences: '4. Conséquences probables',
      measures: '5. Mesures prises ou proposées',
      unknown: "6. Ce qui n'est pas connu à ce stade",
      basis: '7. Comment les chiffres ont été obtenus',
    },
    nature: (b, first, last) =>
      `Perte de confidentialité : une personne non autorisée a eu accès à ${b} boîte(s) aux lettres Microsoft 365. Première activité enregistrée : ${first}. Dernière activité enregistrée : ${last}. Les heures sont en UTC.`,
    aware: 'Le responsable de traitement a pris connaissance de la violation le',
    deadline: "L'article 33, paragraphe 1, fixe un délai de 72 heures à compter de ce moment, si possible ; une notification plus tardive indique les motifs du retard.",
    boxes: (r, q, u, none) =>
      `Boîtes dont des messages ont été atteints : ${r}. Boîtes dont la lecture est possible : ${q}. Boîtes pour lesquelles les enregistrements ne permettent pas de répondre : ${u}. Boîtes dont les enregistrements sont complets et ne montrent aucune lecture par cette personne : ${none}.`,
    records: (e, q) => `Messages : ${e} dont l'accès, l'envoi ou le transfert est établi ; ${q} autres dont l'accès est possible.`,
    persons: (n) =>
      n
        ? `Au moins ${n} personnes, nombre de numéros de sécurité sociale distincts trouvés. Le nombre réel est probablement plus élevé.`
        : 'Le nombre de personnes ne peut pas être déduit des seuls messages.',
    phases: "L'article 33, paragraphe 4, permet de communiquer les informations de manière échelonnée. Les points suivants restent ouverts.",
    blank: {
      time: 'date',
      how: 'comment le compte a été compromis',
      aware: 'date et heure',
      persons: 'nombre approximatif et catégories de personnes, par exemple clients, salariés ou fournisseurs',
      contact: 'nom et coordonnées',
      consequences: "conséquences pour les personnes, au vu des catégories ci-dessus, par exemple fraude, usurpation d'identité ou divulgation",
      measures: 'mesures prises pour mettre fin à cet accès et en limiter les effets, par exemple sessions révoquées, mots de passe changés, règles et transferts retirés, personnes informées',
    },
  },
}

export const exposureWords = (language: string = 'en'): ExposureWords => (language === 'fr' ? fr : en)
