/**
 * The controls and the replay in words, in English and French: the panel and the report say the same
 * thing. Every reason the server gives (`why`) has its sentence here; a test holds the two together.
 */
import type { Effect, Need, Verdict } from './load'
import type { StepState } from './replay'

type Args = Verdict['args']
type When = (ms: number) => string

export interface ControlWords {
  /** a control's name and what has to be set, by catalogue id */
  control: Record<string, { name: string; set: string }>
  patch: (cve: string) => { name: string; set: string }
  effect: Record<Effect, string>
  state: Record<StepState, string>
  why: Record<string, (a: Args, at: When) => string>
  need: Record<Need['kind'], string>
  group: Record<'identity' | 'mail' | 'exposure' | 'host' | 'network', string>
  per: Record<'once' | 'month' | 'year', string>
  basis: Record<'quote' | 'estimate', string>
  report: {
    title: string
    intro: string
    stale: string
    story: (title: string) => string
    result: (n: { attack: string; stopped: string; unreached: string; maybe: string; goesOn: string }) => string
    head: string[]
    adds: (sure: number, maybe: number) => string
    noPrice: string
    total: (once: string | null, year: string | null) => string
    estimated: string
    quoted: string
    unpriced: (n: number) => string
    steps: string
    stepHead: string[]
    more: (n: number) => string
    limitsHead: string
    limits: string[]
    analyst: string
  }
}

const EN: ControlWords = {
  control: {
    mfa: { name: 'Multi-factor authentication for every account', set: 'A second factor on every sign-in, in the cloud and on remote access.' },
    'mfa-strong': { name: 'Phishing-resistant sign-in (passkeys, FIDO2 keys)', set: 'An authentication strength that only accepts passkeys, security keys or certificates.' },
    'managed-device': { name: 'Sign-in from managed devices only', set: 'Conditional Access that requires a compliant device.' },
    'no-device-code': { name: 'Device code sign-in blocked', set: 'Conditional Access that blocks the device code flow, with exceptions for the devices that need it.' },
    'no-legacy-auth': { name: 'Legacy authentication blocked', set: 'Conditional Access that blocks clients that cannot ask for a second factor (IMAP, POP, SMTP, Exchange ActiveSync).' },
    'app-consent': { name: 'Application consent by administrators only', set: 'User consent turned off, with a request to an administrator instead.' },
    lockout: { name: 'Lockout and banned passwords', set: 'Repeated wrong passwords refused, and common passwords banned.' },
    'security-info': { name: 'Registration of sign-in methods and devices protected', set: 'Conditional Access on the registration of security information and devices.' },
    'role-approval': { name: 'Approval for administrator roles', set: 'Roles given for a limited time, after approval (Privileged Identity Management).' },
    'mail-filter': { name: 'Phishing and malware filter on mail', set: 'Links and attachments examined before delivery and at the click.' },
    dmarc: { name: 'Mail that fails DMARC refused', set: 'The gateway rejects or quarantines a message whose sender fails DMARC.' },
    'attachment-types': { name: 'Dangerous attachment types refused', set: 'Programs, scripts, shortcuts and disk images refused by the mail gateway.' },
    'no-forwarding': { name: 'Automatic forwarding outside refused', set: 'External forwarding turned off in the outbound mail policy.' },
    patch: { name: 'Security updates applied', set: 'Exposed systems and workstations kept up to date.' },
    'not-exposed': { name: 'Remote access not open to the internet', set: 'RDP and file sharing closed from outside, reached through a VPN or a gateway.' },
    waf: { name: 'Web application firewall', set: 'Requests to exposed sites filtered, in blocking mode.' },
    'web-write': { name: 'Web folders read-only for the web server', set: 'The site’s own account cannot write files that the server runs.' },
    office: { name: 'Office macros and child processes blocked', set: 'Macros of files from the internet blocked, and the attack surface reduction rule on Office child processes.' },
    'allow-list': { name: 'Only approved programs run', set: 'Application control (WDAC or AppLocker) that trusts Windows and Program Files.' },
    endpoint: { name: 'Endpoint protection in blocking mode', set: 'An EDR or antivirus that blocks behaviour, on every host.' },
    tamper: { name: 'Antivirus protected against changes', set: 'Defender’s tamper protection turned on.' },
    'no-local-admin': { name: 'No administrator rights for users', set: 'Daily accounts are not local administrators; administration has accounts of its own.' },
    lsass: { name: 'Passwords in memory protected', set: 'LSA protection, or the attack surface reduction rule on LSASS.' },
    'service-accounts': { name: 'Managed service accounts', set: 'Long passwords that change by themselves (gMSA), with AES tickets only.' },
    laps: { name: 'A different local administrator password on each host', set: 'Windows LAPS.' },
    'remote-exec': { name: 'Programs started by PsExec and WMI blocked', set: 'The attack surface reduction rule on PsExec and WMI.' },
    segment: { name: 'Hosts separated from each other', set: 'SMB, RDP and WinRM refused between hosts that do not need them.' },
    egress: { name: 'Outgoing connections filtered', set: 'Hosts reach the internet through a proxy that refuses unknown destinations.' },
  },
  patch: (cve) => ({ name: `Fix for ${cve} installed`, set: 'The vendor’s update, or its workaround.' }),
  effect: { stops: 'stops it', may: 'may stop it', no: 'does not stop it' },
  state: { stopped: 'stopped', unreached: 'not reached', maybe: 'uncertain', 'goes-on': 'still happens' },
  why: {
    'mfa-single': () => 'The record says one factor was enough for this sign-in.',
    'mfa-met': () => 'The record says the second factor was already required, and passed.',
    'mfa-unknown': () => 'The record does not say whether a second factor was required.',
    'mfa-legacy': (a) => `The client (${a.client}) cannot ask for a second factor: it is stopped only if the policy covers such clients.`,
    'mfa-aitm': () => 'The user passed the second factor on a phishing page that relayed it.',
    'mfa-replay': () => 'The session was taken after the user had signed in: no factor is asked for again.',
    'mfa-device-code': () => 'The user completed the sign-in for the intruder, second factor included.',
    'mfa-remote': () => 'A second factor on the VPN or gateway would have asked for more than the password. The record does not say how this access is protected.',
    'strong-aitm': () => 'A passkey or a security key only answers the real site: the relaying page would have obtained nothing.',
    'strong-push': () => 'There is no request to approve with a passkey or a security key.',
    'strong-met': () => 'A second factor was passed; the record does not say which, nor how the intruder passed it.',
    'device-unmanaged': () => 'The record says the device was not compliant.',
    'device-managed': () => 'The record says the device was compliant.',
    'device-unknown': () => 'The record says nothing of the device’s compliance.',
    'device-replay': () => 'A new token would have been refused on another device; a token already issued works until it expires.',
    'device-code': () => 'The sign-in was completed by the user: whether the device was checked depends on the policy.',
    'device-code-flow': () => 'The sign-in used the device code flow.',
    legacy: (a) => `The sign-in used a legacy client (${a.client}).`,
    'consent-user': () => 'The user gave the consent, not an administrator.',
    'consent-admin': () => 'An administrator gave the consent: the setting does not apply to them.',
    'consent-unknown': () => 'The record does not say whether the user or an administrator gave the consent.',
    guessed: (a) => `${a.n} refused password(s) of this account or address came before, within a day.`,
    'security-info': () => 'It depends on what the policy asks for: the intruder already held a session.',
    role: () => 'It depends on who approves, and on whether the intruder held an approver’s account.',
    filter: () => 'The message was delivered: another filter, or a stricter one, may have caught it.',
    'dmarc-fail': () => 'The record says the message failed DMARC.',
    'dmarc-pass': () => 'The message passed DMARC: the sender’s domain is really theirs.',
    'dmarc-none': () => 'The record gives no DMARC failure to act on.',
    'type-refused': (a) => `The message carried a .${a.ext} file.`,
    'type-page': (a) => `The message carried a .${a.ext} file, which some organisations have to accept.`,
    'type-archive': () => 'The message carried an archive with such a file in it: the gateway has to look inside.',
    'type-usual': () => 'The attachment is of an ordinary type.',
    'forward-out': (a) => `The mail was sent on to ${a.domain}, outside the organisation. The rule can still be created, but nothing leaves.`,
    'forward-in': () => 'The mail was sent on inside the organisation.',
    'forward-unknown': () => 'The record does not give a full address, so nothing says whether it is outside.',
    'patch-unnamed': () => 'The step reads as the use of a vulnerability that no record names.',
    'patch-undated': (a) => `The fix for ${a.cve} stops it if it was available then: enter the date it was published.`,
    'patch-dated': (a, at) => `The fix for ${a.cve} was available from ${at(Number(a.since))}.`,
    'patch-late': (a, at) => `The fix for ${a.cve} was not available before ${at(Number(a.since))}.`,
    'not-yet': (a, at) => `The control is in place from ${at(Number(a.since))} only.`,
    'exposed-rdp': (a) => `Remote desktop was opened straight from the internet (${a.ip}).`,
    'exposed-smb': (a) => `A network logon came straight from the internet (${a.ip}).`,
    'exposed-service': () => 'The step used a remote access service: whether it has to stay open is not in the records.',
    waf: () => 'A filter may recognise the request; it can also be written to pass it.',
    'web-write': () => 'It stops the file if it was written by the site’s own account.',
    'macro-mail': () => 'The attachment carries a macro and came by mail.',
    'office-child': (a) => `${a.parent} started the program.`,
    'allow-path': (a) => `${a.name} ran from a folder that users can write to.`,
    'allow-script': (a) => `${a.name} is part of Windows: it stays allowed, with its scripts restricted.`,
    'allow-trusted': (a) => `${a.name} ran from a trusted folder, so it would have been allowed.`,
    endpoint: () => 'Such behaviour is what these products look for; whether one would have blocked this is not in the records.',
    'defender-off': () => 'The command turned Defender off, which tamper protection refuses.',
    'defender-changed': () => 'The step changed Defender’s settings: exclusions are protected only in some configurations.',
    uac: () => 'Bypassing User Account Control needs an account that is already an administrator.',
    'needs-admin': () => 'The step needs administrator rights; the records do not say where the intruder had them from.',
    'lsass-read': () => 'A program read the memory of LSASS. An intruder able to load a driver could still get around it.',
    lsass: () => 'The step reads as a theft of passwords in memory; the records do not show how it was done.',
    roasting: () => 'The ticket can still be asked for, but its password would be too long to find.',
    'local-reused': (a) => `The local account ${a.account} opened ${a.n} hosts with what works on one.`,
    'local-once': (a) => `The local account ${a.account} was used from another host: it is stopped if its password came from there.`,
    'remote-child': (a) => `The program was started by ${a.parent}.`,
    'remote-service': () => 'A service was installed from another host: the rule only covers what PsExec and WMI start.',
    segment: (a) => `${a.from} reached ${a.to}: it is stopped if the two had no need to talk.`,
    egress: () => 'It depends on whether the destination was allowed.',
    'some-records': (a) => `It acts on ${a.n} of the step’s ${a.of} records.`,
    'unread-records': (a) => `${a.n} of the step’s ${a.of} records were not read.`,
    analyst: (a) => `Analyst: ${a.reason}`,
  },
  need: {
    session: 'it happened in the logon session opened there',
    process: 'its program was started there',
    hop: 'it is part of the same move to the host',
    source: 'the move came from the session opened there',
    address: 'it came from the address signed in from there',
    mail: 'it follows that message',
    lure: 'the password may come from that message',
    presence: 'that session was open on the host at the time',
  },
  group: { identity: 'Accounts and sign-in', mail: 'Mail', exposure: 'Exposed systems', host: 'Workstations and servers', network: 'Network' },
  per: { once: 'once', month: 'a month', year: 'a year' },
  basis: { quote: 'quote', estimate: 'estimate' },
  report: {
    title: 'What would have stopped it',
    intro:
      'The recorded steps of the attack, read again with security controls in place. A step is counted as stopped only when its record states what the control refuses; where the records leave it open, it is counted as uncertain.',
    stale: 'The case changed after this was worked out.',
    story: (title) => `Attack replayed: ${title}.`,
    result: (n) =>
      `With the controls below in place, of ${n.attack} step(s) of the attack: ${n.stopped} stopped, ${n.unreached} not reached because an earlier step is stopped, ${n.maybe} uncertain, ${n.goesOn} still happening.`,
    head: ['Control', 'What to set', 'Steps ended by it, in addition to those above', 'Cost'],
    adds: (sure, maybe) => `${sure}${maybe > 0 ? `, and ${maybe} uncertain` : ''}`,
    noPrice: 'not priced',
    total: (once, year) => `Total of the prices entered: ${[once && `${once} once`, year && `${year} a year`].filter(Boolean).join(', ')}.`,
    estimated: 'Some of these prices are estimates of the analyst, not quotes.',
    quoted: 'These prices are quotes entered by the analyst.',
    unpriced: (n) => `${n} control(s) have no price: the total leaves them out.`,
    steps: 'Step by step',
    stepHead: ['Time (UTC)', 'Step', 'With the controls', 'Why'],
    more: (n) => `${n} more step(s) are not listed.`,
    limitsHead: 'What this does not say',
    limits: [
      'It replays what was recorded. An intruder who is stopped usually tries another way, which no record shows.',
      'It assumes each control is set up as described, for every account and host concerned.',
      'Alerting, log retention and backups are not listed: they detect or repair, and stop no step.',
    ],
    analyst: 'decided by the analyst',
  },
}

const FR: ControlWords = {
  control: {
    mfa: { name: 'Authentification multifacteur pour tous les comptes', set: 'Un second facteur à chaque connexion, dans le cloud et sur les accès distants.' },
    'mfa-strong': {
      name: 'Connexion résistante à l’hameçonnage (clés d’accès, clés FIDO2)',
      set: 'Une force d’authentification qui n’accepte que les clés d’accès, les clés de sécurité ou les certificats.',
    },
    'managed-device': { name: 'Connexion depuis les seuls appareils gérés', set: 'Un accès conditionnel qui exige un appareil conforme.' },
    'no-device-code': { name: 'Connexion par code d’appareil bloquée', set: 'Un accès conditionnel qui bloque ce flux, avec des exceptions pour les appareils qui en ont besoin.' },
    'no-legacy-auth': {
      name: 'Authentification héritée bloquée',
      set: 'Un accès conditionnel qui bloque les clients incapables de demander un second facteur (IMAP, POP, SMTP, Exchange ActiveSync).',
    },
    'app-consent': { name: 'Consentement aux applications réservé aux administrateurs', set: 'Le consentement des utilisateurs désactivé, remplacé par une demande à un administrateur.' },
    lockout: { name: 'Verrouillage et mots de passe interdits', set: 'Les mots de passe faux répétés refusés, et les mots de passe courants interdits.' },
    'security-info': { name: 'Enregistrement des méthodes de connexion et des appareils protégé', set: 'Un accès conditionnel sur l’enregistrement des informations de sécurité et des appareils.' },
    'role-approval': { name: 'Approbation pour les rôles d’administration', set: 'Des rôles donnés pour une durée limitée, après approbation (Privileged Identity Management).' },
    'mail-filter': { name: 'Filtre d’hameçonnage et de logiciels malveillants sur la messagerie', set: 'Les liens et les pièces jointes examinés avant la remise et au moment du clic.' },
    dmarc: { name: 'Messages en échec DMARC refusés', set: 'La passerelle rejette ou met en quarantaine un message dont l’expéditeur échoue à DMARC.' },
    'attachment-types': { name: 'Types de pièces jointes dangereux refusés', set: 'Les programmes, scripts, raccourcis et images disque refusés par la passerelle de messagerie.' },
    'no-forwarding': { name: 'Transfert automatique vers l’extérieur refusé', set: 'Le transfert externe désactivé dans la stratégie de courrier sortant.' },
    patch: { name: 'Mises à jour de sécurité appliquées', set: 'Les systèmes exposés et les postes tenus à jour.' },
    'not-exposed': { name: 'Accès distants fermés à Internet', set: 'Le bureau à distance et le partage de fichiers fermés de l’extérieur, accessibles par un VPN ou une passerelle.' },
    waf: { name: 'Pare-feu applicatif web', set: 'Les requêtes vers les sites exposés filtrées, en mode blocage.' },
    'web-write': { name: 'Dossiers web en lecture seule pour le serveur web', set: 'Le compte du site ne peut pas écrire de fichiers que le serveur exécute.' },
    office: {
      name: 'Macros et processus enfants d’Office bloqués',
      set: 'Les macros des fichiers venus d’Internet bloquées, et la règle de réduction de la surface d’attaque sur les processus enfants d’Office.',
    },
    'allow-list': { name: 'Seuls les programmes approuvés s’exécutent', set: 'Un contrôle des applications (WDAC ou AppLocker) qui fait confiance à Windows et à Program Files.' },
    endpoint: { name: 'Protection des postes en mode blocage', set: 'Un EDR ou un antivirus qui bloque les comportements, sur chaque machine.' },
    tamper: { name: 'Antivirus protégé contre les modifications', set: 'La protection contre les falsifications de Defender activée.' },
    'no-local-admin': { name: 'Pas de droits d’administrateur pour les utilisateurs', set: 'Les comptes du quotidien ne sont pas administrateurs locaux ; l’administration a ses propres comptes.' },
    lsass: { name: 'Mots de passe en mémoire protégés', set: 'La protection LSA, ou la règle de réduction de la surface d’attaque sur LSASS.' },
    'service-accounts': { name: 'Comptes de service gérés', set: 'Des mots de passe longs qui changent d’eux-mêmes (gMSA), avec des tickets AES seulement.' },
    laps: { name: 'Un mot de passe d’administrateur local différent par machine', set: 'Windows LAPS.' },
    'remote-exec': { name: 'Programmes lancés par PsExec et WMI bloqués', set: 'La règle de réduction de la surface d’attaque sur PsExec et WMI.' },
    segment: { name: 'Machines isolées les unes des autres', set: 'SMB, RDP et WinRM refusés entre les machines qui n’en ont pas besoin.' },
    egress: { name: 'Connexions sortantes filtrées', set: 'Les machines accèdent à Internet par un proxy qui refuse les destinations inconnues.' },
  },
  patch: (cve) => ({ name: `Correctif de ${cve} installé`, set: 'La mise à jour de l’éditeur, ou sa mesure de contournement.' }),
  effect: { stops: 'l’arrête', may: 'peut l’arrêter', no: 'ne l’arrête pas' },
  state: { stopped: 'arrêtée', unreached: 'non atteinte', maybe: 'incertaine', 'goes-on': 'a toujours lieu' },
  why: {
    'mfa-single': () => 'L’enregistrement indique qu’un seul facteur a suffi pour cette connexion.',
    'mfa-met': () => 'L’enregistrement indique que le second facteur était déjà exigé, et qu’il a été passé.',
    'mfa-unknown': () => 'L’enregistrement ne dit pas si un second facteur était exigé.',
    'mfa-legacy': (a) => `Le client (${a.client}) ne peut pas demander de second facteur : il n’est arrêté que si la règle couvre ces clients.`,
    'mfa-aitm': () => 'L’utilisateur a passé le second facteur sur une page d’hameçonnage qui le relayait.',
    'mfa-replay': () => 'La session a été prise après la connexion de l’utilisateur : aucun facteur n’est redemandé.',
    'mfa-device-code': () => 'L’utilisateur a terminé la connexion pour l’intrus, second facteur compris.',
    'mfa-remote': () => 'Un second facteur sur le VPN ou la passerelle aurait demandé plus que le mot de passe. L’enregistrement ne dit pas comment cet accès est protégé.',
    'strong-aitm': () => 'Une clé d’accès ou une clé de sécurité ne répond qu’au vrai site : la page relais n’aurait rien obtenu.',
    'strong-push': () => 'Avec une clé d’accès ou une clé de sécurité, il n’y a pas de demande à approuver.',
    'strong-met': () => 'Un second facteur a été passé ; l’enregistrement ne dit ni lequel, ni comment l’intrus l’a passé.',
    'device-unmanaged': () => 'L’enregistrement indique que l’appareil n’était pas conforme.',
    'device-managed': () => 'L’enregistrement indique que l’appareil était conforme.',
    'device-unknown': () => 'L’enregistrement ne dit rien de la conformité de l’appareil.',
    'device-replay': () => 'Un nouveau jeton aurait été refusé sur un autre appareil ; un jeton déjà émis reste valable jusqu’à son expiration.',
    'device-code': () => 'La connexion a été terminée par l’utilisateur : la vérification de l’appareil dépend de la règle.',
    'device-code-flow': () => 'La connexion a utilisé un code d’appareil.',
    legacy: (a) => `La connexion a utilisé un client hérité (${a.client}).`,
    'consent-user': () => 'Le consentement a été donné par l’utilisateur, pas par un administrateur.',
    'consent-admin': () => 'Le consentement a été donné par un administrateur : le réglage ne s’applique pas à lui.',
    'consent-unknown': () => 'L’enregistrement ne dit pas si le consentement vient de l’utilisateur ou d’un administrateur.',
    guessed: (a) => `${a.n} mot(s) de passe de ce compte ou de cette adresse ont été refusés dans la journée qui précède.`,
    'security-info': () => 'Cela dépend de ce que la règle exige : l’intrus tenait déjà une session.',
    role: () => 'Cela dépend de qui approuve, et de si l’intrus tenait le compte d’un approbateur.',
    filter: () => 'Le message a été remis : un autre filtre, ou un filtre plus strict, aurait pu l’arrêter.',
    'dmarc-fail': () => 'L’enregistrement indique que le message a échoué à DMARC.',
    'dmarc-pass': () => 'Le message a passé DMARC : le domaine de l’expéditeur est bien le sien.',
    'dmarc-none': () => 'L’enregistrement ne donne aucun échec DMARC sur lequel agir.',
    'type-refused': (a) => `Le message portait un fichier .${a.ext}.`,
    'type-page': (a) => `Le message portait un fichier .${a.ext}, que certaines organisations doivent accepter.`,
    'type-archive': () => 'Le message portait une archive contenant un tel fichier : la passerelle doit regarder à l’intérieur.',
    'type-usual': () => 'La pièce jointe est d’un type ordinaire.',
    'forward-out': (a) => `Le courrier était transféré vers ${a.domain}, hors de l’organisation. La règle peut toujours être créée, mais rien ne sort.`,
    'forward-in': () => 'Le courrier était transféré à l’intérieur de l’organisation.',
    'forward-unknown': () => 'L’enregistrement ne donne pas d’adresse complète : rien ne dit si elle est externe.',
    'patch-unnamed': () => 'L’étape se lit comme l’exploitation d’une vulnérabilité qu’aucun enregistrement ne nomme.',
    'patch-undated': (a) => `Le correctif de ${a.cve} l’arrête s’il était disponible à ce moment : saisir sa date de publication.`,
    'patch-dated': (a, at) => `Le correctif de ${a.cve} était disponible depuis le ${at(Number(a.since))}.`,
    'patch-late': (a, at) => `Le correctif de ${a.cve} n’était pas disponible avant le ${at(Number(a.since))}.`,
    'not-yet': (a, at) => `La mesure n’est en place qu’à partir du ${at(Number(a.since))}.`,
    'exposed-rdp': (a) => `Le bureau à distance a été ouvert directement depuis Internet (${a.ip}).`,
    'exposed-smb': (a) => `Une ouverture de session réseau est venue directement d’Internet (${a.ip}).`,
    'exposed-service': () => 'L’étape a utilisé un service d’accès distant : les enregistrements ne disent pas s’il doit rester ouvert.',
    waf: () => 'Un filtre peut reconnaître la requête ; elle peut aussi être écrite pour passer.',
    'web-write': () => 'Le fichier est arrêté s’il a été écrit par le compte du site.',
    'macro-mail': () => 'La pièce jointe contient une macro et est arrivée par courrier.',
    'office-child': (a) => `Le programme a été lancé par ${a.parent}.`,
    'allow-path': (a) => `${a.name} s’est exécuté depuis un dossier où les utilisateurs peuvent écrire.`,
    'allow-script': (a) => `${a.name} fait partie de Windows : il reste autorisé, avec des scripts restreints.`,
    'allow-trusted': (a) => `${a.name} s’est exécuté depuis un dossier de confiance : il aurait été autorisé.`,
    endpoint: () => 'C’est le genre de comportement que ces produits recherchent ; les enregistrements ne disent pas si l’un d’eux l’aurait bloqué.',
    'defender-off': () => 'La commande désactivait Defender, ce que la protection contre les falsifications refuse.',
    'defender-changed': () => 'L’étape a modifié les réglages de Defender : les exclusions ne sont protégées que dans certaines configurations.',
    uac: () => 'Contourner le contrôle de compte d’utilisateur suppose un compte déjà administrateur.',
    'needs-admin': () => 'L’étape demande des droits d’administrateur ; les enregistrements ne disent pas d’où l’intrus les tenait.',
    'lsass-read': () => 'Un programme a lu la mémoire de LSASS. Un intrus capable de charger un pilote pourrait encore contourner la protection.',
    lsass: () => 'L’étape se lit comme un vol de mots de passe en mémoire ; les enregistrements ne montrent pas comment il a été fait.',
    roasting: () => 'Le ticket peut toujours être demandé, mais son mot de passe serait trop long pour être retrouvé.',
    'local-reused': (a) => `Le compte local ${a.account} a ouvert ${a.n} machines avec ce qui fonctionne sur une seule.`,
    'local-once': (a) => `Le compte local ${a.account} a été utilisé depuis une autre machine : il est arrêté si son mot de passe en venait.`,
    'remote-child': (a) => `Le programme a été lancé par ${a.parent}.`,
    'remote-service': () => 'Un service a été installé depuis une autre machine : la règle ne couvre que ce que PsExec et WMI lancent.',
    segment: (a) => `${a.from} a atteint ${a.to} : l’étape est arrêtée si les deux n’avaient pas besoin de communiquer.`,
    egress: () => 'Cela dépend de si la destination était autorisée.',
    'some-records': (a) => `La mesure agit sur ${a.n} des ${a.of} enregistrements de l’étape.`,
    'unread-records': (a) => `${a.n} des ${a.of} enregistrements de l’étape n’ont pas été lus.`,
    analyst: (a) => `Analyste : ${a.reason}`,
  },
  need: {
    session: 'elle a eu lieu dans la session ouverte à cette étape',
    process: 'son programme a été lancé à cette étape',
    hop: 'elle fait partie du même passage vers la machine',
    source: 'le passage vient de la session ouverte à cette étape',
    address: 'elle vient de l’adresse connectée à cette étape',
    mail: 'elle suit ce message',
    lure: 'le mot de passe peut venir de ce message',
    presence: 'cette session était ouverte sur la machine à ce moment',
  },
  group: { identity: 'Comptes et connexion', mail: 'Messagerie', exposure: 'Systèmes exposés', host: 'Postes et serveurs', network: 'Réseau' },
  per: { once: 'une fois', month: 'par mois', year: 'par an' },
  basis: { quote: 'devis', estimate: 'estimation' },
  report: {
    title: 'Ce qui l’aurait arrêtée',
    intro:
      'Les étapes enregistrées de l’attaque, relues avec des mesures de sécurité en place. Une étape n’est comptée comme arrêtée que si son enregistrement établit ce que la mesure refuse ; quand les enregistrements ne tranchent pas, elle est comptée comme incertaine.',
    stale: 'Le dossier a changé depuis ce calcul.',
    story: (title) => `Attaque rejouée : ${title}.`,
    result: (n) =>
      `Avec les mesures ci-dessous en place, sur ${n.attack} étape(s) de l’attaque : ${n.stopped} arrêtée(s), ${n.unreached} non atteinte(s) parce qu’une étape antérieure est arrêtée, ${n.maybe} incertaine(s), ${n.goesOn} qui a (ont) toujours lieu.`,
    head: ['Mesure', 'À mettre en place', 'Étapes supprimées, en plus des précédentes', 'Coût'],
    adds: (sure, maybe) => `${sure}${maybe > 0 ? `, et ${maybe} incertaine(s)` : ''}`,
    noPrice: 'non chiffrée',
    total: (once, year) => `Total des prix saisis : ${[once && `${once} une fois`, year && `${year} par an`].filter(Boolean).join(', ')}.`,
    estimated: 'Une partie de ces prix sont des estimations de l’analyste, pas des devis.',
    quoted: 'Ces prix sont des devis saisis par l’analyste.',
    unpriced: (n) => `${n} mesure(s) n’ont pas de prix : le total ne les compte pas.`,
    steps: 'Étape par étape',
    stepHead: ['Heure (UTC)', 'Étape', 'Avec les mesures', 'Pourquoi'],
    more: (n) => `${n} autre(s) étape(s) ne sont pas listées.`,
    limitsHead: 'Ce que cela ne dit pas',
    limits: [
      'C’est la relecture de ce qui a été enregistré. Un intrus arrêté essaie en général un autre chemin, qu’aucun enregistrement ne montre.',
      'Chaque mesure est supposée réglée comme décrit, pour tous les comptes et machines concernés.',
      'Les alertes, la conservation des journaux et les sauvegardes ne sont pas listées : elles détectent ou réparent, et n’arrêtent aucune étape.',
    ],
    analyst: 'décidé par l’analyste',
  },
}

export const controlWords = (lang: string): ControlWords => (lang === 'fr' ? FR : EN)

/** A control's name and what to set, with the fix of a named vulnerability worded from its number. */
export function controlName(w: ControlWords, id: string): { name: string; set: string } {
  return id.startsWith('patch:') ? w.patch(id.slice(6)) : (w.control[id] ?? { name: id, set: '' })
}

export const whyText = (w: ControlWords, v: Pick<Verdict, 'why' | 'args'>, at: When): string => w.why[v.why]?.(v.args, at) ?? v.why
