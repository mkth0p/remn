/** The checker's words, in the languages the report is written in. */
import type { ReportLanguage } from '../data/reportText'
import type { RecordState, Unread } from './evidence'
import type { Verdict } from './check'

const n = (v: number) => v.toLocaleString('en-US')
const s = (v: number) => (v === 1 ? '' : 's')

const en = {
  title: 'Report check',
  open: 'Open a signed report',
  openHint: 'The .html file you were given. It is read in this page and sent nowhere.',
  openOther: 'open another file',
  notReport: (why: string) => `This file is not a signed report this page can read: ${why}.`,
  noCrypto:
    'This browser gives this page no cryptography, so the signature cannot be checked here. Open the file from your disk in a current browser, or check it with openssl (see "Check it without this page").',
  reading: 'reading',
  valid: 'The file is unchanged since it was signed',
  invalid: 'The signature does not match',
  invalidText: 'The content was changed after it was signed, or was signed with another key. Nothing in it is shown, because nothing in it can be relied on. Ask the sender for the file again.',
  draft: 'The report was still a draft when it was signed.',
  signer: 'Signer',
  signerSays: 'as they wrote it; the signature does not prove a name',
  signed: 'Signed',
  signedSays: "by the clock of the signer's machine; the signature does not prove a date",
  caseName: 'Case',
  analyst: 'Analyst',
  key: 'Key fingerprint',
  keyAsk: 'Compare it with the one the signer gave you',
  keyHint:
    'Get it from the signer by another way than this file: a letter, a call, their website. Anyone can make a key and sign with it, so without this step you only know that whoever holds this key made the file.',
  keyPlaceholder: 'paste the fingerprint here',
  keySame: 'Same key',
  keyOther: 'Another key: this file was not signed by the key you were given',
  keyShort: 'A fingerprint has 64 characters',
  meaning: 'What this proves',
  proves: [
    'Not one character of the report, its claims or the records quoted has changed since the signature.',
    'The holder of the key above signed it. Who that is depends on where you got the fingerprint.',
  ],
  notProves: 'What it does not prove',
  notProvesList: [
    'That a conclusion is right. A mistaken conclusion can be signed as well as a sound one.',
    'That the records quoted are in the evidence, until you open your own copy of the evidence below.',
    'That the evidence itself was not altered before the analyst received it, or that it is complete.',
    'The date, or the name of the signer.',
    'That nothing was left out: the file holds what the report says, not the whole case.',
  ],
  selfCheck:
    'This page came with the file. Someone who forged the file could have forged the page too. If much depends on the answer, open the file in a checker you got elsewhere, or use openssl, below.',
  evidence: 'Evidence',
  evidenceHint: 'Open your own copy of these files. Each is recognised by its SHA-256, then the records quoted from it are read again and compared. The files stay in this page.',
  evidenceDrop: 'Open evidence files',
  evidenceHead: ['File', 'Size', 'SHA-256', 'Records quoted', 'Your copy'],
  incomplete: 'not read completely by the analyst',
  noHash: 'no SHA-256 was recorded: this file cannot be recognised',
  notGiven: 'not opened yet',
  given: 'same file',
  noRecord: 'none',
  unknownFile: (name: string, sha: string) => `${name} is not one of the files of this report, or it was changed (SHA-256 ${sha}).`,
  unread: {
    format: 'This page does not read its format. Open the record in a tool of yours, at the place written beside it.',
    zip64: 'This archive is too large a kind for this page. Extract it and open the files themselves.',
    encrypted: 'This archive is protected by a password. Extract it and open the files themselves.',
    member: 'The file inside it was not found by this page. Extract it and open it by itself.',
    'member-hash': 'The file inside it is not the one the analyst read: its SHA-256 differs.',
    error: 'It could not be read.',
  } as Record<Unread, string>,
  claims: 'Claims',
  claimsHint: 'Each statement of the report, what it rests on, and two checks: whether it agrees with the records quoted here, and whether those records are in your copy of the evidence.',
  filter: { all: 'all', trouble: 'not borne out', finding: 'findings', sequence: 'sequences', text: 'written texts', judgement: 'judgements' },
  kind: { finding: 'Finding', sequence: 'Sequence', text: 'Text', judgement: 'Judgement' },
  about: { chain: 'Attack chain', story: 'Story' },
  answer: (q: string) => `the answer to "${q}"`,
  timeline: (when: string) => `the timeline entry of ${when}`,
  verdict: {
    holds: 'agrees with its records',
    partly: 'partly checked',
    nothing: 'names nothing to check',
    absent: 'not borne out',
    contradicted: 'contradicted',
    judgement: 'a judgement',
  } as Record<Verdict, string>,
  verdictHint: {
    holds: 'The records quoted match the rule, or hold the values and times the statement gives.',
    partly: 'What could be checked agrees with the records quoted.',
    nothing: 'It names no address, account or hash to look for in the records.',
    absent: 'A record or a value it relies on is not in this file.',
    contradicted: 'A record quoted says something else.',
    judgement: 'What a person concluded. It can be argued from the claims under it; no program can confirm it.',
  } as Record<Verdict, string>,
  step: (i: number, what: 'record' | 'time' | 'host' | 'ip', said: string) =>
    what === 'record'
      ? `step ${i}: its record was no longer in the case (${said})`
      : what === 'time'
        ? `step ${i}: its record has another time than ${said}`
        : `step ${i}: its record does not name ${said}`,
  withheld: (f: string) => `left out of this file on purpose, so not checked against: ${f}`,
  ruleUnread: 'its rule could not be run again on the records quoted',
  moreSteps: (m: number) => `${n(m)} more step${s(m)} of it ${m === 1 ? 'is' : 'are'} not quoted`,
  rule: 'The rule, as it was run',
  ruleHint: 'Each record is tested again against the conditions of the rule. How many records it asks for, and within what time, is not counted again.',
  by: { ai: 'drafted by a model', analyst: 'written by the analyst' },
  restsOn: 'Rests on',
  records: (q: number, c: number) => (c > q ? `${n(q)} of the ${n(c)} records it cites are quoted` : `${n(q)} record${s(q)} quoted`),
  recordNo: 'record',
  gone: 'a record that was no longer in the case',
  state: { same: 'in your copy, the same', found: 'in your copy', differs: 'differs in your copy', missing: 'not in your copy', unread: 'file recognised, record not read' } as Record<
    RecordState,
    string
  >,
  stateFound: (absent: string[], looked: number) =>
    `${n(looked - absent.length)} of ${n(looked)} values found word for word. Written another way in the file, or worked out by the analyst's tool: ${absent.join(', ')}.`,
  uncompared: (f: string) => `Not compared with your copy, because the analyst's tool worked it out or this page does not read that part of the file: ${f}.`,
  ruleUncompared: (f: string) =>
    `In your copy, the records were found, but the rule also reads what this page cannot compare with it (${f}). For that part you have the analyst's word, until you look at the record itself.`,
  notOpened: 'evidence not opened',
  claimEvidence: (same: number, all: number) => `${n(same)} of ${n(all)} record${s(all)} found in your copy`,
  asQuoted: 'quoted',
  asRead: 'in your copy',
  report: 'The report',
  reportHint: 'As it was signed.',
  byHand: 'Check it without this page',
  byHandText: 'Python takes the signed content out of the file, and openssl checks the signature. Nothing of this page is used. In a terminal, in the folder of the file:',
  byHandEnd: 'The first command of openssl must print "Verified OK", the second the fingerprint above. payload.json is what was signed: the claims, the records and the report are in it as text.',
  file: 'this-report.html',
  summary: (ok: number, bad: number, judged: number) => `Agreeing with their records: ${n(ok)}. Not borne out or contradicted: ${n(bad)}. Judgements: ${n(judged)}.`,
}
export type Words = typeof en

const fn = (v: number) => v.toLocaleString('fr-FR')
const p = (v: number) => (v > 1 ? 's' : '')
const fr: Words = {
  title: 'Vérification du rapport',
  open: 'Ouvrir un rapport signé',
  openHint: "Le fichier .html qui vous a été remis. Il est lu dans cette page et n'est envoyé nulle part.",
  openOther: 'ouvrir un autre fichier',
  notReport: (why) => `Ce fichier n'est pas un rapport signé que cette page peut lire (${why}).`,
  noCrypto:
    'Ce navigateur ne donne pas accès à la cryptographie à cette page : la signature ne peut pas être vérifiée ici. Ouvrez le fichier depuis votre disque dans un navigateur à jour, ou vérifiez-le avec openssl (voir « Vérifier sans cette page »).',
  reading: 'lecture',
  valid: "Le fichier n'a pas changé depuis sa signature",
  invalid: 'La signature ne correspond pas',
  invalidText: "Le contenu a été modifié après la signature, ou signé avec une autre clé. Rien n'en est affiché, car rien n'y est fiable. Redemandez le fichier à l'expéditeur.",
  draft: 'Le rapport était encore un brouillon au moment de la signature.',
  signer: 'Signataire',
  signerSays: "tel qu'il l'a écrit ; la signature ne prouve pas un nom",
  signed: 'Signé le',
  signedSays: "selon l'horloge de la machine du signataire ; la signature ne prouve pas une date",
  caseName: 'Dossier',
  analyst: 'Analyste',
  key: 'Empreinte de la clé',
  keyAsk: 'Comparez-la à celle que le signataire vous a donnée',
  keyHint:
    "Obtenez-la du signataire autrement que par ce fichier : un courrier, un appel, son site. N'importe qui peut créer une clé et signer avec ; sans cette étape, vous savez seulement que le détenteur de cette clé a produit le fichier.",
  keyPlaceholder: "collez l'empreinte ici",
  keySame: 'Même clé',
  keyOther: "Autre clé : ce fichier n'a pas été signé par la clé qui vous a été donnée",
  keyShort: 'Une empreinte compte 64 caractères',
  meaning: 'Ce que cela prouve',
  proves: [
    "Pas un caractère du rapport, de ses affirmations ou des enregistrements cités n'a changé depuis la signature.",
    "Le détenteur de la clé ci-dessus l'a signé. Savoir de qui il s'agit dépend de la façon dont vous avez obtenu l'empreinte.",
  ],
  notProves: 'Ce que cela ne prouve pas',
  notProvesList: [
    "Qu'une conclusion est juste. Une conclusion erronée se signe aussi bien qu'une bonne.",
    "Que les enregistrements cités sont dans les éléments de preuve, tant que vous n'avez pas ouvert votre propre copie ci-dessous.",
    "Que les éléments de preuve n'ont pas été altérés avant d'être remis à l'analyste, ni qu'ils sont complets.",
    'La date, ni le nom du signataire.',
    "Que rien n'a été omis : le fichier contient ce que dit le rapport, pas tout le dossier.",
  ],
  selfCheck:
    "Cette page est arrivée avec le fichier. Qui aurait falsifié le fichier aurait pu falsifier aussi la page. Si l'enjeu est important, ouvrez le fichier dans un vérificateur obtenu ailleurs, ou utilisez openssl, plus bas.",
  evidence: 'Éléments de preuve',
  evidenceHint: 'Ouvrez votre propre copie de ces fichiers. Chacun est reconnu à son SHA-256, puis les enregistrements qui en sont cités sont relus et comparés. Les fichiers restent dans cette page.',
  evidenceDrop: 'Ouvrir des fichiers de preuve',
  evidenceHead: ['Fichier', 'Taille', 'SHA-256', 'Enregistrements cités', 'Votre copie'],
  incomplete: "lu incomplètement par l'analyste",
  noHash: 'aucun SHA-256 enregistré : ce fichier ne peut pas être reconnu',
  notGiven: 'pas encore ouvert',
  given: 'même fichier',
  noRecord: 'aucun',
  unknownFile: (name, sha) => `${name} n'est pas un fichier de ce rapport, ou il a été modifié (SHA-256 ${sha}).`,
  unread: {
    format: "Cette page ne lit pas ce format. Ouvrez l'enregistrement avec un outil à vous, à l'emplacement indiqué à côté.",
    zip64: 'Cette archive est trop grande pour cette page. Extrayez-la et ouvrez les fichiers eux-mêmes.',
    encrypted: 'Cette archive est protégée par un mot de passe. Extrayez-la et ouvrez les fichiers eux-mêmes.',
    member: "Le fichier qu'elle contient n'a pas été trouvé par cette page. Extrayez-le et ouvrez-le seul.",
    'member-hash': "Le fichier qu'elle contient n'est pas celui que l'analyste a lu : son SHA-256 est différent.",
    error: "Le fichier n'a pas pu être lu.",
  },
  claims: 'Affirmations',
  claimsHint:
    "Chaque affirmation du rapport, ce sur quoi elle repose, et deux vérifications : s'accorde-t-elle avec les enregistrements cités ici, et ces enregistrements sont-ils dans votre copie des éléments de preuve.",
  filter: { all: 'toutes', trouble: 'non étayées', finding: 'constats', sequence: 'enchaînements', text: 'textes rédigés', judgement: 'appréciations' },
  kind: { finding: 'Constat', sequence: 'Enchaînement', text: 'Texte', judgement: 'Appréciation' },
  about: { chain: "Chaîne d'attaque", story: 'Récit' },
  answer: (q) => `la réponse à « ${q} »`,
  timeline: (when) => `l'entrée de chronologie du ${when}`,
  verdict: {
    holds: "s'accorde avec ses enregistrements",
    partly: 'vérifiée en partie',
    nothing: 'ne nomme rien à vérifier',
    absent: 'non étayée',
    contradicted: 'contredite',
    judgement: 'une appréciation',
  },
  verdictHint: {
    holds: "Les enregistrements cités répondent à la règle, ou contiennent les valeurs et les heures que donne l'affirmation.",
    partly: "Ce qui a pu être vérifié s'accorde avec les enregistrements cités.",
    nothing: 'Elle ne nomme ni adresse, ni compte, ni empreinte à chercher dans les enregistrements.',
    absent: "Un enregistrement ou une valeur sur lesquels elle s'appuie ne sont pas dans ce fichier.",
    contradicted: 'Un enregistrement cité dit autre chose.',
    judgement: "Ce qu'une personne a conclu. Cela se discute à partir des affirmations listées dessous ; aucun programme ne peut le confirmer.",
  },
  step: (i, what, said) =>
    what === 'record'
      ? `étape ${i} : son enregistrement n'était plus dans le dossier (${said})`
      : what === 'time'
        ? `étape ${i} : son enregistrement porte une autre heure que ${said}`
        : `étape ${i} : son enregistrement ne nomme pas ${said}`,
  withheld: (f) => `laissé volontairement hors de ce fichier, donc non vérifié : ${f}`,
  ruleUnread: "sa règle n'a pas pu être rejouée sur les enregistrements cités",
  moreSteps: (m) => `${fn(m)} autre${p(m)} étape${p(m)} non citée${p(m)}`,
  rule: "La règle, telle qu'elle a été exécutée",
  ruleHint: "Chaque enregistrement est de nouveau confronté aux conditions de la règle. Le nombre d'enregistrements qu'elle exige, et dans quel délai, n'est pas recompté.",
  by: { ai: 'rédigé par un modèle', analyst: "écrit par l'analyste" },
  restsOn: 'Repose sur',
  records: (q, c) => (c > q ? `${fn(q)} des ${fn(c)} enregistrements sur lesquels elle s'appuie sont cités` : `${fn(q)} enregistrement${p(q)} cité${p(q)}`),
  recordNo: 'enregistrement',
  gone: "un enregistrement qui n'était plus dans le dossier",
  state: { same: 'dans votre copie, identique', found: 'dans votre copie', differs: 'différent dans votre copie', missing: 'absent de votre copie', unread: 'fichier reconnu, enregistrement non lu' },
  stateFound: (absent, looked) =>
    `${fn(looked - absent.length)} valeurs sur ${fn(looked)} retrouvées mot pour mot. Écrites autrement dans le fichier, ou déduites par l'outil de l'analyste : ${absent.join(', ')}.`,
  uncompared: (f) => `Non comparé à votre copie, car déduit par l'outil de l'analyste ou situé dans une partie du fichier que cette page ne lit pas : ${f}.`,
  ruleUncompared: (f) =>
    `Les enregistrements ont été retrouvés dans votre copie, mais la règle lit aussi ce que cette page ne peut pas y comparer (${f}). Sur ce point, vous n'avez que la parole de l'analyste, tant que vous n'avez pas examiné l'enregistrement lui-même.`,
  notOpened: 'preuve non ouverte',
  claimEvidence: (same, all) => `${fn(same)} enregistrement${p(same)} sur ${fn(all)} retrouvé${p(same)} dans votre copie`,
  asQuoted: 'cité',
  asRead: 'dans votre copie',
  report: 'Le rapport',
  reportHint: "Tel qu'il a été signé.",
  byHand: 'Vérifier sans cette page',
  byHandText: "Python extrait le contenu signé du fichier, puis openssl vérifie la signature. Rien de cette page n'est utilisé. Dans un terminal, dans le dossier du fichier :",
  byHandEnd:
    "La première commande openssl doit afficher « Verified OK », la seconde l'empreinte ci-dessus. payload.json est ce qui a été signé : les affirmations, les enregistrements et le rapport y figurent en texte.",
  file: 'ce-rapport.html',
  summary: (ok, bad, judged) => `En accord avec leurs enregistrements : ${fn(ok)}. Non étayées ou contredites : ${fn(bad)}. Appréciations : ${fn(judged)}.`,
}

export const WORDS: Record<ReportLanguage, Words> = { en, fr }

/** The check by hand; docs/verifiable-report.md gives the same, and a test runs it. */
export const byHand = (file: string) => `python3 - ${file} <<'END'
import base64, gzip, re, sys
text = open(sys.argv[1], encoding="utf-8").read()
def part(name):
    (found,) = re.findall('id="remn-%s">([A-Za-z0-9+/=]+)<' % name, text)
    return base64.b64decode(found)
open("payload.json", "wb").write(gzip.decompress(part("payload")))
open("signature.der", "wb").write(part("signature"))
open("key.der", "wb").write(part("key"))
END
openssl pkey -pubin -inform DER -in key.der -out key.pem
openssl dgst -sha256 -verify key.pem -signature signature.der payload.json
openssl dgst -sha256 key.der`
