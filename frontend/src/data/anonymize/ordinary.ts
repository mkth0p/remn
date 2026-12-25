/**
 * Words of everyday English and French, and of an investigation's vocabulary, that are also somebody's
 * name or part of a display name ("Will Mark", "Service Report", "Rapport Final"). Written without a
 * capital, one of these is read as the word and stays; every other name is replaced however it is
 * written. Left out on purpose: words mostly met as names (pierre, claire, martin, rose, marchand).
 */
const TEXT = `
about above access accessed according account accounts action actions active activity actor added address addresses administration after again against agent agents alarm all allow
allowed already also alternative always analysis analyst and another answer any anything application applications archive are area around artifact asked asset assets attached
attachment attack attacker audit available away back base based batch because been before began behind being below best better between binary black block blocked board body book
both box branch bridge brief bring browser brute build building built business but button bytes call called came can cannot card case cases cause center central centre chance change
changed changes channel check checked child choice city clean clear cleared click client clients close closed cluster code collection column come command commands common company
complete compromise conference confirm confirmed connect connected connection connections console content context control controller copied copy core could count country course cover
create created creation credential credentials critical cross current customer daily danger dark data database date dates day days deep default delete deleted delivery deny department
design desk detail details detected detection device devices did different digital direct directory disable disabled discovery disk display does domain done door down download
downloaded drive driver drop dropped dump during each early east easy edge either else email employee empty enable enabled encoded end engine engineer enough enter enterprise entity
entry environment error errors escalation even event events ever every evidence example except exchange executable execute executed execution exe dll exist expected explain export
exposed external extra fact factory fail failed failure false far fast feature few field fields fifth file files filter final finance find finding findings fine finish fire first
fit five fix flag flags floor flow folder follow followed following for force foreign forensic form format forward found four frame free fresh friend from front full function further
game garden gate gave general get give given global goes gold gone good got grant granted graph great green ground group groups grow guide had half hall hand handle hard has hash
have head heavy held help her here hidden high hill him his history hit hits hold home hope host hosts hour hours house how human hunt hunter hybrid identity image impact import important incident incidents
include included indicator info information initial inside install installed instance integration internal internet into investigation invoice issue item its itself jump just keep
kernel key keys kill kind king know known lack lake land language large last late later launch law lay lead leader leads learn least leave left legal less let letter level library
license life light like likely limit line link linked links list listed listen little load loaded local location lock locked log logged login logoff logon logons logs long look
looked loop lost low lower machine made mail mailbox mails main maintenance make malicious malware man manage management manager many map mark marked market master match matched may
maybe mean means media medium meeting member members memory message messages method middle might mile mine minute minutes miss missing mobile mode model modified module moment money
monitor month more morning most mount move moved movement much multiple must name named names near need needs network never new news next nice night nine node none nor normal north not
note notes nothing notice now null number object off offer office officer often old once one online only open opened operation operations operator option order origin original other
others our out output outside over own owner package page pages paper parent park part parts party pass password past patch path paths pattern pay payload payment people per perhaps
period permission person personal phase phishing phone piece pipe place plain plan planning platform play please plus point policy pool poor port ports possible post power present
press previous price primary print printer private privilege privileged process processes product production profile program programs project proof property proxy public pull purchase
push put quality query question quick quiet quite raise ran range rare rate rather raw reach read reader ready real reason receive received recent record records recovery red refused region
register registry related release remain remote remove removed replace reply report reported reports request requests required research reset resource response rest result results return
review rich right ring risk river road role roles room root round route rule rules run running runs safe said same sample save saw say scan scheduled scope score screen script scripts
search season second secret section secure security see seen select self send sender sending sense sent sequence series serve server servers service services session sessions set
setting settings setup seven several shadow share shared sharp she shell shift ship short should show shown side sign signal signature signed silent similar simple since single site
sites six size skip small smart soft software some something soon source sources south space speak special specific speed spread spring staff stage standard star start started starts
state status stay steal step steps still stock stolen stone stop stopped storage store stored story storm stream street string strong student studio study subject success successful such suite
summary summer support sure suspect suspicious system systems table take taken target targets task tasks team teams tech technical technician technique tell template temporary ten tenant
terminal test text than thanks that the their them then there these they thing things think third this those though thread threat three through ticket time timeline times tiny title today
together token tool tools top total touch toward tower trace traffic training transfer tree trial triage tried trigger true trust trusted try turn two type types under unit united unknown
unless until unusual upload upon upper url usage use used user users uses using usual valid value values vendor verify version very via view virtual visit visitor volume wait walk wall
want warning was watch water way weak web week weeks well went were west what wheel when where whether which while white who whole whose why wide wild will win wind window windows winter
wire with within without wood word words work worked worker working works workshop workstation world worth would write written wrong year years yellow yes yesterday yet you young your zero zone
ceo cfo cio cto ciso dpo vip edr mdr iam usb com net org sys tmp bin dat txt pdf doc xls csv zip iso log api sql ssh rdp smb dns url ip4 utc gmt
accès accueil achat achats action activité adresse affaires agence alerte analyse analyste après aussi autre autres aux avant avec bien bon bonne bureau cadre cas cause centre certains
cet cette ceux chaque chef clé client clients code comme comment commerce commande compte comptes connexion conseil contre contrôle copie cours créé dans date dates début demande depuis des
dernier dernière deux direction directeur disque document domaine donc donnée données dont dossier droit droits durée école elle elles encore entre entreprise envoi envoyé équipe erreur est
état été être étude externe fait faire faux fichier fichiers fin final finale fois fort gestion grand grande groupe haut heure heures hors hôte ici incident ingénieur interne jour journal
journée jours juste les leur leurs lien liste local logiciel lors machine mais maison marche même mes message messagerie mise mode mois monde mot nom nombre non nos note notre nous nouveau
nouvelle nuit objet ont ordre ouvert par pare parc partie pas passe pays pendant personne personnel petit petite peu place plan plus point porte possible poste postes pour premier première
près preuve prise processus production produit projet puis quand quatre que quel quelle qui quoi rapport rapports recherche réseau responsable reste résultat retour rien risque rôle sans
sécurité semaine sera serveur serveurs ses session seul seule siège site soir sont source sous stage stagiaire suite sujet sur système table tâche technicien technique temps test toujours
tous tout toute toutes travail très trois type une usine utilisateur utilisateurs vente ventes vers ville voie voir vos votre vue
`

export const ORDINARY: ReadonlySet<string> = new Set(TEXT.normalize('NFC').split(/\s+/).filter(Boolean))
