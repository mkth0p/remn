/**
 * A match in words that can leave REMN. They say what this case shows and that it was met before:
 * not where, not when, not how many times, not for whom. Only the traces that count are listed, and
 * every one of them is in this case's own evidence.
 */
import { defang } from '../../util/format'
import type { Hit, Match } from './compare'
import type { TraitKind } from './store'

export const KIND_LABEL: Record<TraitKind, string> = {
  ip: 'address',
  domain: 'domain',
  hash: 'file hash',
  app: 'application id',
  agent: 'client name',
  file: 'file name',
  service: 'service name',
  task: 'scheduled task',
  command: 'command options',
  mailrule: 'mailbox rule name',
  technique: 'technique',
  access: 'way in',
}

const shown = (h: Pick<Hit, 'kind' | 'value'>) => (h.kind === 'ip' || h.kind === 'domain' ? defang(h.value) : h.value)

export function shareable(m: Pick<Match, 'strength' | 'hits'>, language: 'en' | 'fr' = 'en'): string {
  const hits = m.hits.filter((h) => h.counts === 'own' || h.counts === 'limited')
  const fr: Record<TraitKind, string> = {
    ip: 'adresse',
    domain: 'domaine',
    hash: 'empreinte de fichier',
    app: "identifiant d'application",
    agent: 'nom du client',
    file: 'nom de fichier',
    service: 'nom de service',
    task: 'tâche planifiée',
    command: 'options de commande',
    mailrule: 'nom de règle de messagerie',
    technique: 'technique',
    access: "moyen d'accès",
  }
  const list = hits.map((h) => `- ${(language === 'fr' ? fr : KIND_LABEL)[h.kind]}${language === 'fr' ? ' ' : ''}: ${shown(h)}`).join('\n')
  if (language === 'fr')
    return (
      (m.strength === 'strong'
        ? "Une partie de l'infrastructure et des méthodes relevées ici a déjà été observée lors d'une investigation distincte. Plusieurs traces de nature différente concordent, ce qui rend probable un même attaquant."
        : "Une partie des traces relevées ici a déjà été observée lors d'une investigation distincte. Cela suggère un lien sans l'établir.") +
      `\n\n${list}\n\nCe rapprochement porte sur des moyens techniques et n'identifie personne.`
    )
  return (
    (m.strength === 'strong'
      ? 'Some of the infrastructure and methods found here were already seen in a separate investigation. Traces of different kinds agree, which makes one attacker likely.'
      : 'Some of the traces found here were already seen in a separate investigation. This suggests a link and does not establish it.') +
    `\n\n${list}\n\nThe comparison is of technical means and identifies no one.`
  )
}
