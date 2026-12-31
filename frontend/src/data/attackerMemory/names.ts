/**
 * Whether a value names the client. The names are those the pseudonyms are made from
 * (data/anonymize/engine.ts): the case's settings, its accounts, machines and domains, the words the
 * analyst listed, and the names that imitate the client's (`acme-login.com` says who was attacked).
 */
import { IDENTITY_FACETS, loadTerms } from '../../ai/gateway'
import type { Case } from '../../db/schema'
import { Anonymizer } from '../anonymize/engine'
import { ORDINARY } from '../anonymize/ordinary'
import { Pseudonymizer } from '../anonymize/pseudonyms'
import { getSource } from '../source'

const PLAIN = new Set('case cases incident incidents phishing ransomware investigation test demo audit server servers client compromise breach alert mail email'.split(' '))

export async function clientNames(kase: Case, domains: string[]): Promise<(value: string) => boolean> {
  // a case is often named after its client, in one word: the engine reads whole names only
  const title = kase.name.split(/[^\p{L}\p{N}]+/u).filter((w) => w.length >= 4 && !/^\d+$/.test(w) && !PLAIN.has(w.toLowerCase()) && !ORDINARY.has(w.toLowerCase()))
  const terms = [...(await loadTerms(kase.id!)), ...title]
  const a = new Anonymizer(await Pseudonymizer.create(crypto.getRandomValues(new Uint8Array(32))), { strictNames: true, keepRuleIds: false, terms, decode: false })
  a.learn('case', kase)
  const source = getSource(kase)
  // a client that cannot be read must not pass for one with no name: this throws, and nothing is offered
  for (const [table, field, key] of IDENTITY_FACETS) for (const v of await source.facets(table, field, 5000)) if (typeof v.value === 'string') a.learnField(key, v.value)
  for (const d of domains) a.learnField('fromdomain', d)
  a.finish()
  return (value) => {
    const left = a.leftovers(value)
    return a.text(value) !== value || left.plain.length + left.inside.length > 0
  }
}
