import { describe, expect, it } from 'vitest'
import { CATEGORIES, countPersonalData, findPersonalData, validIban, validNir, validRib, type CategoryId, type Found } from './personalData'

/**
 * Invented values only: the published example IBANs, card numbers of the payment networks' test
 * sets, and numbers whose check digits were worked out for these tests.
 */
const IBANS = ['FR14 2004 1010 0505 0001 3M02 606', 'DE89370400440532013000', 'GB29 NWBK 6016 1331 9268 19', 'BE68 5390 0754 7034']
const nirKey = (v: string) => {
  let r = 0
  for (const c of v.replace('2A', '19')) r = (r * 10 + Number(c)) % 97
  return String(97 - r).padStart(2, '0')
}
const nir = (v: string) => `${v} ${nirKey(v)}`

const body = (text: string, attachments: { name: string; text?: string }[] = []) => findPersonalData({ subject: '', body: text, attachments })
const ids = (f: Found) => Object.keys(f).sort()

/** What each text holds, category by category; texts holding none are the look-alikes that must stay silent. */
const LABELLED: [string, CategoryId[]][] = [
  [`Merci de virer sur ${IBANS[0]} avant vendredi`, ['bank']],
  [`IBAN: ${IBANS[1]}`, ['bank']],
  ['DE89 3704 0044 0532 0130 00', ['bank']],
  [`Please pay ${IBANS[2]} today`, ['bank']],
  [`Compte ${IBANS[3]}.`, ['bank']],
  ['RIB : 20041 01005 0500013M026 06', ['bank']],
  ['Carte 4111 1111 1111 1111 exp 04/29', ['card']],
  ['card number 5555555555554444', ['card']],
  ['Amex 3782 822463 10005', ['card']],
  [`Mon numéro : ${nir('1850578006084')}`, ['national-id']],
  [`NIR ${nir('2 85 05 2A 006 084'.replace(/ /g, ''))}`, ['national-id']],
  ['numéro de sécurité sociale 1 85 05 78 006 084', ['national-id']],
  ['codice fiscale RSSMRA85T10A562S', ['national-id']],
  ['Registre national 85.07.30-033.28', ['national-id']],
  ['AHV 756.9217.0769.85', ['national-id']],
  ['DNI 12345678Z', ['national-id']],
  ['National Insurance number AB 12 34 56 C', ['national-id']],
  ['SSN 078-05-1120', ['national-id']],
  ['mon BSN is 111222333', ['national-id']],
  ['Steuer-ID 86095742719', ['national-id']],
  ['Passeport n° 12AB34567 valable', ['identity-document']],
  ['passport number: 533401732', ['identity-document']],
  ['L898902C36UTO7408122F1204159ZE184226B<<<<<10', ['identity-document']],
  ['né le 12/05/1985 à Lyon', ['birth-date']],
  ['Date de naissance : 3 mars 1990', ['birth-date']],
  ['Date of birth: 1985-05-12', ['birth-date']],
  ['Tél. 06 12 34 56 78', ['phone']],
  ['call +44 20 7946 0958', ['phone']],
  ['écrire à j.martin@example.org', ['email']],
  ['12 bis rue des Lilas, 69003 Lyon', ['postal-address']],
  ['10 Downing Street, London SW1A 2AA', ['postal-address']],
  ['Hauptstraße 12, 10115 Berlin', ['postal-address']],
  ['Mot de passe : Azerty!2024', ['password']],
  ['je joins mon arrêt de travail', ['health']],
  ['she was hospitalised on Monday', ['health']],
  ['le délégué syndical', ['union']],
  ['extrait de casier judiciaire', ['justice']],
  ['votre bulletin de paie de mars', ['pay-tax']],
  ['your payslip is attached', ['pay-tax']],
  ['le contrat de travail signé', ['employment']],
  // look-alikes
  ['Commande 4111111111111111 expédiée le 3 mai', []],
  ['Order 4111 1111 1111 1112 shipped', []],
  ['Référence FR14 2004 1010 0505 0001 3M02 607', []],
  ['invoice INV-2024-00123456 and PO 78-05-1120', []],
  ['numéro de dossier 1850578006084', []],
  ['version 10.0.19041.1234 build 20240115', []],
  ['Facture 185057800608492 du 12/05/2024', []],
  ['réunion le 12/05/2025 à 14h30', []],
  ['ticket 12345678Z closed', []],
  ['part 111222333, 25 units', []],
  ['Tracking 0123456789012345678', []],
  ['https://example.org/a/0612345678/b', []],
  ['Your password will expire in 3 days: reset it', []],
  ['mot de passe oublié ?', []],
  ['the 2024 budget: 12 000 000 EUR', []],
  ['Meeting ID: 834 5521 9087', []],
  ['le diagnostic de performance énergétique', []],
  ['a union of two tables', []],
  ['passport to success programme', []],
]

describe('findPersonalData', () => {
  it.each(LABELLED)('%s', (text, expected) => expect(ids(body(text))).toEqual([...expected].sort()))

  it('checks the published examples and refuses one changed digit', () => {
    expect(validIban('FR1420041010050500013M02606')).toBe(true)
    expect(validIban('FR1420041010050500013M02607')).toBe(false)
    expect(validRib('20041010050500013M02606')).toBe(true)
    expect(validNir(`1850578006084${nirKey('1850578006084')}`)).toBe(true)
  })

  it('counts one account once, written as an IBAN, without spaces, and as a RIB', () => {
    const f = body('FR14 2004 1010 0505 0001 3M02 606 / FR1420041010050500013M02606 / 20041 01005 0500013M026 06')
    expect(f.bank).toHaveLength(1)
  })

  it('counts one telephone once, national and international', () => {
    expect(body('06 12 34 56 78, +33 6 12 34 56 78, +33 (0)6.12.34.56.78, 0612345678').phone).toHaveLength(1)
  })

  it('never gives a value back', () => {
    const f = JSON.stringify(body(`${IBANS[1]} ${nir('1850578006084')} j.martin@example.org`))
    expect(f).not.toMatch(/3704|85057|martin/)
  })

  it('reads the names of attachments, and their text when there is some', () => {
    expect(ids(body('', [{ name: 'CNI_recto.jpg' }]))).toEqual(['identity-document'])
    expect(ids(body('', [{ name: 'bulletin_de_paie_03-2024.pdf', text: `Net à payer, ${nir('1850578006084')}` }]))).toEqual(['national-id', 'pay-tax'])
    expect(ids(body('', [{ name: 'contribution.pdf' }]))).toEqual([])
  })

  it('reads a long run of digits, letters or spaces in a time that grows with it', () => {
    for (const piece of ['1', 'A', ' ', 'a@', '0 ', '12 rue a ', 'FR14 ', '<', '-']) {
      const t0 = performance.now()
      body(piece.repeat(Math.ceil(200_000 / piece.length)))
      expect(performance.now() - t0).toBeLessThan(4_000)
    }
  })
})

describe('countPersonalData', () => {
  it('keeps established and possible messages apart, and a value in both once', () => {
    const scan = (found: Found, correspondents: string[]) => ({ found, correspondents, attachments: 2, unread: 1 })
    const c = countPersonalData([
      { key: 'a', established: true, scan: scan({ bank: ['1', '2'], health: [] }, ['p', 'q']) },
      { key: 'b', established: false, scan: scan({ bank: ['2', '3'] }, ['q', 'r']) },
      { key: 'c', established: true, scan: scan({}, ['p']) },
      { key: 'd', established: true, scan: null },
    ])
    const bank = c.categories.find((x) => x.id === 'bank')!
    expect(bank).toMatchObject({ established: 1, possible: 1, values: { established: 2, all: 3 }, messages: ['a', 'b'] })
    expect(c.categories.find((x) => x.id === 'health')).toMatchObject({ established: 1, possible: 0, values: null, special: true })
    expect(c).toMatchObject({
      read: { established: 2, possible: 1 },
      notRead: { established: 1, possible: 0 },
      holding: { established: 1, possible: 1 },
      correspondents: { established: 2, all: 3 },
      attachments: { total: 6, unread: 3 },
    })
    expect(c.categories).toHaveLength(CATEGORIES.length)
  })
})
