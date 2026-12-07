// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { outbound, resetShields, shieldFor } from '../ai/gateway'
import { defaultSettings, RemnDB, setDb, type Case } from '../db/schema'
import { useStore } from '../state/store'
import { AnonymizationView } from './AnonymizationView'

let db: RemnDB
const kase: Case = { id: 1, name: 'ACME exfiltration', createdAt: 1, updatedAt: 1, storage: 'browser', settings: { ...defaultSettings(), internalDomains: ['acme-corp.fr'] } }

beforeEach(async () => {
  db = new RemnDB(`anon-${Math.random()}`)
  setDb(db)
  await db.cases.add(kase)
  useStore.setState({ currentCase: kase, aiShield: null, aiConfig: { ...useStore.getState().aiConfig, transport: 'claude', pseudonyms: 'auto', pseudonymExternal: false, pseudonymStrict: false } })
  resetShields()
})
afterEach(async () => {
  cleanup()
  await db.delete()
  setDb(null)
})

/** One turn through the gateway, as the agent loop sends it. */
async function sendTurn() {
  const shield = await shieldFor(kase)
  shield.a.learnField('targetuser', 'jdupont')
  shield.a.learnField('targetuser', 'paris')
  outbound(shield, { mode: 'analyst', tools: false, messages: [{ role: 'user', content: 'Did jdupont reach acmepay from Paris, at vpn.acme-corp.fr?' }], context: {} } as unknown as Parameters<
    typeof outbound
  >[1])
  shield.unread('He used user-0000aa.')
  return shield
}

describe('Anonymization page', () => {
  it('shows the choices, what the case tells and that nothing was sent yet', async () => {
    render(<AnonymizationView />)
    expect(await screen.findByText(/on for the model chosen in Settings · 0 name/)).toBeTruthy()
    expect(screen.getByText('acme-corp.fr')).toBeTruthy()
    expect(screen.getByText(/Nothing was sent to a model with pseudonyms in this case yet/)).toBeTruthy()
    fireEvent.click(screen.getByLabelText('never'))
    await waitFor(() => expect(useStore.getState().aiConfig.pseudonyms).toBe('off'))
    expect((await db.kv.get('aiPseudonyms'))?.value).toBe('off')
    expect(screen.getByText(/^off for the model chosen in Settings/)).toBeTruthy()
  })

  it('lists what was replaced and how the turn went, and corrects it from there', async () => {
    const shield = await sendTurn()
    render(<AnonymizationView />)
    const replaced = (await screen.findByText('What was replaced')).closest('.panel') as HTMLElement
    const row = (text: string) => within(replaced).getByText(text).closest('tr') as HTMLElement
    expect(within(row('Paris')).getByText('account')).toBeTruthy()
    expect(row('acme').textContent).toMatch(/organisation name.*org-[0-9a-f]{6}/)
    // the turn: one message, a name left inside a longer word, a pseudonym the answer made up
    const turns = screen.getByText('How the last turns went').closest('.panel') as HTMLElement
    expect(within(turns).getByText('user-0000aa')).toBeTruthy()
    expect(within(turns).getByText(/acmepay ×1/)).toBeTruthy()
    // the message as it left, beside what it was
    expect((screen.getByLabelText('message 1 in the case') as HTMLTextAreaElement).value).toContain('jdupont')
    expect((screen.getByLabelText('message 1 as sent') as HTMLTextAreaElement).value).not.toMatch(/jdupont|acme-corp|paris/i)

    // "acmepay" must never leave; "paris" is no name
    fireEvent.click(within(turns).getByRole('button', { name: 'never leave' }))
    await waitFor(() => expect(shield.terms).toEqual(['acmepay']))
    fireEvent.click(within(row('Paris')).getByRole('button', { name: 'not a name' }))
    await waitFor(() => expect(shield.keep).toEqual(['paris']))
    expect((screen.getByLabelText('words that stay in clear') as HTMLTextAreaElement).value).toBe('paris')
    const out = shield.out('Did jdupont reach acmepay from Paris?')
    expect(out).toContain('from Paris?')
    expect(out).not.toMatch(/jdupont|acmepay/i)
  })
})
