import { expect, test, type Page } from '@playwright/test'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const LAB = path.resolve('.e2e-tmp/lab/quick-start')
const FILES = ['Security.evtx', 'Sysmon.evtx', 'PowerShell.evtx', 'Defender.evtx', 'System.evtx', 'M365-EntraSignIns.jsonl', 'M365-UnifiedAuditLog.csv', 'Mailboxes.mbox']
const PARTS = ['Explanations', 'Missing evidence', 'Earlier cases', 'Controls', 'Detection rule', 'Signed report']

const nav = (page: Page, name: string) => page.locator('.nav-item', { hasText: name }).first().click()
const part = (page: Page, name: string) => page.locator('.inv-item', { hasText: name })
const panel = (page: Page) => page.locator('.inv-panel')
/** what the open step asks for next, beside its work */
const guide = (page: Page) => page.getByRole('region', { name: 'Next', exact: true })
const shot = async (page: Page, name: string) => {
  if (process.env.REMN_SHOTS) await page.screenshot({ path: path.join(process.env.REMN_SHOTS, `${name}.png`) })
}

test('one confirmed attack goes through every part of the Investigation area, and the case bundle carries the work', async ({ page, browser }, testInfo) => {
  test.setTimeout(600_000)
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('response', (r) => r.status() >= 400 && r.url().includes('/api/') && errors.push(`${r.status()} ${r.url()}`))
  await page.addInitScript(() => Object.defineProperty(window, 'showSaveFilePicker', { value: undefined }))
  await page.goto('/')
  await page.getByRole('button', { name: /^Open case/ }).click()
  await nav(page, 'Evidence')
  await page
    .locator('.dropzone input[type=file]')
    .first()
    .setInputFiles(FILES.map((n) => path.join(LAB, n)))
  await expect(page.locator('tr').filter({ hasText: 'verified' })).toHaveCount(FILES.length, { timeout: 200_000 })
  await expect(page.getByText(/finding\(s\) from \d+ rule\(s\)/).first()).toBeVisible({ timeout: 120_000 })

  await nav(page, 'Investigation')
  for (const name of PARTS) await expect(part(page, name)).toBeVisible({ timeout: 60_000 })
  await page.getByLabel('Story under investigation').selectOption({ label: (await page.getByLabel('Story under investigation').locator('option', { hasText: 'benoit.durand' }).innerText()).trim() })
  await shot(page, 'story')

  // a rule is written from a confirmed story only; the decision can be taken back
  await guide(page).getByRole('button', { name: 'Go to Events' }).click()
  await guide(page).getByLabel('Reason for the decision').fill('the attached program ran and the mailbox was forwarded')
  await guide(page).getByRole('button', { name: 'Confirm incident' }).click()
  await page.getByRole('button', { name: 'Undo' }).click()
  await expect(guide(page).getByRole('heading')).toHaveText('Is this an incident?')
  await guide(page).getByRole('button', { name: 'Confirm incident' }).click()
  await expect(part(page, 'Events')).toContainText('confirmed incident')
  // the search leaves the records it found, and a cell of the grid opens its record
  await page.getByLabel('Find in this story').fill('inbox')
  await expect(page.locator('.inv-find')).toContainText(/[1-9]\d* of \d+/)
  await page.getByLabel('Find in this story').fill('')
  await page.locator('.inv-hits button').first().click()
  await expect(page.locator('.inv-record')).toBeVisible()
  await shot(page, 'events')

  await part(page, 'Explanations').click()
  const run = panel(page).getByRole('button', { name: /^Test/ }).first()
  await run.click()
  // the program was saved on WS-002 minutes after the mail that carried it
  await expect(panel(page).getByRole('button', { name: /How did it start on WS-002/ })).toContainText('A mail', { timeout: 60_000 })
  await panel(page)
    .getByRole('button', { name: /How did it start on FS-001/ })
    .click()
  await shot(page, 'explanations')
  const question = page.locator('.ivg-question').filter({ hasText: 'on FS-001' }).first()
  const ask = await question.locator('b').first().innerText()
  await question.getByRole('button', { name: 'Request it' }).click()

  // the question arrives in Missing evidence, once beside each log that would answer it
  await expect(panel(page).getByRole('heading', { level: 2 })).toHaveText('Missing evidence')
  await expect(panel(page).locator('.card')).toContainText(ask, { timeout: 30_000 })
  const host = page.locator('.er-group').filter({ hasText: /^FS-001/ })
  const asked = host.locator('.er-item').filter({ hasText: ask })
  await expect(asked).not.toHaveCount(0)
  for (const item of await asked.all()) await expect(item.getByText(ask)).toHaveCount(1)
  await shot(page, 'missing-evidence')
  const script = page.waitForEvent('download')
  await page.getByRole('button', { name: /^Write the script for \d+ Windows host/ }).click()
  expect(readFileSync((await (await script).path())!, 'utf-8')).toMatch(/Host = 'FS-001'/i)

  await part(page, 'Controls').click()
  await guide(page).getByRole('button', { name: 'Shortest list' }).click({ timeout: 30_000 })
  await expect(panel(page).getByRole('checkbox', { checked: true }).first()).toBeVisible()
  await shot(page, 'controls')

  await part(page, 'Earlier cases').click()
  await guide(page)
    .getByRole('button', { name: /^Remember \d+ trace/ })
    .click({ timeout: 30_000 })
  await expect(guide(page).getByRole('heading')).toHaveText('This attacker will be recognised')
  await shot(page, 'earlier-cases')

  await part(page, 'Detection rule').click()
  await guide(page).getByRole('button', { name: 'Look for rules' }).click()
  await expect(panel(page).getByRole('button', { name: 'Search again' })).toBeEnabled({ timeout: 90_000 })
  await shot(page, 'detection-rule')

  await part(page, 'Signed report').click()
  await page.getByPlaceholder('name, organisation').fill('E2E signer')
  await page.getByRole('button', { name: 'create a key' }).click()
  await page.getByRole('button', { name: 'prepare the signed file' }).click()
  await expect(page.getByTestId('signed-ready')).toBeVisible({ timeout: 90_000 })
  await shot(page, 'signed-report')
  const signed = page.waitForEvent('download')
  await page.getByRole('button', { name: 'save the signed file' }).click()
  const file = testInfo.outputPath('signed.html')
  await (await signed).saveAs(file)
  const offline = await browser.newContext({ offline: true })
  const reader = await offline.newPage()
  await reader.goto(pathToFileURL(file).href)
  await expect(reader.getByRole('heading', { level: 1 })).toHaveText('The file is unchanged since it was signed')
  await expect(reader.locator('.claim[data-claim^=F][data-verdict=holds]').first()).toBeAttached()
  await offline.close()

  // no step is wider than a small window
  await page.setViewportSize({ width: 820, height: 950 })
  for (const name of ['Story', 'Events', ...PARTS]) {
    await part(page, name).click()
    await expect(panel(page).getByRole('heading', { level: 2 })).toHaveText(name)
    expect(await page.locator('.inv-scroll').evaluate((e) => e.scrollWidth - e.clientWidth), name).toBeLessThanOrEqual(1)
  }
  await page.setViewportSize({ width: 1440, height: 950 })

  // the bundle carries each part's work, not the attacker's traces kept for other cases
  await nav(page, 'Report')
  const saved = page.waitForEvent('download')
  await page.getByRole('button', { name: /export case bundle/ }).click()
  const bundle = testInfo.outputPath('case.remn.ndjson')
  await (await saved).saveAs(bundle)
  const text = readFileSync(bundle, 'utf-8')
  for (const id of ['investigator', 'evidence-requests', 'control-replay', 'case-to-rule', 'verifiable-report']) expect(text, id).toContain(`"key":"investigation-${id}-`)
  expect(text).not.toContain('"key":"attacker-memory')
  expect(text).not.toContain('"key":"signing-key')
  await page.locator('.panel').filter({ hasText: 'case bundle (move the case' }).locator('.dropzone input[type=file]').setInputFiles(bundle)
  await expect(page.getByText(/case imported/)).toBeVisible({ timeout: 90_000 })
  const switcher = page.locator('.topbar select')
  await switcher.selectOption({ label: (await switcher.locator('option', { hasText: 'imported' }).innerText()).trim() })
  await nav(page, 'Investigation')
  // the restored case has no stories yet: the page builds them, and each part finds its work again
  await expect(page.getByLabel('Story under investigation').locator('option', { hasText: 'benoit.durand' })).toBeAttached({ timeout: 90_000 })
  await page.getByLabel('Story under investigation').selectOption({ label: (await page.getByLabel('Story under investigation').locator('option', { hasText: 'benoit.durand' }).innerText()).trim() })
  await expect(part(page, 'Controls')).toContainText(/controls: \d+ of \d+ steps ended/, { timeout: 30_000 })
  await expect(part(page, 'Missing evidence')).toContainText('packages back')
  await expect(part(page, 'Detection rule')).toContainText('to decide on')
  await part(page, 'Explanations').click()
  await panel(page)
    .getByRole('button', { name: /How did it start on WS-002/ })
    .click({ timeout: 30_000 })
  // a cited record opens from the restored rows, whose ids are new
  await panel(page).locator('.ivg-link').first().click()
  await expect(page.locator('.inv-record')).toContainText('ws-002', { ignoreCase: true, timeout: 30_000 })
  await shot(page, 'after-restore')
  expect(errors).toEqual([])
})
