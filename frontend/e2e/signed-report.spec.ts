import { expect, test } from '@playwright/test'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const EVIDENCE = path.resolve('../tests/fixtures/evtx/lab-Defender.evtx')

// the trace recorder runs a script of its own in every frame; the browser refuses it in the report's
// sandboxed one and says so in the console, which this test wants empty
test.use({ trace: 'off' })

test('a report signed in the app is checked from the disk, offline, against the evidence', async ({ page, browser }, testInfo) => {
  await page.goto('/')
  await page.getByRole('button', { name: /^Open case/ }).click()
  await page.getByText('Evidence', { exact: true }).first().click()
  await page.locator('input[type=file]').first().setInputFiles(EVIDENCE)
  await expect(page.locator('tr').filter({ hasText: 'lab-Defender.evtx' })).toContainText('verified', { timeout: 90_000 })
  await expect(page.getByText(/finding\(s\) from \d+ rule\(s\)/).first()).toBeVisible({ timeout: 90_000 })
  await page.getByText('Report', { exact: true }).first().click()
  await expect(page.getByText(/^preflight/)).toBeVisible({ timeout: 30_000 })
  await page.getByText('Investigation', { exact: true }).first().click()
  await page.locator('.inv-item', { hasText: 'Signed report' }).click()
  await page.getByPlaceholder('name, organisation').fill('E2E signer')
  await page.getByRole('button', { name: 'create a key' }).click()
  const fingerprint = await page.getByTestId('fingerprint').innerText()
  await page.getByRole('button', { name: 'prepare the signed file' }).click()
  await expect(page.getByTestId('signed-ready')).toBeVisible({ timeout: 60_000 })
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'save the signed file' }).click()
  const saved = path.join(testInfo.outputDir, 'signed.html')
  await (await download).saveAs(saved)

  const offline = await browser.newContext({ offline: true })
  const reader = await offline.newPage()
  const errors: string[] = []
  reader.on('pageerror', (e) => errors.push(e.message))
  reader.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
  const requests: string[] = []
  reader.on('request', (r) => /^https?:/.test(r.url()) && requests.push(r.url()))
  await reader.goto(pathToFileURL(saved).href)
  await expect(reader.getByRole('heading', { level: 1 })).toHaveText('The file is unchanged since it was signed')
  await reader.getByLabel('Compare it with the one the signer gave you').fill(fingerprint)
  await expect(reader.getByText('Same key', { exact: true })).toBeVisible()
  const findings = reader.locator('.claim[data-claim^=F]')
  expect(await findings.count()).toBeGreaterThan(0)
  await expect(reader.locator('.claim[data-claim^=F]:not([data-verdict=holds])')).toHaveCount(0)
  await reader.locator('input[type=file]').first().setInputFiles(EVIDENCE)
  await expect(reader.getByText('same file', { exact: true })).toBeVisible({ timeout: 30_000 })
  await expect(findings.locator('[data-evidence=found]')).toHaveCount(await findings.count())
  expect(errors).toEqual([])
  expect(requests).toEqual([])

  // one byte of the signed content changed: the same page shows none of it
  const html = readFileSync(saved, 'utf-8')
  const at = html.indexOf('id="remn-signature">') + 60
  const changed = path.join(testInfo.outputDir, 'changed.html')
  writeFileSync(changed, html.slice(0, at) + (html[at] === 'A' ? 'B' : 'A') + html.slice(at + 1))
  await reader.goto(pathToFileURL(changed).href)
  await expect(reader.getByRole('alert')).toHaveText('The signature does not match')
  await expect(reader.locator('.claim')).toHaveCount(0)
  await offline.close()

  // and the checker the server gives opens the same file, without running anything of it
  await page.goto('/verify.html')
  await page.locator('input[type=file]').first().setInputFiles(saved)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('The file is unchanged since it was signed')
  await page.locator('input[type=file]').first().setInputFiles(EVIDENCE)
  await expect(page.getByText('same file', { exact: true })).toBeVisible({ timeout: 30_000 })
})
