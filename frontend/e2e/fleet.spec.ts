import { expect, test, type Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'

/**
 * Thirteen synthetic packages dropped at once (samples/synthetic/make_fleet.py), two of them inside one
 * archive: the Hosts page gives each host the status the generator says it has, for every check REMN
 * ships, from the browser store and from the server's.
 */
const STATUS: Record<string, string> = { traces: 'Traces found', exposed: 'Exposed', unknown: 'Unknown', confirm: 'Fix to confirm', fixed: 'Fix active', 'not-concerned': 'Not concerned' }

const ADDED = `
id: example-database-flaw
title: Example flaw in a database
released: 2026-12-08
exposure:
  role: Database
  present:
    - { id: worker, title: No web server, where: { artifactType: service, serviceName: NoSuchService } }
  absent_when_read: service
fix:
  updates: [{ kb: KB5000009, builds: [20348] }]
traces:
  - { id: logon, title: Logon on the database host, severity: strong, needs: security-log, where: { eventId: 4624, computer|startswith: SRV-SQL } }
`

async function importFleet(page: Page, dir: string, storage: 'browser' | 'server') {
  await page.goto('/')
  await page.getByRole('button', { name: /^Open case/ }).click()
  await page.getByRole('button', { name: '+ case' }).click()
  await page.getByRole('radio', { name: storage === 'browser' ? /Browser/ : /Server/ }).check()
  await page.getByRole('button', { name: 'create', exact: false }).last().click()
  await expect(page.getByRole('combobox', { name: 'case', exact: true }).locator('option')).toHaveCount(2)
  // the page of the case that was open leaves first: files dropped before that go with it
  await expect(page.locator('main').getByText(`${storage} store`)).toBeVisible()
  await expect(page.getByText('no evidence yet')).toBeVisible()
  const files = readdirSync(dir)
    .filter((f) => f.endsWith('.zip'))
    .map((f) => path.join(dir, f))
  await page.locator('input[type=file]').first().setInputFiles(files)
  await page
    .getByRole('button', { name: /ingest|import|continue/i })
    .filter({ hasNotText: 'folder' })
    .last()
    .click()
  await expect(page.locator('tr').filter({ hasText: /verified|done/ })).toHaveCount(files.length, { timeout: 120_000 })
}

for (const storage of ['browser', 'server'] as const)
  test(`every host of a dropped fleet gets its own row and status (${storage} store)`, async ({ page }, testInfo) => {
    test.setTimeout(240_000)
    const dir = testInfo.outputPath('fleet')
    const python = process.env.REMN_TEST_PYTHON ?? (process.platform === 'win32' ? '../.venv/Scripts/python.exe' : '../.venv/bin/python')
    execFileSync(python, ['../samples/synthetic/make_fleet.py', '--out', dir])
    const expected = JSON.parse(readFileSync(path.join(dir, 'fleet.json'), 'utf-8')) as Record<string, Record<string, string>>
    await importFleet(page, dir, storage)
    await page.locator('.nav-item', { hasText: 'Hosts' }).click()
    for (const check of Object.keys(Object.values(expected)[0])) {
      await page.getByLabel('check', { exact: true }).selectOption(check)
      const statuses = () =>
        page
          .locator('.fleet-table tbody tr')
          .evaluateAll((rows) => Object.fromEntries(rows.map((r) => [r.querySelector('.fleet-host')!.textContent!, r.querySelector('.fleet-verdict')!.textContent!])))
      await expect.poll(statuses, { message: check, timeout: 30_000 }).toEqual(Object.fromEntries(Object.entries(expected).map(([host, by]) => [host, STATUS[by[check]]])))
    }

    // the records behind a cell, and a trace set aside with its reason
    await page.getByLabel('check', { exact: true }).selectOption('nemesiis-cve-2026-142748')
    await page.getByRole('button', { name: 'SRV-WEB06' }).click()
    await expect(page.locator('.flyout')).toContainText('o_a1b2c3.txt')
    for (let left = 2; left; left--) {
      await expect(page.locator('.flyout').getByRole('button', { name: 'set aside' })).toHaveCount(left)
      await page.locator('.flyout').getByRole('button', { name: 'set aside' }).first().click()
      await page.getByLabel('reason').fill('our own test')
      await page.getByLabel('reason').press('Enter')
    }
    await expect(page.locator('.flyout')).toContainText('set aside: our own test')
    await page.locator('.flyout').getByRole('button', { name: 'close' }).click()
    await expect(page.locator('.fleet-table tr', { hasText: 'SRV-WEB06' }).locator('.fleet-verdict')).toHaveText('Fix to confirm')

    const download = page.waitForEvent('download')
    await page.getByRole('button', { name: 'download HTML' }).click()
    const html = readFileSync((await (await download).path())!, 'utf-8')
    for (const host of Object.keys(expected)) expect(html).toContain(host)
    expect(html).toContain('That no trace was seen does not show that the host was not attacked.')
    expect(html).toContain('our own test')
    await testInfo.attach('report', { body: html, contentType: 'text/html' })

    // a new vulnerability is a text, read at once over the packages already in the case
    await page.getByRole('button', { name: 'add a check' }).click()
    await page.getByRole('dialog').getByRole('textbox').fill(ADDED)
    await page.getByRole('dialog').getByRole('button', { name: 'add', exact: false }).last().click()
    await expect(page.locator('.fleet-table tr', { hasText: 'SRV-SQL01' }).locator('.fleet-verdict')).toHaveText('Traces found')
    await expect(page.locator('.fleet-table tr', { hasText: 'SRV-WEB01' }).locator('.fleet-verdict')).toHaveText('Not concerned')
  })
