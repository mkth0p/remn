import { expect, test } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import path from 'node:path'

test('the web server page names the request that led to a command, in the built browser app', async ({ page }, testInfo) => {
  const python = process.env.REMN_TEST_PYTHON ?? (process.platform === 'win32' ? '../.venv/Scripts/python.exe' : '../.venv/bin/python')
  execFileSync(python, ['../samples/synthetic/make_webserver.py', testInfo.outputDir])
  await page.goto('/')
  await page.getByRole('button', { name: /^Open case/ }).click()
  await page.getByText('Evidence', { exact: true }).first().click()
  await page.locator('input[type=file]').first().setInputFiles(path.join(testInfo.outputDir, 'web.zip'))
  await page
    .getByRole('button', { name: /ingest|import|continue/i })
    .filter({ hasNotText: 'folder' })
    .last()
    .click()
  await expect(page.locator('tr').filter({ hasText: 'web.zip' })).toContainText('done', { timeout: 90_000 })

  await page.getByText('Web server', { exact: true }).first().click()
  await page.getByRole('button', { name: 'w3wp.exe started cmd.exe' }).filter({ hasText: 'net localgroup administrators' }).filter({ hasText: 'request known' }).click()
  await expect(page.getByTestId('candidate').first()).toContainText('GET /uploads/logo.aspx?cmd=net localgroup administrators')
  await page.getByRole('button', { name: /^Scripts written/ }).click()
  await expect(page.getByText('C:\\inetpub\\wwwroot\\uploads\\logo.aspx')).toBeVisible()
  await expect(page.getByText(/^Asked for 17 times since, 17 answered/)).toBeVisible()
  await page.getByRole('button', { name: /^What the logs cannot show/ }).click()
  await expect(page.getByText(/A web log keeps no request body and no answer/)).toBeVisible()
})
