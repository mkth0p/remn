import { expect, test, type Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import path from 'node:path'

const python = process.env.REMN_TEST_PYTHON ?? (process.platform === 'win32' ? '../.venv/Scripts/python.exe' : '../.venv/bin/python')
/** a package as the Windows script leaves it: arguments path, request id, host */
const PACKAGE = `
import hashlib, json, sys, zipfile
path, request, host = sys.argv[1:]
services = b'"Name","DisplayName","PathName","StartName","State"\\r\\n"Spooler","Print Spooler","C:\\\\Windows\\\\System32\\\\spoolsv.exe","LocalSystem","Running"\\r\\n'
said = lambda source, outcome, **more: {"source": source, "outcome": outcome, "spans": [["", ""]], **more}
manifest = {"host": host, "collectedAt": "2026-12-20T10:00:00Z", "collector": "REMN collection script",
  "request": {"id": request, "settings": {}, "items": [said("services", "collected"), said("sysmon", "absent", detail="Sysmon is not installed"), said("amcache", "locked")]},
  "expectedFiles": [{"path": "Services/services.csv", "size": len(services), "sha256": hashlib.sha256(services).hexdigest()}]}
with zipfile.ZipFile(path, "w") as z:
    z.writestr("Services/services.csv", services)
    z.writestr("collection-manifest.json", json.dumps(manifest))
`

async function drop(page: Page, file: string) {
  await page.locator('.nav-item', { hasText: 'Evidence' }).click()
  await page.locator('input[type=file]').first().setInputFiles(file)
  if (file.endsWith('.zip')) await page.getByRole('button', { name: 'ingest', exact: true }).click()
  await expect(page.locator('tr').filter({ hasText: path.basename(file) })).toContainText('done', { timeout: 90_000 })
}

test('a script asks for what the case lacks, and its package changes what the case can say', async ({ page }, testInfo) => {
  await page.goto('/')
  await page.getByRole('button', { name: /^Open case/ }).click()
  await drop(page, path.resolve('.e2e-tmp/lab/quick-start/Security.evtx'))
  await page.locator('.nav-item', { hasText: 'Investigation' }).click()
  const open = () =>
    page
      .getByRole('button', { name: /Missing evidence/ })
      .first()
      .click()
  await open()
  const hosts = page.locator('.er-group > summary b')
  await expect(hosts.first()).toBeVisible({ timeout: 30_000 })
  await expect(page.locator('.er-group').first()).toContainText('Sysmon log')
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: /^write the script for \d+ Windows host/ }).click()
  const script = readFileSync((await (await download).path())!, 'utf-8')
  const [, request] = /\$Request = '(r\d{8}-[0-9a-f]{6})'/.exec(script)!
  const [, host] = /Host = '([^']+)'; Source = 'sysmon'/.exec(script)!
  await expect(page.getByText(`Request ${request}`)).toBeVisible()
  if (process.env.REMN_SHOTS) await page.screenshot({ path: path.join(process.env.REMN_SHOTS, 'asked.png') })

  const zip = testInfo.outputPath('back.zip')
  execFileSync(python, ['-c', PACKAGE, zip, request, host])
  await drop(page, zip)
  await page.locator('.nav-item', { hasText: 'Investigation' }).click()
  await open()
  await expect(page.locator('.er-said')).toContainText('Sysmon is not installed', { timeout: 30_000 })
  await expect(page.getByText('What it changed').locator('..')).toContainText(new RegExp(`${host}, which services were installed: .*in part`, 'i'))
  if (process.env.REMN_SHOTS) await page.screenshot({ path: path.join(process.env.REMN_SHOTS, 'back.png') })
  await page.locator('.nav-item', { hasText: 'Coverage' }).click()
  await expect(page.getByText(/does not exist there \(asked on 2026-12-20\): Sysmon log/).first()).toBeVisible({ timeout: 30_000 })
})
