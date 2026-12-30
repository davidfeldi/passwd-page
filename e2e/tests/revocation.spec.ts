import type { Page } from '@playwright/test';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { clients } from './clients';
import { expect, startServer, test } from './fixture';

async function importReceipt(page: Page, file: string) {
  const [chooser] = await Promise.all([
    page.waitForEvent('filechooser'), page.getByRole('button', { name: 'Open receipt…' }).click(),
  ]);
  await chooser.setFiles(file);
}

async function newShare(page: Page, protectedLink = false) {
  await page.goto('/share');
  await page.fill('#secret-input', 'synthetic sender fixture');
  if (protectedLink) {
    await page.getByRole('checkbox', { name: 'Require a passphrase' }).check();
    await page.fill('#passphrase-input', 'synthetic phrase');
    await page.fill('#passphrase-confirm-input', 'synthetic phrase');
  }
  await page.getByRole('button', { name: 'Create Secret Link' }).click();
  return page.locator('#result-url').inputValue();
}

test('sender confirms cancellation, then the URL and QR disappear', async ({ page, request }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  let revokes = 0;
  page.on('request', r => { if (r.url().endsWith('/revoke')) revokes++; });
  const link = await newShare(page);
  await expect(page.locator('.qr-svg svg')).toBeVisible();
  const revoke = page.getByRole('button', { name: 'Revoke link' });
  await revoke.click();
  await page.getByRole('button', { name: 'Keep link' }).click();
  expect(revokes).toBe(0);
  await revoke.click();
  await page.getByRole('button', { name: 'Confirm revocation' }).click();
  await expect(page.getByRole('heading', { name: 'Link revoked' })).toBeVisible();
  await expect(page.locator('#result-url, .qr-svg, .sender-actions')).toHaveCount(0);
  expect(revokes).toBe(1);
  expect((await request.post('/api/v3/secrets/' + new URL(link).pathname.slice(3) + '/consume')).status()).toBe(404);
});

test('browser revokes a CLI reusable link, rejecting unrelated receipts locally', async ({ page, baseURL, sandbox }) => {
  const { cli } = clients(baseURL!, sandbox);
  const receipt = join(sandbox, 'receipt.json');
  const wrong = join(sandbox, 'wrong.json');
  const input = Buffer.from('temporary reusable sample');
  const link = cli(['create', '--receipt', receipt, '--no-burn'], input);
  expect((await stat(receipt)).mode & 0o777).toBe(0o600);
  const grant = JSON.parse(await readFile(receipt, 'utf8'));
  expect(link.includes(grant.token)).toBe(false);
  await writeFile(wrong, JSON.stringify({ ...grant, origin: 'https://unrelated.invalid' }));
  const posts: string[] = [];
  page.on('request', r => { if (r.method() === 'POST') posts.push(r.url()); });
  await page.goto('/share');
  await importReceipt(page, wrong);
  await expect(page.getByRole('alert')).toContainText('valid receipt');
  await importReceipt(page, receipt);
  await expect(page.getByRole('dialog')).toBeVisible();
  expect(posts).toEqual([]);
  expect(cli(['get'], link).equals(input)).toBe(true);
  await page.getByRole('button', { name: 'Confirm revocation' }).click();
  await expect(page.getByRole('heading', { name: 'Link revoked' })).toBeVisible();
  expect(posts.length === 1 && posts[0].endsWith('/revoke') && !posts[0].includes(grant.token)).toBe(true);
  cli(['get'], link, false);
  cli(['revoke', '--receipt', receipt], undefined, false);
});

test('CLI revokes a browser protected link without receiving its private inputs', async ({ browser, sandbox }) => {
  const log: string[] = [];
  const server = await startServer(sandbox, { PASSWD_PROTECTED_CREATION: 'true' }, line => log.push(line));
  const page = await browser.newPage({ baseURL: server.origin });
  try {
    const link = await newShare(page, true);
    const [download] = await Promise.all([
      page.waitForEvent('download'), page.getByRole('button', { name: 'Save receipt' }).click(),
    ]);
    const receipt = join(sandbox, 'browser.json');
    await download.saveAs(receipt);
    const raw = await readFile(receipt, 'utf8');
    const grant = JSON.parse(raw);
    expect(Object.keys(grant).sort()).toEqual(['id', 'origin', 'token', 'version']);
    expect(grant.id.startsWith('v3p_')).toBe(true);
    expect(link.includes(grant.token) || raw.includes(new URL(link).hash.split('.').pop()!)).toBe(false);
    expect(raw.includes('synthetic')).toBe(false);
    const { cli } = clients(server.origin, sandbox);
    expect(cli(['revoke', '--receipt', receipt]).includes(grant.token)).toBe(false);
    await page.goto(link);
    await page.fill('#unlock-input', 'synthetic phrase');
    await page.getByRole('button', { name: 'Reveal Secret' }).click();
    await expect(page.getByRole('alert')).toContainText('Secret not found');
    expect(log.some(line => line.includes(grant.token) || line.includes(grant.id))).toBe(false);
  } finally {
    await page.close();
    await server.stop();
  }
});

test('MCP receipt stays local and requires separate approval to revoke', async ({ baseURL, sandbox }) => {
  const files = join(sandbox, 'files');
  const receipts = join(sandbox, 'receipts');
  for (const dir of [files, receipts]) await mkdir(dir, { mode: 0o700 });
  const { mcp, cli } = clients(baseURL!, files, receipts);
  const name = 'sender.json';
  const saved = mcp('share_secret', { secret: 'reusable', burn_after_read: false, receipt: name });
  expect(saved.receipt_saved).toBe(true);
  const path = join(receipts, name);
  expect((await stat(path)).mode & 0o777).toBe(0o600);
  const grant = JSON.parse(await readFile(path, 'utf8'));
  expect(JSON.stringify(saved).includes(grant.token)).toBe(false);
  clients(baseURL!, files, receipts, '/usr/bin/false').mcp('revoke_secret', { receipt: name }, false);
  expect(cli(['get'], Buffer.from(saved.url)).toString()).toBe('reusable');
  expect(mcp('revoke_secret', { receipt: name })).toEqual({ revoked: true });
  cli(['get'], Buffer.from(saved.url), false);
});

test('connection loss leaves a cancellable result until explicit retry', async ({ page }) => {
  await newShare(page);
  let attempts = 0;
  await page.route('**/revoke', route => ++attempts === 1 ? route.abort('connectionreset') : route.continue());
  await page.getByRole('button', { name: 'Revoke link' }).click();
  const confirm = page.getByRole('button', { name: 'Confirm revocation' });
  await confirm.click();
  await expect(page.getByRole('dialog').getByRole('alert')).toContainText('may still work');
  expect(attempts).toBe(1);
  await confirm.click();
  await expect(page.getByRole('heading', { name: 'Link revoked' })).toBeVisible();
  expect(attempts).toBe(2);
});
