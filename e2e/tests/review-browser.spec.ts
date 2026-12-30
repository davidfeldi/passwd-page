import { join } from 'node:path';
import { clients } from './clients';
import { expect, test } from './fixture';

test('a reusable link can be revoked with an extensionless receipt without losing a draft', async ({ page, baseURL, sandbox }) => {
  const { cli } = clients(baseURL!, sandbox);
  const receipt = join(sandbox, 'sender');
  const link = cli(['create', '--no-burn', '--receipt', receipt], Buffer.from('reusable')).toString().trim();
  await page.goto(link);
  const reveal = page.getByRole('button', { name: 'Reveal Secret' });
  await reveal.click();
  await expect(page.getByRole('status')).toContainText('until it expires or is revoked');

  await page.goto('/share');
  await page.fill('#secret-input', 'unrelated draft');
  const [chooser] = await Promise.all([
    page.waitForEvent('filechooser'), page.getByRole('button', { name: 'Open receipt…' }).click(),
  ]);
  // Playwright can bypass native filename filters, so also check the picker itself.
  expect(await chooser.element().getAttribute('accept')).toBeNull();
  await chooser.setFiles(receipt);
  await page.getByRole('button', { name: 'Confirm revocation' }).click();
  await expect(page.getByRole('heading', { name: 'Link revoked' })).toBeVisible();
  await page.getByRole('button', { name: 'Create another' }).click();
  await expect(page.locator('#secret-input')).toHaveValue('unrelated draft');
  await page.goto(link);
  await reveal.click();
  await expect(page.getByRole('alert')).toContainText('expired or revoked');
});

test('a lost revocation response never marks the link ready again', async ({ page, request }) => {
  await page.goto('/share');
  await page.fill('#secret-input', 'uncertain result');
  await page.getByRole('button', { name: 'Create Secret Link' }).click();
  const link = await page.locator('#result-url').inputValue();
  let attempts = 0;
  await page.route('**/revoke', async route => {
    attempts++;
    if (attempts > 1) return route.continue();
    const response = await route.fetch({ maxRetries: 0 });
    expect(response.status()).toBe(204);
    await response.dispose();
    await route.abort('connectionreset');
  });
  const dialog = page.getByRole('dialog');
  for (const message of ['may still work', 'invalid']) {
    await page.getByRole('button', { name: 'Revoke link' }).click();
    await dialog.getByRole('button', { name: 'Confirm revocation' }).click();
    await expect(dialog.getByRole('alert')).toContainText(message);
    await dialog.getByRole('button', { name: 'Close' }).click();
    await expect(page.getByRole('heading', { name: 'Revocation unconfirmed' })).toBeVisible();
    await expect(page.locator('.qr-svg')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Save receipt' })).toBeVisible();
  }
  expect(attempts).toBe(2);
  const path = '/api/v3/secrets/' + new URL(link).pathname.slice(3) + '/consume';
  expect((await request.post(path)).status()).toBe(404);
  await page.getByRole('button', { name: 'Create another' }).click();
  await expect(page.getByRole('heading', { name: 'Share a secret' })).toBeVisible();
  await expect(page.locator('#result-url, .sender-actions')).toHaveCount(0);
});

test('legacy browser files warn before creation and stay downloadable without a receipt', async ({ page, baseURL, sandbox }) => {
  const sample = { name: 'legacy.bin', bytes: Buffer.from([0, 255, 128]) };
  await page.goto('/share');
  await page.getByRole('checkbox', { name: /legacy link/ }).check();
  await page.getByRole('tab', { name: 'File' }).click();
  await page.locator('input[type=file]').setInputFiles({
    name: sample.name, buffer: sample.bytes, mimeType: 'application/octet-stream',
  });
  await expect(page.getByRole('alert')).toContainText('Older clients can lose file data');
  await page.locator('.toggle-switch').click();
  await page.getByRole('button', { name: 'Create Secret Link' }).click();
  const link = await page.locator('#result-url').inputValue();
  await expect(page.getByText('No cancellation receipt is available for this link.')).toBeVisible();
  await expect(page.locator('.sender-actions')).toHaveCount(0);
  const downloaded = await clients(baseURL!, sandbox).receive(page, 'browser', link, sample);
  expect(downloaded.equals(sample.bytes)).toBe(true);
  await expect(page.getByRole('status')).toContainText('until it expires.');
});
