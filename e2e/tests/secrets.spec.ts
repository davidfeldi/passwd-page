import type { Page } from '@playwright/test';
import { test, expect } from './fixture';

export async function shareText(page: Page, text: string) {
  await page.goto('/share');
  await page.locator('#secret-input').fill(text);
  await page.locator('#expiry-select').selectOption('1h');
  await expect(page.locator('.toggle-input')).toBeChecked();
  await page.getByRole('button', { name: /Create Secret Link/i }).click();
  return page.locator('#result-url').inputValue();
}

export async function reveal(page: Page, link: string) {
  await page.goto(link);
  await page.getByRole('button', { name: /reveal secret/i }).click();
}

test('Create and reveal secret', async ({ page }) => {
  const link = await shareText(page, 'test-password-123');
  expect(new URL(link).hash.length).toBeGreaterThan(1);
  await reveal(page, link);
  await expect(page.locator('.secret-text')).toHaveText('test-password-123');
});

test('Burn after read', async ({ page }) => {
  const link = await shareText(page, 'burn-me-secret');
  await reveal(page, link);
  await expect(page.locator('.secret-text')).toHaveText('burn-me-secret');
  await page.goto('/');
  await reveal(page, link);
  await expect(page.getByRole('alert')).toContainText(/not found|no longer exists/i);
});

test('Secret not found', async ({ page }) => {
  await reveal(page, '/s/' + 'a'.repeat(32) + '#' + 'A'.repeat(43));
  await expect(page.getByRole('alert')).toContainText(/not found|no longer exists/i);
});

test('Missing key never spends a read', async ({ page }) => {
  let reads = 0;
  page.on('request', r => { if (new URL(r.url()).pathname.startsWith('/api/')) reads++; });
  await reveal(page, '/s/' + 'a'.repeat(32));
  await expect(page.getByRole('alert')).toContainText(/invalid link/i);
  expect(reads).toBe(0);
});
