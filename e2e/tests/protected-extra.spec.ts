import type { Page } from '@playwright/test';
import { expect, startServer, test } from './fixture';

const phrase = 'synthetic protected phrase';
const content = 'synthetic reusable share';

async function prepare(page: Page) {
  await page.goto('/share');
  await page.locator('#secret-input').fill(content);
  await page.getByRole('checkbox', { name: 'Require a passphrase' }).check();
  await page.fill('#passphrase-input', phrase);
  await page.fill('#passphrase-confirm-input', phrase);
}

test('protection is explicit and an interrupted upload never downgrades', async ({ browser, sandbox }) => {
  const server = await startServer(sandbox, { PASSWD_PROTECTED_CREATION: 'true' });
  const page = await browser.newPage({ baseURL: server.origin });
  try {
    await prepare(page);
    const protect = page.getByRole('checkbox', { name: 'Require a passphrase' });
    const create = page.getByRole('button', { name: 'Create Secret Link' });
    await expect(page.getByRole('checkbox', { name: /legacy link/ })).toBeDisabled();
    await protect.uncheck();
    await protect.check();
    await expect(page.locator('#passphrase-input')).toHaveValue('');
    await expect(page.locator('#passphrase-confirm-input')).toHaveValue('');
    await expect(create).toBeDisabled();
    await page.fill('#passphrase-input', phrase);
    await expect(create).toBeDisabled();
    await page.fill('#passphrase-confirm-input', phrase);
    const attempts: string[] = [];
    await page.route('**/api/**', route => {
      attempts.push(new URL(route.request().url()).pathname);
      return route.abort('connectionreset');
    });
    await create.click();
    await expect(page.getByRole('alert')).toBeVisible();
    await expect(protect).toBeChecked();
    await expect(page.locator('#result-url')).toHaveCount(0);
    expect(attempts).toEqual(['/api/v3p/secrets']);
  } finally {
    await page.close();
    await server.stop();
  }
});

test('disabling protected creation preserves reusable reads after a restart', async ({ browser, sandbox }) => {
  const writer = await startServer(sandbox, { PASSWD_PROTECTED_CREATION: 'true' });
  const sender = await browser.newPage({ baseURL: writer.origin });
  let link: URL;
  try {
    await prepare(sender);
    await sender.locator('.toggle-switch').click();
    await expect(sender.locator('.toggle-input')).not.toBeChecked();
    await sender.getByRole('button', { name: 'Create Secret Link' }).click();
    link = new URL(await sender.locator('#result-url').inputValue());
    await sender.getByRole('button', { name: 'Create another' }).click();
    await expect(sender.locator('#secret-input')).toHaveValue('');
    await expect(sender.getByRole('checkbox', { name: 'Require a passphrase' })).not.toBeChecked();
  } finally {
    await sender.close();
    await writer.stop();
  }

  const reader = await startServer(sandbox);
  const page = await browser.newPage({ baseURL: reader.origin });
  try {
    expect(await (await page.request.get('/api/capabilities')).json()).toEqual({ protectedCreation: false });
    for (let i = 0; i < 2; i++) {
      await page.goto(link.pathname + link.hash);
      await page.fill('#unlock-input', phrase);
      await page.getByRole('button', { name: 'Reveal Secret' }).click();
      await expect(page.locator('.secret-text')).toHaveText(content);
      await page.getByRole('button', { name: 'Clear from this tab' }).click();
      await expect(page.locator('.secret-text')).toHaveCount(0);
      await page.goto('/share');
    }
  } finally {
    await page.close();
    await reader.stop();
  }
});
