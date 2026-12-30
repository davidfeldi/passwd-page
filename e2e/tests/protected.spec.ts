import { readFile } from 'node:fs/promises';
import { test, expect, startServer } from './fixture';
import { clients } from './clients';

test('protected creation is unavailable by default', async ({ page, request }) => {
  await page.goto('/share');
  await expect(page.getByText('Require a passphrase')).toHaveCount(0);
  expect((await request.get('/api/capabilities')).status()).toBe(200);
  expect(await (await request.get('/api/capabilities')).json()).toEqual({ protectedCreation: false });
});

for (const file of [false, true]) {
  test('protected ' + (file ? '1 MiB file' : 'text') + ' can retry locally', async ({ browser, sandbox }) => {
    const logs: string[] = [];
    const { origin, stop } = await startServer(sandbox, { PASSWD_PROTECTED_CREATION: 'true' }, line => logs.push(line));
    const page = await browser.newPage({ baseURL: origin });
    const { cli, mcp } = clients(origin, sandbox);
    const phrase = '  sample Δ passphrase  ';
    const value = 'synthetic local content';
    const sample = Buffer.alloc(1 << 20, 0xbe);
    const requests: string[] = [];
    let consumes = 0;
    page.on('request', r => {
      const path = new URL(r.url()).pathname;
      if (path.endsWith('/consume')) consumes++;
      if (path.startsWith('/api/')) requests.push(r.url() + (r.postData() || ''));
    });
    try {
      await page.goto('/share');
      if (file) {
        await page.getByRole('tab', { name: 'File' }).click();
        await page.locator('input[type=file]').setInputFiles({ name: 'protected.bin', mimeType: 'application/octet-stream', buffer: sample });
      } else await page.locator('#secret-input').fill(value);
      await page.getByRole('checkbox', { name: /Require a passphrase/i }).check();
      const create = page.getByRole('button', {name:'Create Secret Link'});
      await page.fill('#passphrase-input', phrase);
      await page.fill('#passphrase-confirm-input', 'different');
      await expect(create).toBeDisabled();
      await page.fill('#passphrase-confirm-input', phrase);
      await create.click();
      const link = await page.locator('#result-url').inputValue();
      expect(link.startsWith(origin + '/s/v3p_')).toBe(true);
      cli(['get'], Buffer.from(link), false);
      mcp('deliver_secret', {url:link, path:'unsupported.bin'}, false);
      if (!file) {
        const unsupported = await browser.newPage();
        let reads = 0;
        unsupported.on('request', req => { if (req.url().endsWith('/consume')) reads++; });
        await unsupported.addInitScript(() => Object.defineProperty(crypto, 'subtle', { value: undefined }));
        await unsupported.goto(link);
        await unsupported.fill('#unlock-input', phrase);
        await unsupported.getByRole('button', { name: 'Reveal Secret' }).click();
        await expect(unsupported.getByRole('alert')).toContainText('Nothing was retrieved');
        expect(reads).toBe(0);
        await unsupported.close();
      }
      await page.goto(link);
      const reveal = page.getByRole('button', {name:'Reveal Secret'});
      await expect(reveal).toBeDisabled();
      expect(consumes).toBe(0);
      await page.fill('#unlock-input', 'a typo');
      await reveal.click();
      await expect(page.getByRole('alert')).toContainText(/unlock/i);
      await page.fill('#unlock-input', phrase);
      await page.getByRole('button', {name:'Unlock on this device'}).click();
      if (file) {
        const [download] = await Promise.all([page.waitForEvent('download'), page.locator('.btn-download').click()]);
        expect((await readFile(await download.path())).equals(sample)).toBe(true);
      } else await expect(page.locator('.secret-text')).toHaveText(value);
      await page.getByRole('button', { name: 'Clear from this tab' }).click();
      await expect(page.locator('.secret-text, .btn-download, #unlock-input')).toHaveCount(0);
      expect(consumes).toBe(1);
      expect(logs.some(line => line.includes(new URL(link).pathname.slice(3)))).toBe(false);
      for (const sensitive of [phrase, value, 'protected.bin', new URL(link).hash.split('.').pop()!]) {
        expect([...requests, ...logs].some(r => r.includes(sensitive))).toBe(false);
      }
    } finally {
      await page.close();
      await stop();
    }
  });
}

test('leaving the sender clears the form and invalidates a pending upload', async ({ browser, sandbox }) => {
  const server = await startServer(sandbox, { PASSWD_PROTECTED_CREATION: 'true' });
  const page = await browser.newPage({ baseURL: server.origin });
  try {
    await page.goto('/share');
    await page.locator('#secret-input').fill('synthetic local content');
    await page.getByRole('checkbox', { name: /Require a passphrase/i }).check();
    await page.fill('#passphrase-input', 'sample');
    await page.fill('#passphrase-confirm-input', 'sample');
    await page.getByRole('button', { name: 'Create Secret Link' }).click();
    await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
    await expect(page.locator('#secret-input')).toHaveValue('');
    await expect(page.locator('#passphrase-input, #passphrase-confirm-input, #result-url')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Create Secret Link' })).toBeDisabled();
  } finally {
    await page.close();
    await server.stop();
  }
});

test('losing a protected response does not trigger a second request', async ({ browser, sandbox }) => {
  const server = await startServer(sandbox, { PASSWD_PROTECTED_CREATION: 'true' });
  const page = await browser.newPage({ baseURL: server.origin });
  try {
    await page.goto('/share');
    await page.locator('#secret-input').fill('interrupted');
    await page.getByRole('checkbox', { name: /Require a passphrase/i }).check();
    await page.fill('#passphrase-input', 'sample');
    await page.fill('#passphrase-confirm-input', 'sample');
    await page.getByRole('button', { name: 'Create Secret Link' }).click();
    const link = await page.locator('#result-url').inputValue();
    await page.goto(link);
    let attempts = 0;
    await page.route('**/consume', async route => {
      attempts++;
      const res = await route.fetch({ maxRetries: 0 });
      expect(res.status()).toBe(200);
      await res.dispose();
      await route.abort('connectionreset');
    });
    await page.fill('#unlock-input', 'sample');
    await page.getByRole('button', { name: 'Reveal Secret' }).click();
    await expect(page.getByRole('alert')).toContainText('Transfer interrupted');
    await expect(page.locator('#unlock-input')).toHaveCount(0);
    expect(attempts).toBe(1);
  } finally {
    await page.close();
    await server.stop();
  }
});
