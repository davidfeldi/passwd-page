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
    const { origin, stop } = await startServer(sandbox, { PASSWD_PROTECTED_CREATION: 'true' });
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
      expect(consumes).toBe(1);
      for (const sensitive of [phrase, value, 'protected.bin', new URL(link).hash.split('.').pop()!]) {
        expect(requests.some(r => r.includes(sensitive))).toBe(false);
      }
    } finally {
      await page.close();
      await stop();
    }
  });
}
