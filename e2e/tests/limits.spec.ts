import { execFileSync } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { clients } from './clients';
import { expect, startServer, test } from './fixture';

// Move only the fixture's expiry into the past. Leave the row in place so
// ordinary reads must enforce expiration independently of periodic cleanup.
function expire(sandbox: string, link: string) {
  const id = new URL(link).pathname.slice(3);
  execFileSync('python3', ['-c', `
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    changed = db.execute("UPDATE secrets SET expires_at = ? WHERE id = ?", ("2000-01-01T00:00:00Z", sys.argv[2]))
    assert changed.rowcount == 1
`, join(sandbox, 'test.db'), id]);
}

test('expired reusable v3 text is unavailable to every reader', async ({ page, sandbox, baseURL }) => {
  const { cli, mcp } = clients(baseURL!, sandbox);
  const link = cli(['create', '--no-burn'], Buffer.from('expiry fixture')).toString().trim();
  expect(new URL(link).pathname).toMatch(/^\/s\/v3_[a-f0-9]{32}$/);
  expire(sandbox, link);
  expect(cli(['get', '-'], Buffer.from(link), false)).toHaveLength(0);
  expect(mcp('retrieve_secret', { url: link }, false)).toEqual({ error: 'secret not found' });
  await page.goto(link);
  await page.getByRole('button', { name: 'Reveal Secret' }).click();
  await expect(page.getByRole('alert')).toContainText('Secret not found');
});

test('a correct passphrase cannot reveal an expired protected share', async ({ browser, sandbox }) => {
  const server = await startServer(sandbox, { PASSWD_PROTECTED_CREATION: 'true' });
  const page = await browser.newPage({ baseURL: server.origin });
  const phrase = 'synthetic expiry passphrase';
  try {
    await page.goto('/share');
    await page.fill('#secret-input', 'protected expiry fixture');
    await page.getByRole('checkbox', { name: 'Require a passphrase' }).check();
    await page.fill('#passphrase-input', phrase);
    await page.fill('#passphrase-confirm-input', phrase);
    await page.getByRole('button', { name: 'Create Secret Link' }).click();
    const link = await page.locator('#result-url').inputValue();
    expire(sandbox, link);
    await page.goto(link);
    await page.fill('#unlock-input', phrase);
    await page.getByRole('button', { name: 'Reveal Secret' }).click();
    await expect(page.getByRole('alert')).toContainText('Secret not found');
  } finally {
    await page.close();
    await server.stop();
  }
});

const data = { ciphertext: 'Zml4dHVyZQ', burnAfterRead: true, expiresIn: '5m' };

test('CLI and MCP reject one byte over 1 MiB before upload', async ({ baseURL, sandbox, request }) => {
  const { cli, mcp } = clients(baseURL!, sandbox);
  const name = 'oversize.bin';
  const path = join(sandbox, name);
  await writeFile(path, Buffer.alloc((1 << 20) + 1));
  expect(cli(['create', '--file', path], undefined, false)).toHaveLength(0);
  expect(mcp('share_file', { path: name }, false)).toEqual({ error: 'input exceeds 1 MiB' });
  // Neither sender should have spent a create request.
  const first = await request.post('/api/v3/secrets', { data });
  expect(first.status()).toBe(201);
  expect(first.headers()['x-ratelimit-remaining']).toBe('9');
});

test('create throttling returns 429 and leaves the read budget intact', async ({ request }) => {
  for (let i = 0; i < 10; i++) {
    expect((await request.post('/api/v3/secrets', { data })).status()).toBe(201);
  }
  const denied = await request.post('/api/v3/secrets', { data });
  expect(denied.status()).toBe(429);
  expect((await denied.json()).error.code).toBe('rate_limited');
  expect(denied.headers()['cache-control']).toBe('no-store');
  expect(Number(denied.headers()['retry-after'])).toBeGreaterThan(0);
  const read = await request.post('/api/v3/secrets/v3_' + '0'.repeat(32) + '/consume');
  expect(read.status()).toBe(404);
  expect(read.headers()['x-ratelimit-remaining']).toBe('59');
});
