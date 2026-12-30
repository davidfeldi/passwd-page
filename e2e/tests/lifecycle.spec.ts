import { clients } from './clients';
import { expect, startServer, test } from './fixture';

// This test owns the server lifecycle. Only use the sandbox fixture so the
// automatic baseURL server never opens the same SQLite database.
test('restart preserves unread and reusable shares, including during low disk space', async ({ sandbox }) => {
  const sample = Buffer.from('synthetic restart fixture');
  const first = await startServer(sandbox);
  let unread: Buffer, consumed: Buffer, reusable: Buffer;
  try {
    const { cli } = clients(first.origin, sandbox);
    unread = cli(['create'], sample);
    consumed = cli(['create'], sample);
    reusable = cli(['create', '--no-burn'], sample);
    expect(cli(['get', '-'], consumed).equals(sample)).toBe(true);
    expect(cli(['get', '-'], reusable).equals(sample)).toBe(true);
  } finally {
    await first.stop();
  }

  // Use an impossible free-space reserve instead of filling the host disk.
  const constrained = await startServer(sandbox, { PASSWD_MIN_FREE_BYTES: '18446744073709551615' });
  try {
    const { origin } = constrained;
    expect((await fetch(origin + '/health')).status).toBe(200);
    expect((await fetch(origin + '/ready')).status).toBe(503);
    const denied = await fetch(origin + '/api/v3/secrets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ciphertext: 'Zml4dHVyZQ', burnAfterRead: true, expiresIn: '5m' }),
    });
    expect(denied.status).toBe(503);
    expect((await denied.json()).error.code).toBe('storage_unavailable');
    // Each new process gets a fresh port. Keep the original ID and fragment.
    const { cli } = clients(origin, sandbox);
    expect(cli(['get', '-', '--server', origin], reusable).equals(sample)).toBe(true);
  } finally {
    await constrained.stop();
  }

  const recovered = await startServer(sandbox);
  try {
    const { origin } = recovered;
    expect((await fetch(origin + '/ready')).status).toBe(200);
    const { cli } = clients(origin, sandbox);
    const read = ['get', '-', '--server', origin];
    const id = new URL(consumed.toString().trim()).pathname.slice(3);
    expect((await fetch(origin + '/api/v3/secrets/' + id + '/consume', { method: 'POST' })).status).toBe(404);
    expect(cli(read, unread).equals(sample)).toBe(true);
    cli(read, unread, false);
    expect(cli(read, reusable).equals(sample)).toBe(true);
    expect(cli(read, cli(['create'], sample)).equals(sample)).toBe(true);
  } finally {
    await recovered.stop();
  }
});

test('a lost consume response warns the recipient without an automatic retry', async ({ page, baseURL, sandbox, request }) => {
  const { cli } = clients(baseURL!, sandbox);
  const link = cli(['create'], Buffer.from('synthetic interrupted fixture')).toString().trim();
  const path = '/api/v3/secrets/' + new URL(link).pathname.slice(3) + '/consume';
  const attempts: string[] = [];
  let status = 0;
  await page.route('**/api/**', async route => {
    attempts.push(route.request().method());
    if (new URL(route.request().url()).pathname === path) {
      // Wait for the real DELETE ... RETURNING to commit before dropping the response.
      const response = await route.fetch({ maxRetries: 0 });
      status = response.status();
      await response.dispose();
    }
    await route.abort('connectionreset');
  });
  await page.goto(link);
  const reveal = page.getByRole('button', { name: 'Reveal Secret' });
  await expect(reveal).toBeVisible();
  expect(attempts).toEqual([]);
  await reveal.click();
  await expect(page.getByRole('alert')).toContainText('Transfer interrupted');
  await expect(page.getByRole('alert')).toContainText(/ask the sender for a new one/i);
  await expect(reveal).toHaveCount(0);
  expect(status).toBe(200);
  // The test's own HTTP client bypasses the intercepted browser transport.
  expect((await request.post(path)).status()).toBe(404);
  expect(attempts).toEqual(['POST']);
});
