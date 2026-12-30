import { spawnSync } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { clients } from './clients';
import { binary, expect, startServer, test } from './fixture';

const previousServer = process.env.PASSWD_PREVIOUS_SERVER;
if (previousServer) {
  test('upgrade, rollback and upgrade again preserve a single historical database', async ({ sandbox }) => {
    const sample = Buffer.from('synthetic migration record');
    let legacy: Buffer, current: Buffer, rollback: Buffer;
    for (const phase of ['original', 'upgrade', 'rollback', 'current']) {
      const old = phase === 'original' || phase === 'rollback';
      const server = await startServer(sandbox, {}, undefined, old ? previousServer : undefined);
      try {
        const { cli } = clients(server.origin, sandbox);
        const read = ['get', '-', '--server', server.origin];
        if (phase === 'original') {
          cli(['create'], sample, false);
          legacy = cli(['create', '--legacy', '--no-burn'], sample);
        } else {
          expect(cli(read, legacy!).equals(sample)).toBe(true);
          if (phase === 'upgrade') current = cli(['create'], sample);
          if (phase === 'rollback') {
            cli(read, current!, false);
            rollback = cli(['create', '--legacy'], sample);
          }
          if (phase === 'current') {
            expect(cli(read, current!).equals(sample)).toBe(true);
            expect(cli(read, rollback!).equals(sample)).toBe(true);
          }
        }
      } finally { await server.stop(); }
    }
  });
}

test('legacy file warning and text refusal preserve the one-time bytes', async ({ sandbox, baseURL, page }) => {
  const sample = { name: 'old.bin', bytes: Buffer.from([0xff, 0, 0x80, 0xfe]) };
  const file = join(sandbox, sample.name);
  await writeFile(file, sample.bytes);
  const { mcp, receive } = clients(baseURL!, sandbox);
  const proc = spawnSync(binary('passwd'), ['create', '--legacy', '--file', file], { env: { PASSWD_SERVER: baseURL } });
  expect(proc.status).toBe(0);
  expect(proc.stderr.toString()).toMatch(/older clients can lose file data/i);
  const link = proc.stdout.toString().trim();
  mcp('retrieve_secret', { url: link }, false);
  expect((await receive(page, 'mcp', link, sample)).equals(sample.bytes)).toBe(true);
});

test('malformed query does not consume a valid one-time link', async ({ page, baseURL, sandbox }) => {
  const { cli } = clients(baseURL!, sandbox);
  const input = Buffer.from('synthetic query test');
  const link = cli(['create'], input);
  let reads = 0;
  page.on('request', r => { if (r.url().endsWith('/consume')) reads++; });
  await page.goto(link.toString().trim().replace('#', '?extra=1#'));
  await page.getByRole('button', { name: 'Reveal Secret' }).click();
  await expect(page.getByRole('alert')).toContainText('Invalid link');
  expect(reads).toBe(0);
  expect(cli(['get'], link).equals(input)).toBe(true);
});

for (const paused of [true, false]) {
  test('all clients distinguish ' + (paused ? 'paused writes' : 'storage pressure'), async ({ browser, sandbox }) => {
    const server = await startServer(sandbox, paused
      ? { PASSWD_DISABLE_V3_WRITES: 'true' }
      : { PASSWD_MIN_FREE_BYTES: '18446744073709551615' });
    const page = await browser.newPage({ baseURL: server.origin });
    try {
      const attempts: string[] = [];
      page.on('request', req => {
        if (req.method() === 'POST') attempts.push(new URL(req.url()).pathname);
      });
      await page.goto('/share');
      await page.fill('#secret-input', 'synthetic');
      await page.getByRole('button', { name: 'Create Secret Link' }).click();
      const reason = paused ? /paused/i : /storage/i;
      await expect(page.getByRole('alert')).toContainText(reason);
      expect(attempts).toEqual(['/api/v3/secrets']);
      const { mcp } = clients(server.origin, sandbox);
      expect(mcp('share_secret', { secret: 'synthetic' }, false).error).toMatch(reason);
      const proc = spawnSync(binary('passwd'), ['create'], {
        env: { PASSWD_SERVER: server.origin }, input: 'synthetic',
      });
      expect(proc.status).toBe(1);
      expect(proc.stderr.toString()).toMatch(reason);
    } finally {
      await page.close();
      await server.stop();
    }
  });
}
