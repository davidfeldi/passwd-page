import { spawnSync } from 'node:child_process';
import { test, expect } from './fixture';
import { clients, type Sample } from './clients';

const samples: Sample[] = [
  { name: 'text', text: true, bytes: Buffer.from('review Δ 🔐') },
  { name: 'binary.bin', bytes: Buffer.from([0, 65, 128, 191, 255, 10]) },
  { name: 'empty.bin', bytes: Buffer.alloc(0) },
  { name: 'limit.bin', bytes: Buffer.alloc(1 << 20, 0xce) },
];
const interfaces = ['browser', 'cli', 'mcp'] as const;
for (const sender of interfaces) {
  for (const receiver of interfaces) {
    test(sender + ' → ' + receiver + ' preserves text and file bytes', async ({ page, baseURL, sandbox, request }) => {
      test.setTimeout(60000);
      const { send, receive } = clients(baseURL!, sandbox);
      for (const sample of samples) {
        await test.step(sample.name, async () => {
          const link = await send(page, sender, sample);
          const { pathname } = new URL(link);
          expect(/^\/s\/v3_[0-9a-f]{32}$/.test(pathname)).toBe(true);
          const id = pathname.slice(3);
          // A legacy recipient cannot accidentally consume the new link.
          expect((await request.get('/api/secrets/' + id)).status()).toBe(404);
          const received = await receive(page, receiver, link, sample);
          expect(received.equals(sample.bytes)).toBe(true);
          expect((await request.post('/api/v3/secrets/' + id + '/consume')).status()).toBe(404);
        });
      }
    });
  }
}

test('reusable and legacy links survive cross-client reads', async ({ baseURL, page, sandbox }) => {
  const { cli, mcp, receive } = clients(baseURL!, sandbox);
  for (const args of [[], ['--legacy']]) {
    const link = cli(['create', '--no-burn', ...args], samples[0].bytes).toString().trim();
    expect((await receive(page, 'browser', link, samples[0])).equals(samples[0].bytes)).toBe(true);
    if (args.length) {
      mcp('retrieve_secret', { url: link }, false);
      expect((await receive(page, 'mcp', link, samples[0])).equals(samples[0].bytes)).toBe(true);
    } else expect(mcp('retrieve_secret', { url: link }).secret).toBe(samples[0].bytes.toString());
    expect(cli(['get'], Buffer.from(link)).equals(samples[0].bytes)).toBe(true);
  }
});

const previous = process.env.PASSWD_PREVIOUS_CLI;
if (previous) {
  test('v3.0.3 declines new links and can still read an explicit legacy link', async ({ baseURL, sandbox }) => {
    const { cli } = clients(baseURL!, sandbox);
    const input = samples[0].bytes;
    for (const legacy of [false, true]) {
      const link = cli(legacy ? ['create', '--legacy'] : ['create'], input).toString().trim();
      const result = spawnSync(previous, ['get', link], { env: { PASSWD_SERVER: baseURL } });
      expect(result.status).toBe(legacy ? 0 : 1);
      if (legacy) expect(result.stdout.equals(input)).toBe(true);
      else expect(cli(['get'], Buffer.from(link)).equals(input)).toBe(true);
    }
  });
}
