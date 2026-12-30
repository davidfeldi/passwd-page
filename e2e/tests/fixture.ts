import { test as base } from '@playwright/test';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { once } from 'node:events';

export { expect } from '@playwright/test';
export const binary = (name: string) => resolve(__dirname, '../..', name);

export async function startServer(dir: string, env: NodeJS.ProcessEnv = {}, onLog?: (line: string) => void, previous?: string) {
  const child = spawn(previous ?? binary('passwd-server'), [
    ...(previous ? [] : ['-bind', '127.0.0.1']), '-port', '0', '-db', join(dir, 'test.db'),
  ], { env: { PATH: process.env.PATH, ...env }, stdio: ['ignore', 'ignore', 'pipe'] });
  const closed = once(child, 'close');
  const stop = async (expectClean = true) => {
    child.kill('SIGTERM');
    const timer = setTimeout(() => child.kill('SIGKILL'), 12000);
    try {
      const [code, signal] = await closed;
      if (expectClean && (code !== 0 || signal)) throw Error('Unexpected server exit: ' + (signal ?? code));
    } finally { clearTimeout(timer); }
  };
  const lines = createInterface({ input: child.stderr });
  try {
    const origin = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Timed out starting test server')), 10000);
      lines.on('line', line => {
        onLog?.(line);
        const address = line.match(/server listening.*addr=(127\.0\.0\.1:\d+)/);
        if (address) {
          clearTimeout(timer);
          resolve('http://' + address[1]);
        }
      });
      closed.then(() => {
        clearTimeout(timer);
        reject(new Error('Test server exited during startup'));
      }, reject);
    });
    return { origin, stop };
  } catch (error) {
    await stop(false);
    throw error;
  }
}

export const test = base.extend<{ sandbox: string }>({
  sandbox: async ({}, use) => {
    const dir = await mkdtemp(join(tmpdir(), 'passwd-e2e-'));
    try { await use(dir); } finally { await rm(dir, { recursive: true, force: true }); }
  },
  baseURL: async ({ sandbox }, use) => {
    const { origin, stop } = await startServer(sandbox);
    try { await use(origin); } finally { await stop(); }
  },
});
