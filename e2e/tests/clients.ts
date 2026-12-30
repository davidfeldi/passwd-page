import { spawnSync } from 'node:child_process';
import { readFile, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Page } from '@playwright/test';
import { binary, expect } from './fixture';

export type Client = 'browser' | 'cli' | 'mcp';
export interface Sample { name: string; bytes: Buffer; text?: boolean }

// Never inherit a real server, home directory or MCP permissions.
export function clients(origin: string, dir: string, receipts?: string, approver = '/usr/bin/true') {
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(origin)) throw Error('Test requires a loopback server');
  const env = {
    PASSWD_SERVER: origin,
    PASSWD_MCP_READ_DIR: dir, PASSWD_MCP_WRITE_DIR: dir,
    PASSWD_MCP_APPROVER: approver, PASSWD_MCP_RECEIPT_DIR: receipts,
    PASSWD_MCP_PLAINTEXT: 'true',
  };
  function cli(args: string[], input = Buffer.alloc(0), ok = true) {
    const proc = spawnSync(binary('passwd'), args, { env, input, maxBuffer: 3 << 20 });
    expect(proc.error).toBeUndefined();
    expect(proc.status).toBe(ok ? 0 : 1);
    return proc.stdout;
  }
  function mcp(name: string, args: object, ok = true) {
    const input = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } });
    const proc = spawnSync(binary('passwd-mcp'), [], { env, input: input + '\n', encoding: 'utf8' });
    expect(proc.status).toBe(0);
    const { result } = JSON.parse(proc.stdout);
    expect(Boolean(result.isError)).toBe(!ok);
    return JSON.parse(result.content[0].text);
  }
  async function send(page: Page, client: Client, s: Sample) {
    const path = join(dir, s.name);
    if (!s.text) await writeFile(path, s.bytes);
    if (client === 'cli') {
      return cli(s.text ? ['create'] : ['create', '--file', path, '--type', 'env_file'], s.text ? s.bytes : undefined).toString().trim();
    }
    if (client === 'mcp') {
      return s.text ? mcp('share_secret', { secret: s.bytes.toString() }).url
        : mcp('share_file', { path: s.name }).url;
    }
    await page.goto('/share');
    if (s.text) await page.locator('#secret-input').fill(s.bytes.toString());
    else {
      await page.getByRole('tab', { name: 'File' }).click();
      await page.locator('input[type=file]').setInputFiles(path);
    }
    await page.getByRole('button', { name: 'Create Secret Link' }).click();
    return page.locator('#result-url').inputValue();
  }
  async function receive(page: Page, client: Client, link: string, sample: Sample) {
    expect(new URL(link).origin).toBe(origin);
    const output = 'received-' + sample.name;
    const path = join(dir, output);
    if (client === 'browser') {
      await page.goto(link);
      await page.getByRole('button', { name: 'Reveal Secret' }).click();
      if (sample.text) return Buffer.from(await page.locator('.secret-text').innerText());
      const [download] = await Promise.all([
        page.waitForEvent('download'), page.locator('.btn-download').click(),
      ]);
      expect(download.suggestedFilename()).toBe(sample.name);
      return readFile(await download.path());
    }
    if (client === 'cli') {
      if (sample.text) return cli(['get', '-'], Buffer.from(link));
      cli(['get', '-', '--output', path], Buffer.from(link));
    } else {
      const receipt = mcp('deliver_secret', { url: link, path: output });
      expect(receipt).toEqual({ saved: true, bytes: sample.bytes.length });
    }
    expect((await stat(path)).mode & 0o777).toBe(0o600);
    return readFile(path);
  }
  return { cli, mcp, send, receive };
}
