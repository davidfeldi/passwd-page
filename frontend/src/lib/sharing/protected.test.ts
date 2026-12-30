import { afterEach, describe, expect, it, vi } from 'vitest';
import { canCreateProtected } from '../api';
import { decodeKeyMaterial } from '../crypto';
import { createShare, inspectLink, unlock } from './index';
import { openProtected, sealProtected, validPassphrase } from './protected';

const id = 'v3p_' + 'a'.repeat(32);
const options = { version: 'v3p', expiresIn: '1h', burnAfterRead: true } as const;
const phrase = '  arbitrary phrase Δ 🔑  ';
const input = { kind: 'text', type: 'api_key', text: 'test-only credential' } as const;

afterEach(() => vi.unstubAllGlobals());

describe('protected sharing', () => {
	it('requires explicit capability and fails closed on missing responses', async () => {
		const server = vi.fn()
			.mockResolvedValueOnce(Response.json({ protectedCreation: true }))
			.mockResolvedValueOnce(Response.json({ protectedCreation: 'true' }))
			.mockResolvedValueOnce(new Response(null, { status: 404 }))
			.mockRejectedValueOnce(new Error('offline'));
		vi.stubGlobal('fetch', server);
		expect(await canCreateProtected()).toBe(true);
		expect(await canCreateProtected()).toBe(false);
		expect(await canCreateProtected()).toBe(false);
		expect(await canCreateProtected()).toBe(false);
	});

	it('refuses missing and ill-formed inputs without posting an ordinary share', async () => {
		const server = vi.fn();
		vi.stubGlobal('fetch', server);
		expect(validPassphrase(phrase)).toBe(true);
		for (const invalid of ['', '\ud800', 'unpaired\udc00']) {
			expect(validPassphrase(invalid)).toBe(false);
			await expect(createShare(input, options, invalid)).rejects.toThrow();
		}
		await expect(createShare(input, options)).rejects.toThrow();
		await expect(createShare(input, { ...options, version: 'legacy' }, phrase)).rejects.toThrow();
		await expect(createShare(input, { ...options, version: 'v3' }, phrase)).rejects.toThrow();
		await expect(inspectLink(id, '')).rejects.toThrow();
		await expect(inspectLink(id, 'v3.text.' + 'A'.repeat(43))).rejects.toThrow();
		expect(server).not.toHaveBeenCalled();
	});

	it('rejects unavailable Web Crypto or profile support before retrieval', async () => {
		const server = vi.fn();
		vi.stubGlobal('fetch', server);
		const partial = { decrypt: vi.fn(), importKey: vi.fn().mockRejectedValue(new Error('unsupported')) };
		for (const runtime of [undefined, {}, { subtle: partial }]) {
			vi.stubGlobal('crypto', runtime);
			await expect(inspectLink(id, 'v3p.text.' + 'A'.repeat(43))).rejects.toMatchObject({ code: 'unsupported' });
		}
		expect(partial.importKey).toHaveBeenCalledOnce();
		expect(server).not.toHaveBeenCalled();
	});

	it('requires the original private component and exact UTF-8 passphrase', async () => {
		const a = await sealProtected(input.text, phrase);
		const b = await sealProtected(input.text, phrase);
		expect(a.privatePart).not.toEqual(b.privatePart);
		expect(a.ciphertext).not.toEqual(b.ciphertext);
		const material = decodeKeyMaterial(a.privatePart);
		await expect(openProtected(a.ciphertext, decodeKeyMaterial(b.privatePart), phrase)).rejects.toThrow();
		await expect(openProtected(a.ciphertext, material, phrase.trim())).rejects.toThrow();
		await expect(openProtected('AA', material, phrase)).rejects.toThrow();
		const result = await openProtected(a.ciphertext, material, phrase);
		expect(new TextDecoder().decode(result)).toBe(input.text);
	});

	it('sends opaque data, spends one retrieval, and retries locally after an incorrect entry', async () => {
		let ciphertext = '';
		const server = vi.fn(async (path: string, init: RequestInit) => {
			expect(init.method).toBe('POST');
			if (init.body) {
				expect(path).toBe('/api/v3p/secrets');
				const body = JSON.parse(String(init.body));
				expect(body).toEqual({ ciphertext: expect.stringMatching(/^[A-Za-z0-9_-]+$/), expiresIn: '1h', burnAfterRead: true });
				ciphertext = body.ciphertext;
				return Response.json({ id, expiresAt: '2027-01-01T00:00:00Z' }, { status: 201 });
			}
			expect(path).toBe('/api/v3p/secrets/' + id + '/consume');
			return Response.json({ ciphertext, burnAfterRead: true });
		});
		vi.stubGlobal('fetch', server);
		const { path } = await createShare(input, options, phrase);
		const fragment = path.split('#')[1];
		expect(fragment).toMatch(/^v3p\.text\.[A-Za-z0-9_-]{43}$/);
		const link = await inspectLink(id, fragment);
		if (link.version !== 'v3p') throw new Error('Expected a protected link');
		await expect(unlock(link, '')).rejects.toThrow();
		expect(server).toHaveBeenCalledTimes(1);
		const { retry } = await unlock(link, 'incorrect');
		expect(retry).toEqual({ id, ciphertext, burnAfterRead: true });
		expect(await unlock(link, phrase, retry)).toEqual({ payload: input, burnAfterRead: true });
		expect(server).toHaveBeenCalledTimes(2);
		const sent = JSON.stringify(server.mock.calls);
		for (const secret of [phrase, 'incorrect', input.text, input.type, fragment.split('.')[2]]) {
			expect(sent.includes(secret)).toBe(false);
		}
	});
});
