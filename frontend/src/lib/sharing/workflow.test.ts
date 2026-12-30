import { afterEach, describe, expect, it, vi } from 'vitest';
import { EXPIRIES, TYPES } from '../api';
import { consume, createErrorMessage, createShare, inspectLink, inspectURL, parsePayload } from './index';
import policy from '../../../../testdata/sharing/policy.json';
import fixtures from '../../../../testdata/sharing/v3.json';
import invalid from '../../../../testdata/sharing/v3-invalid.json';

const legacyID = 'a'.repeat(32);
const id = 'v3_' + legacyID;
const key = 'A'.repeat(43);
const expiresAt = '2027-01-01T00:00:00Z';
const options = { version: 'v3', expiresIn: '1h', burnAfterRead: true } as const;

afterEach(() => vi.unstubAllGlobals());

async function inspectOrdinary(id: string, fragment: string) {
	const link = await inspectLink(id, fragment);
	if (link.version === 'v3p') throw new Error('Unexpected protected link');
	return link;
}

describe('browser sharing workflow', () => {
	it('offers the same expiries and type hints as the server', () => {
		expect(Object.keys(EXPIRIES)).toEqual(policy.ttls);
		expect(Object.keys(TYPES)).toEqual(policy.types);
	});

	it.each([
		['writes_disabled', 'New links are paused on this server.'],
		['storage_unavailable', 'Storage is temporarily unavailable. Try again later.'],
		['other', 'This server is temporarily unavailable. Try again later.'],
		['', 'This server is temporarily unavailable. Try again later.']
	])('reports 503 errors locally without retry or fallback (%s)', async (code, message) => {
		const body = code ? JSON.stringify({ error: { code, message: 'never render this' } }) : 'bad gateway';
		const server = vi.fn().mockResolvedValue(new Response(body, { status: 503 }));
		vi.stubGlobal('fetch', server);
		const result = await createShare({ kind: 'text', text: 'sample', type: 'text' }, options).catch(createErrorMessage);
		expect(result).toBe(message);
		expect(server).toHaveBeenCalledTimes(1);
	});

	it('rejects queries, even empty ones, before retrieval', async () => {
		const server = vi.fn();
		vi.stubGlobal('fetch', server);
		for (const [identifier, fragment] of [[id, 'v3.text.' + key], [legacyID, key]]) {
			const url = (query: string) => new URL('https://example.test/s/' + identifier + query + '#' + fragment);
			expect((await inspectURL(url(''))).id).toBe(identifier);
			for (const query of ['?', '?tracking=1']) {
				await expect(inspectURL(url(query))).rejects.toMatchObject({ code: 'invalid-link' });
			}
		}
		expect(server).not.toHaveBeenCalled();
	});

	it('keeps the key, text and hint out of HTTP and uses one explicit POST', async () => {
		let ciphertext = '';
		const server = vi.fn(async (path: string, init: RequestInit) => {
			expect(init.method).toBe('POST');
			expect(init.cache).toBe('no-store');
			expect(init.redirect).toBe('error');
			if (path === '/api/v3/secrets') {
				const body = JSON.parse(String(init.body));
				expect(body).toEqual({ ciphertext: expect.any(String), burnAfterRead: true, expiresIn: '1h' });
				ciphertext = body.ciphertext;
				return Response.json({ id, expiresAt }, { status: 201 });
			}
			expect(path).toBe('/api/v3/secrets/' + id + '/consume');
			expect(init.body).toBeUndefined();
			return Response.json({ ciphertext, burnAfterRead: true });
		});
		vi.stubGlobal('fetch', server);
		const input = { kind: 'text', type: 'api_key', text: 'fixture-Δ-🔐\n' } as const;
		const result = await createShare(input, options);
		expect(result.path).toMatch(/^\/s\/v3_[a-f0-9]{32}#v3\.text\.[A-Za-z0-9_-]{43}$/);
		const link = await inspectOrdinary(id, result.path.split('#')[1]);
		expect(server).toHaveBeenCalledTimes(1);
		expect(await consume(link)).toEqual({ payload: input, burnAfterRead: true });
		expect(server).toHaveBeenCalledTimes(2);
	});

	it('refuses unsupported and malformed links before any read', async () => {
		const server = vi.fn();
		vi.stubGlobal('fetch', server);
		for (const [identifier, fragment] of [
			[id, ''], [id, key], [id, 'v3.future.' + key], [id, 'v3.text.' + key + '.extra'],
			['v3p_' + legacyID, key], [legacyID, 'v3.text.' + key], [legacyID, key.slice(1)]
		]) {
			await expect(inspectLink(identifier, fragment)).rejects.toThrow();
		}
		expect(server).not.toHaveBeenCalled();
	});

	it('makes no retries or legacy fallback after a failed consume', async () => {
		const server = vi.fn().mockRejectedValue(new Error('Offline'));
		vi.stubGlobal('fetch', server);
		const link = await inspectOrdinary(id, 'v3.text.' + key);
		await expect(consume(link)).rejects.toMatchObject({ code: 'server-error' });
		expect(server).toHaveBeenCalledTimes(1);
	});

	it('keeps legacy read semantics and classifies by HTTP status', async () => {
		const server = vi.fn().mockResolvedValue(new Response(null, { status: 404 }));
		vi.stubGlobal('fetch', server);
		const link = await inspectOrdinary(legacyID.toUpperCase(), key);
		await expect(consume(link)).rejects.toMatchObject({ code: 'not-found' });
		expect(server).toHaveBeenCalledWith('/api/secrets/' + legacyID, expect.objectContaining({ method: 'GET' }));
	});

	it('uses explicit payload kind even for JSON-shaped text', () => {
		for (const sample of fixtures.filter((f) => f.kind === 'text')) {
			const bytes = new TextEncoder().encode(JSON.stringify(sample)).buffer;
			expect(parsePayload(bytes, 'text')).toEqual(sample);
			expect(() => parsePayload(bytes, 'file')).toThrow();
		}
		for (const sample of invalid) {
			const bytes = new TextEncoder().encode(JSON.stringify(sample)).buffer;
			expect(() => parsePayload(bytes, sample.kind === 'file' ? 'file' : 'text')).toThrow();
		}
	});
});
