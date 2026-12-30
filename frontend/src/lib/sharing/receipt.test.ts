import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createSecret, revokeSecret, type Receipt } from '../api';
import { createShare } from './index';
import { readReceipt, revokeErrorMessage, saveReceipt } from './receipt';
import { downloadFile } from './files';

vi.mock('./files', async (importOriginal) => ({
	...await importOriginal<typeof import('./files')>(),
	downloadFile: vi.fn()
}));

const origin = 'https://example.test:444';
const id = 'v3_' + 'a'.repeat(32);
const token = '-_'.repeat(21) + '8';
const receipt = { version: 1, origin, id, token } as const;
const json = JSON.stringify(receipt);
const expiresAt = '2027-01-01T00:00:00Z';
const options = { version: 'v3', expiresIn: '1h', burnAfterRead: true } as const;

beforeEach(() => {
	vi.stubGlobal('location', new URL(origin + '/share'));
	vi.stubGlobal('fetch', vi.fn());
});
afterEach(() => {
	vi.unstubAllGlobals();
	vi.clearAllMocks();
});

describe('sender receipts', () => {
	it('downloads only the private receipt fields and opens them locally', async () => {
		vi.mocked(fetch).mockResolvedValue(Response.json({ id, expiresAt, revokeToken: token }, { status: 201 }));
		const share = await createShare({ kind: 'text', type: 'text', text: 'sample' }, options);
		expect(share.path).not.toContain(token);
		expect(share.receipt).toEqual(receipt);
		saveReceipt(share.receipt!);
		const [download] = vi.mocked(downloadFile).mock.calls[0];
		expect(download.name).toBe('passwd-receipt.json');
		expect(new TextDecoder().decode(download.bytes)).toBe(json);
		expect(await readReceipt(new Blob([download.bytes]))).toEqual(receipt);
		expect(fetch).toHaveBeenCalledOnce();
		expect(JSON.stringify(vi.mocked(fetch).mock.calls)).not.toContain(token);
	});

	it('still returns a share without controls for old servers, invalid grants or legacy links', async () => {
		for (const revokeToken of [undefined, null, 'invalid', token + '=']) {
			vi.mocked(fetch).mockResolvedValue(Response.json({ id, expiresAt, revokeToken }, { status: 201 }));
			const result = await createSecret('opaque', options);
			expect(result.id).toBe(id);
			expect(result.receipt).toBeUndefined();
		}
		vi.mocked(fetch).mockResolvedValue(Response.json({ id: id.slice(3), expiresAt, revokeToken: token }, { status: 201 }));
		expect((await createSecret('opaque', { ...options, version: 'legacy' })).receipt).toBeUndefined();
	});

	it('bounds file reads and rejects ambiguous or malformed JSON without sending', async () => {
		const oversized = new Blob([json.padEnd(4097)]);
		const read = vi.spyOn(oversized, 'arrayBuffer');
		await expect(readReceipt(oversized)).rejects.toThrow();
		expect(read).not.toHaveBeenCalled();
		expect(await readReceipt(new Blob([json.padEnd(4096)]))).toEqual(receipt);
		for (const value of [
			'', 'null', '{}', json + '{}', json.replace('1', '1.00000000000000001'),
			'{"id":"other",' + json.slice(1), '{"\\u0069d":{},' + json.slice(1),
			JSON.stringify({ ...receipt, token: undefined }), '[' + json + ']'
		]) {
			await expect(readReceipt(new Blob([value]))).rejects.toThrow();
		}
		expect(fetch).not.toHaveBeenCalled();
	});

	it('validates every field both on import and immediately before a request', async () => {
		for (const change of [
			{ version: 2 }, { version: '1' }, { extra: false }, { id: id.slice(3) },
			{ id: id.toUpperCase() }, { id: id + '/consume' }, { id: [id] },
			{ origin: 'https://example.test' }, { origin: origin + '/' }, { origin: 'http://example.test:444' },
			{ token: token.slice(1) }, { token: token + '=' }, { token: token.slice(0, -1) + '9' },
			{ token: token.replace('-', '+') }, { token: [token] }
		]) {
			const invalid = { ...receipt, ...change };
			await expect(readReceipt(new Blob([JSON.stringify(invalid)]))).rejects.toThrow();
			await expect(revokeSecret(invalid as Receipt)).rejects.toThrow();
		}
		expect(fetch).not.toHaveBeenCalled();
	});

	it.each(['v3', 'v3p'] as const)('revokes %s with one empty same-origin POST', async (version) => {
		const identifier = version + '_' + id.slice(3);
		vi.mocked(fetch).mockResolvedValueOnce(Response.json({ id: identifier, expiresAt, revokeToken: token }, { status: 201 }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const created = await createSecret('opaque', { ...options, version });
		await revokeSecret(created.receipt!);
		expect(fetch).toHaveBeenCalledTimes(2);
		expect(fetch).toHaveBeenLastCalledWith('/api/' + version + '/secrets/' + identifier + '/revoke', {
			method: 'POST', cache: 'no-store', redirect: 'error', mode: 'same-origin',
			headers: { Authorization: 'Bearer ' + token }
		});
	});

	it('only accepts 204 and never retries after an uncertain outcome', async () => {
		for (const [status, message] of [
			[200, 'Could not confirm'], [404, 'invalid'], [429, 'Too many requests'], [0, 'Could not confirm']
		] as const) {
			if (status) vi.mocked(fetch).mockResolvedValueOnce(new Response(null, { status }));
			else vi.mocked(fetch).mockRejectedValueOnce(new Error('offline'));
			expect(await revokeSecret(receipt).catch(revokeErrorMessage)).toContain(message);
		}
		expect(fetch).toHaveBeenCalledTimes(4);
	});
});
