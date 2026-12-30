import { afterEach, describe, expect, it, vi } from 'vitest';
import fixtures from '../../../../testdata/sharing/v3.json';
import { createShare, consume, inspectLink, parsePayload } from './index';
import { MAX_FILE_BYTES, FileMetadataError, parseFile } from './files';

const id = 'v3_' + 'b'.repeat(32);
const options = { version: 'v3', expiresIn: '1h', burnAfterRead: true } as const;
afterEach(() => vi.unstubAllGlobals());

describe('browser file delivery', () => {
	it('retains the kind and type separately and preserves binary and empty data', () => {
		for (const sample of fixtures.filter((item) => item.kind === 'file')) {
			const payload = parsePayload(new TextEncoder().encode(JSON.stringify(sample)).buffer, 'file');
			expect(payload.type).toBe(sample.type);
			expect(payload.kind).toBe('file');
			if (payload.kind !== 'file') return;
			expect(payload.file.name).toBe(sample.name);
			expect(payload.file.bytes.byteLength).toBe(sample.size);
			expect(new Uint8Array(payload.file.bytes)).toEqual(
				Uint8Array.from(atob(sample.data!), (c) => c.charCodeAt(0))
			);
		}
	});

	it('handles the full file size within the wire budget and omits filename and type from the request', async () => {
		const bytes = new Uint8Array(MAX_FILE_BYTES).fill(255);
		bytes[0] = 0;
		const file = new File([bytes], 'private.bin');
		let ciphertext = '';
		const server = vi.fn(async (_path: string, init: RequestInit) => {
			if (init.body) {
				const body = String(init.body);
				expect(body.length).toBeLessThanOrEqual(2_097_152);
				expect(body).not.toContain(file.name);
				expect(JSON.parse(body)).not.toHaveProperty('type');
				ciphertext = JSON.parse(body).ciphertext;
				return Response.json({ id, expiresAt: '2027-01-01T00:00:00Z' }, { status: 201 });
			}
			return Response.json({ ciphertext, burnAfterRead: true });
		});
		vi.stubGlobal('fetch', server);
		const link = await createShare({ kind: 'file', file }, options);
		expect(link.path.startsWith('/s/' + id + '#v3.file.')).toBe(true);
		const descriptor = await inspectLink(id, link.path.split('#')[1]);
		if (descriptor.version !== 'v3') throw new Error('Expected v3 file link');
		const { payload } = await consume(descriptor);
		expect(payload.kind).toBe('file');
		if (payload.kind !== 'file') return;
		expect(payload.file.name).toBe(file.name);
		expect(payload.file.bytes.byteLength).toBe(bytes.length);
		expect(new Uint8Array(payload.file.bytes).every((value, i) => value === bytes[i])).toBe(true);
	});

	it('rejects an oversized file or oversized UTF-8 metadata before any upload', async () => {
		const server = vi.fn();
		vi.stubGlobal('fetch', server);
		const file = new File([new Uint8Array(MAX_FILE_BYTES + 1)], 'large.bin');
		await expect(createShare({ kind: 'file', file }, options)).rejects.toMatchObject({ status: 413 });
		const longName = new File([], 'é'.repeat(128));
		await expect(createShare({ kind: 'file', file: longName }, options)).rejects.toThrow(FileMetadataError);
		expect(server).not.toHaveBeenCalled();
	});

	it('uses a safe download name and rejects inconsistent data', () => {
		const raw = { name: '..', size: 1, mime: 'application/octet-stream', data: 'AA==' };
		expect(parseFile(raw).name).toBe('secret.bin');
		expect(parseFile({ ...raw, name: 'folder/file' }).name).toBe('folder_file');
		expect(() => parseFile({ ...raw, data: 'AB==' })).toThrow();
		expect(() => parseFile({ ...raw, mime: 'a'.repeat(256) })).toThrow(FileMetadataError);
	});
});
