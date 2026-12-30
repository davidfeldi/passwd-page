import { describe, it, expect } from 'vitest';
import { readLegacy } from './legacy';
import { base64urlToKey, decryptBytes, encrypt, generateKey } from '../crypto';

const fixture = '{"kind":"file","name":"old.bin","mime":"application/octet-stream","size":4,"data":"AP+AQQ=="}';

describe('legacy browser reader', () => {
	it('preserves the original payload as well as an exact browser file', async () => {
		const key = await generateKey();
		const bytes = await decryptBytes(await encrypt(fixture, key), key);
		const result = readLegacy(bytes, 'file');
		expect(result.kind).toBe('file');
		if (result.kind !== 'file') return;
		expect(new Uint8Array(result.file.bytes)).toEqual(Uint8Array.of(0, 255, 128, 65));
		expect(result.file.name).toBe('old.bin');
		expect(new TextDecoder().decode(result.original)).toBe(fixture);
	});

	it('keeps ordinary JSON text and a leading byte order mark intact', () => {
		for (const text of [fixture, '\uFEFFΔ🔐\r\n']) {
			expect(readLegacy(new TextEncoder().encode(text).buffer, 'text')).toMatchObject({ kind: 'text', text });
		}
	});

	it('exports unlabelled binary and malformed file wrappers as original bytes', () => {
		const raw = Uint8Array.of(255, 0, 1).buffer;
		const malformed = new TextEncoder().encode(fixture.replace('"size":4', '"size":3')).buffer;
		expect(readLegacy(raw, 'text')).toMatchObject({ kind: 'file', file: { bytes: raw } });
		expect(readLegacy(malformed, 'file')).toMatchObject({ kind: 'file', file: { bytes: malformed } });
	});

	it('rejects short or noncanonical keys before requesting data', async () => {
		await expect(base64urlToKey('A'.repeat(22))).rejects.toThrow();
		await expect(base64urlToKey('A'.repeat(42) + 'B')).rejects.toThrow();
	});
});
