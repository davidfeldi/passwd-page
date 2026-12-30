import type { SecretType } from '../api';
import { parseFile, rawFile, type SharedFile } from './files';

export type Payload = { type: SecretType; original?: ArrayBuffer } & (
	| { kind: 'text'; text: string }
	| { kind: 'file'; file: SharedFile }
);

// Older Go clients sent raw bytes with an optional hint. The browser wrapped files
// in JSON. Always retain an export of the original bytes when the two can overlap.
export function readLegacy(bytes: ArrayBuffer, type: SecretType): Payload {
	let text: string;
	try {
		text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
	} catch {
		return { kind: 'file', file: rawFile(bytes), type: 'file' };
	}
	if (type === 'file') {
		try {
			const obj = JSON.parse(text);
			if (obj?.kind === 'file') {
				return { kind: 'file', file: parseFile(obj, true), type, original: bytes };
			}
		} catch {
			// Legacy raw files can contain arbitrary text, including invalid JSON.
		}
		return { kind: 'file', file: rawFile(bytes), type };
	}
	return { kind: 'text', text, type, original: bytes };
}
