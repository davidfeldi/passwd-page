import {
	ApiError, createSecret, getSecret, IDs, isSecretType,
	type SecretType, type ShareOptions
} from '../api';
import { base64urlToKey, decryptBytes, encrypt, generateKey, keyToBase64url } from '../crypto';
import { fileEnvelope, FileMetadataError, MAX_FILE_BYTES, parseFile } from './files';
import { readLegacy, type Payload } from './legacy';

export type { Payload };

type Input = { kind: 'text'; type: SecretType; text: string } | { kind: 'file'; file: File };

export async function createShare(input: Input, options: ShareOptions) {
	let plaintext: string;
	let type: SecretType;
	if (input.kind === 'file') {
		const { file } = input;
		if (file.size > MAX_FILE_BYTES) throw new ApiError(413);
		type = 'file';
		plaintext = JSON.stringify(await fileEnvelope(file, options.version === 'legacy'));
	} else {
		type = input.type;
		plaintext = options.version === 'legacy' ? input.text : JSON.stringify(input);
	}

	const key = await generateKey();
	const ciphertext = await encrypt(plaintext, key);
	const rawKey = await keyToBase64url(key);
	const fragment = options.version === 'legacy' ? rawKey : `v3.${input.kind}.${rawKey}`;
	const { id, expiresAt } = await createSecret(ciphertext, options, type);
	return { path: `/s/${id}#${fragment}`, expiresAt };
}

export function createErrorMessage(error: unknown) {
	if (error instanceof FileMetadataError) return error.message;
	if (error instanceof ApiError) {
		switch (error.status) {
			case 413: return 'This share is too large. Use less text or a file up to 1 MiB.';
			case 429: return 'Too many shares. Wait a minute and try again.';
			case 503: return 'Storage is temporarily unavailable. Try again later.';
		}
	}
	return 'Unable to create a link. Check your connection and server settings.';
}

type Link = { id: string; key: CryptoKey } & (
	| { version: 'legacy' }
	| { version: 'v3'; kind: Payload['kind'] }
);

export class RevealError extends Error {
	constructor(readonly code: 'invalid-link' | 'unsupported' | 'not-found' | 'rate-limit' | 'decrypt-failed' | 'server-error') {
		super(code);
	}
}

// No request is made until the entire link is recognized and its key imports.
export async function inspectLink(id: string, fragment: string): Promise<Link> {
	const legacy = IDs.legacy.test(id);
	if (!legacy && !IDs.v3.test(id)) {
		throw new RevealError(/^v\d/.test(id) ? 'unsupported' : 'invalid-link');
	}
	const match = legacy ? null : /^v3\.(text|file)\.([A-Za-z0-9_-]{43})$/.exec(fragment);
	if (!legacy && !match) {
		throw new RevealError(fragment && !/^v3\.(text|file)\./.test(fragment) ? 'unsupported' : 'invalid-link');
	}
	const raw = match?.[2] ?? fragment;
	if (raw.length !== 43) throw new RevealError('invalid-link');
	try {
		const key = await base64urlToKey(raw);
		return legacy
			? { id: id.toLowerCase(), key, version: 'legacy' }
			: { id, key, version: 'v3', kind: match?.[1] === 'file' ? 'file' : 'text' };
	} catch {
		throw new RevealError('invalid-link');
	}
}

export function parsePayload(bytes: ArrayBuffer, kind: Payload['kind']): Payload {
	const raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
	if (raw?.kind !== kind || !isSecretType(raw.type)) throw new Error('Invalid payload');
	if (kind === 'file') return { kind, file: parseFile(raw), type: raw.type };
	if (kind === 'text' && typeof raw.text === 'string') {
		return { kind, text: raw.text, type: raw.type };
	}
	throw new Error('Invalid payload');
}

export async function consume(link: Link) {
	let result;
	try {
		result = await getSecret(link.version, link.id);
	} catch (error) {
		if (error instanceof ApiError && error.status === 404) throw new RevealError('not-found');
		if (error instanceof ApiError && error.status === 429) throw new RevealError('rate-limit');
		throw new RevealError('server-error');
	}

	try {
		const bytes = await decryptBytes(result.ciphertext, link.key);
		const payload = link.version === 'v3' ? parsePayload(bytes, link.kind) : readLegacy(bytes, result.type);
		return { payload, burnAfterRead: result.burnAfterRead };
	} catch {
		throw new RevealError('decrypt-failed');
	}
}
