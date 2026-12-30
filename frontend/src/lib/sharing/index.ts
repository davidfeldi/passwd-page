import {
	ApiError, createSecret, getSecret, IDs, isSecretType,
	type SecretType, type ShareOptions
} from '../api';
import { base64urlToKey, decodeKeyMaterial, decryptBytes, encrypt, generateKey, keyToBase64url } from '../crypto';
import { fileEnvelope, FileMetadataError, MAX_FILE_BYTES, parseFile } from './files';
import { checkProtectedReader, openProtected, sealProtected, validPassphrase } from './protected';
import { readLegacy, type Payload } from './legacy';

export type { Payload };

type Input = { kind: 'text'; type: SecretType; text: string } | { kind: 'file'; file: File };

export async function createShare(input: Input, options: ShareOptions, passphrase?: string, signal?: AbortSignal) {
	if (options.version === 'v3p' ? !validPassphrase(passphrase ?? '') : passphrase !== undefined) {
		throw new Error('Invalid protection choice');
	}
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

	let ciphertext: string;
	let fragment: string;
	if (options.version === 'v3p') {
		const sealed = await sealProtected(plaintext, passphrase!);
		ciphertext = sealed.ciphertext;
		fragment = `v3p.${input.kind}.${sealed.privatePart}`;
	} else {
		const key = await generateKey();
		ciphertext = await encrypt(plaintext, key);
		const rawKey = await keyToBase64url(key);
		fragment = options.version === 'legacy' ? rawKey : `v3.${input.kind}.${rawKey}`;
	}
	const { id, expiresAt, receipt } = await createSecret(ciphertext, options, type, signal);
	return { path: `/s/${id}#${fragment}`, expiresAt, receipt };
}

export function createErrorMessage(error: unknown) {
	if (error instanceof FileMetadataError) return error.message;
	if (error instanceof ApiError) {
		switch (error.status) {
			case 413: return 'This share is too large. Use less text or a file up to 1 MiB.';
			case 429: return 'Too many shares. Wait a minute and try again.';
			case 503:
				if (error.code === 'writes_disabled') return 'New links are paused on this server.';
				if (error.code === 'storage_unavailable') return 'Storage is temporarily unavailable. Try again later.';
				return 'This server is temporarily unavailable. Try again later.';
		}
	}
	return 'Unable to create a link. Check your connection and server settings.';
}

type OrdinaryLink =
	| { version: 'legacy'; id: string; key: CryptoKey }
	| { version: 'v3'; id: string; key: CryptoKey; kind: Payload['kind'] };
type ProtectedLink = { version: 'v3p'; id: string; material: ArrayBuffer; kind: Payload['kind'] };

export interface PendingShare {
	id: string;
	ciphertext: string;
	burnAfterRead: boolean;
}

export class RevealError extends Error {
	constructor(readonly code: 'invalid-link' | 'unsupported' | 'not-found' | 'rate-limit' | 'decrypt-failed' | 'server-error') {
		super(code);
	}
}

// URL.search alone misses an empty query marker. Require the exact public path
// so neither query data nor escaped IDs can be discarded by the router.
export async function inspectURL(url: URL) {
	if (!url.pathname.startsWith('/s/') || url.href !== url.origin + url.pathname + url.hash) {
		throw new RevealError('invalid-link');
	}
	return inspectLink(url.pathname.slice(3), url.hash.slice(1));
}

// No request is made until the entire link is recognized and its key imports.
export async function inspectLink(id: string, fragment: string): Promise<OrdinaryLink | ProtectedLink> {
	try {
		if (IDs.legacy.test(id)) {
			return { version: 'legacy', id: id.toLowerCase(), key: await base64urlToKey(fragment) };
		}
		if (!IDs.v3.test(id) && !IDs.v3p.test(id)) {
			throw new RevealError(/^v\d/.test(id) ? 'unsupported' : 'invalid-link');
		}
		const [version, kind, privatePart, extra] = fragment.split('.');
		if (!fragment || !privatePart || extra !== undefined) throw new RevealError('invalid-link');
		if ((kind !== 'text' && kind !== 'file') || version !== (IDs.v3p.test(id) ? 'v3p' : 'v3')) {
			throw new RevealError('unsupported');
		}
		if (version === 'v3p') {
			const material = decodeKeyMaterial(privatePart);
				try {
					await checkProtectedReader();
				} catch {
					throw new RevealError('unsupported');
				}
				return { version, id, kind, material };
		}
		return { version: 'v3', id, kind, key: await base64urlToKey(privatePart) };
	} catch (error) {
		if (error instanceof RevealError) throw error;
		throw new RevealError('invalid-link');
	}
}

export function parsePayload(bytes: ArrayBuffer, kind: Payload['kind']): Payload {
	const raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
	if (raw?.kind !== kind || !isSecretType(raw.type)) throw new Error('Invalid payload');
	if (kind === 'file' && raw.text == null) return { kind, file: parseFile(raw), type: raw.type };
	if (kind === 'text' && typeof raw.text === 'string' && raw.size == null && raw.data == null) {
		return { kind, text: raw.text, type: raw.type };
	}
	throw new Error('Invalid payload');
}

async function retrieve(link: OrdinaryLink | ProtectedLink) {
	try {
		return await getSecret(link.version, link.id);
	} catch (error) {
		if (error instanceof ApiError && error.status === 404) throw new RevealError('not-found');
		if (error instanceof ApiError && error.status === 429) throw new RevealError('rate-limit');
		throw new RevealError('server-error');
	}
}

export async function consume(link: OrdinaryLink) {
	const result = await retrieve(link);
	try {
		const bytes = await decryptBytes(result.ciphertext, link.key);
		const payload = link.version === 'v3' ? parsePayload(bytes, link.kind) : readLegacy(bytes, result.type);
		return { payload, burnAfterRead: result.burnAfterRead };
	} catch {
		throw new RevealError('decrypt-failed');
	}
}

// The UI retries with the encrypted response only. No key or passphrase is retained.
export async function unlock(link: ProtectedLink, passphrase: string, pending?: PendingShare) {
	if (!validPassphrase(passphrase) || (pending && pending.id !== link.id)) {
		throw new RevealError('invalid-link');
	}
	const { ciphertext, burnAfterRead } = pending ?? await retrieve(link);
	let bytes: ArrayBuffer;
	try {
		bytes = await openProtected(ciphertext, link.material, passphrase);
	} catch {
		return { retry: { ciphertext, burnAfterRead, id: link.id } };
	}
	try {
		return { payload: parsePayload(bytes, link.kind), burnAfterRead };
	} catch {
		throw new RevealError('decrypt-failed');
	}
}
