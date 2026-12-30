import { decryptBuffer, encryptBuffer, fromBase64url, toBase64url } from '../crypto';

const SALT_BYTES = 16;
const PRIVATE_BYTES = 32;

export function validPassphrase(value: string): boolean {
	// TextEncoder replaces unpaired surrogates. Refuse them to keep inputs exact.
	return value.length > 0 && !/[\ud800-\udfff]/u.test(value);
}

async function derive(
	material: ArrayBuffer,
	passphrase: string,
	salt: Uint8Array<ArrayBuffer>,
	usage: 'encrypt' | 'decrypt'
) {
	if (material.byteLength !== PRIVATE_BYTES || !validPassphrase(passphrase)) {
		throw new Error('Invalid protected input');
	}
	const encoded = new TextEncoder().encode(passphrase);
	const input = new Uint8Array(PRIVATE_BYTES + encoded.length);
	input.set(new Uint8Array(material));
	input.set(encoded, PRIVATE_BYTES);
	encoded.fill(0);
	try {
		const base = await crypto.subtle.importKey('raw', input, 'PBKDF2', false, ['deriveKey']);
		return crypto.subtle.deriveKey(
			{ name: 'PBKDF2', hash: 'SHA-256', iterations: 600_000, salt },
			base,
			{ name: 'AES-GCM', length: 256 },
			false,
			[usage]
		);
	} finally {
		input.fill(0);
	}
}

// Check the actual profile locally before a one-time read. No real link or
// passphrase is used for this probe. Cache only a successful capability check.
let supported: SubtleCrypto | undefined;
export async function checkProtectedReader() {
	const subtle = globalThis.crypto?.subtle;
	if (!subtle || typeof subtle.decrypt !== 'function') throw new Error('Web Crypto unavailable');
	if (supported === subtle) return;
	await derive(new ArrayBuffer(PRIVATE_BYTES), 'probe', new Uint8Array(SALT_BYTES), 'decrypt');
	supported = subtle;
}

export async function sealProtected(plaintext: string, passphrase: string) {
	const material = crypto.getRandomValues(new Uint8Array(PRIVATE_BYTES));
	const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
	const key = await derive(material.buffer, passphrase, salt, 'encrypt');
	const sealed = await encryptBuffer(plaintext, key);
	const combined = new Uint8Array(SALT_BYTES + sealed.byteLength);
	combined.set(salt);
	combined.set(new Uint8Array(sealed), SALT_BYTES);
	return { privatePart: toBase64url(material.buffer), ciphertext: toBase64url(combined.buffer) };
}

export async function openProtected(ciphertext: string, material: ArrayBuffer, passphrase: string) {
	const combined = new Uint8Array(fromBase64url(ciphertext));
	if (combined.byteLength < SALT_BYTES + 12 + 16) throw new Error('Invalid protected share');
	const salt = combined.slice(0, SALT_BYTES);
	const key = await derive(material, passphrase, salt, 'decrypt');
	return decryptBuffer(combined.buffer.slice(SALT_BYTES), key);
}
