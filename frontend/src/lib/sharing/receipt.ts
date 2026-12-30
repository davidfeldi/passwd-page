import { ApiError, isReceipt, type Receipt } from '../api';
import { downloadFile } from './files';

const maxBytes = 4 * 1024;

export async function readReceipt(file: Blob): Promise<Receipt> {
	if (file.size > maxBytes) throw new Error('Oversized receipt');
	const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer());
	const receipt: unknown = JSON.parse(text);
	// Four keys and four scalar values, with version the sole number. Check
	// the source too: JSON.parse drops duplicate keys and rounds numbers.
	const fields = text.match(/"(?:\\.|[^"\\])*"|[^{}\s,:"]+/g);
	if (fields?.length !== 8 || !fields.includes('1') || !isReceipt(receipt)) {
		throw new Error('Invalid receipt');
	}
	return receipt;
}

export function saveReceipt(receipt: Receipt) {
	if (!isReceipt(receipt)) throw new Error('Invalid receipt');
	const { version, origin, id, token } = receipt;
	const bytes = new TextEncoder().encode(JSON.stringify({ version, origin, id, token })).buffer;
	if (bytes.byteLength > maxBytes) throw new Error('Oversized receipt');
	downloadFile({ name: 'passwd-receipt.json', mime: 'application/json', bytes });
}

export function revokeErrorMessage(error: unknown) {
	if (error instanceof ApiError) {
		if (error.status === 404) return 'This receipt is invalid, or the link was already used, expired or revoked.';
		if (error.status === 429) return 'Too many requests. Wait a minute before trying again.';
	}
	return 'Could not confirm revocation. The link may still work. Check your connection and try again.';
}
