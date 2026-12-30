// Sender grants only travel in the creation response and the revocation header.
export const TYPES = {
	text: 'text',
	file: 'file',
	postgres_url: 'Postgres URL',
	api_key: 'API key',
	ssh_key: 'SSH key',
	env_file: '.env file',
	jwt: 'JWT',
	oauth_token: 'OAuth token'
} as const;
export type SecretType = keyof typeof TYPES;

export function isSecretType(value: unknown): value is SecretType {
	return typeof value === 'string' && Object.hasOwn(TYPES, value);
}

export const EXPIRIES = {
	'5m': '5 minutes',
	'15m': '15 minutes',
	'1h': '1 hour',
	'24h': '24 hours',
	'7d': '7 days',
	'30d': '30 days'
} as const;

export type Version = 'legacy' | 'v3' | 'v3p';

export interface ShareOptions {
	version: Version;
	expiresIn: keyof typeof EXPIRIES;
	burnAfterRead: boolean;
}

export const IDs = {
	legacy: /^[0-9a-f]{32}$/i,
	v3: /^v3_[0-9a-f]{32}$/,
	v3p: /^v3p_[0-9a-f]{32}$/
};
const routes = { legacy: '/api/secrets', v3: '/api/v3/secrets', v3p: '/api/v3p/secrets' };

const knownErrorCodes = new Set([
	'writes_disabled', 'storage_unavailable', 'rate_limited', 'not_found',
	'body_too_large', 'ciphertext_too_large', 'internal_error', 'invalid_request',
	'invalid_expiry', 'invalid_type', 'method_not_allowed', 'unsupported_media_type'
]);

export class ApiError extends Error {
	constructor(readonly status: number, readonly code?: string) {
		super('Share request failed');
	}
}

async function request(path: string, options: RequestInit) {
	const res = await fetch(path, { ...options, mode: 'same-origin', cache: 'no-store', redirect: 'error' });
	if (!res.ok) {
		const body = await res.json().catch(() => null);
		const code = body?.error?.code;
		throw new ApiError(res.status, knownErrorCodes.has(code) ? code : undefined);
	}
	return res;
}

async function requestJSON(path: string, options: RequestInit) {
	return (await request(path, options)).json();
}

export interface Receipt {
	version: 1;
	origin: string;
	id: string;
	token: string;
}

// 32 bytes produce 42 full base64url digits and one with two zero pad bits.
function isToken(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value);
}

export function isReceipt(value: unknown): value is Receipt {
	if (!value || typeof value !== 'object' || Object.keys(value).length !== 4) return false;
	const receipt = value as Partial<Receipt>;
	return receipt.version === 1 && receipt.origin === location.origin &&
		typeof receipt.id === 'string' && (IDs.v3.test(receipt.id) || IDs.v3p.test(receipt.id)) &&
		isToken(receipt.token);
}

export async function revokeSecret(receipt: Receipt, signal?: AbortSignal) {
	if (!isReceipt(receipt)) throw new Error('Invalid receipt');
	const route = IDs.v3.test(receipt.id) ? routes.v3 : routes.v3p;
	const response = await request(`${route}/${receipt.id}/revoke`, {
		method: 'POST', headers: { Authorization: `Bearer ${receipt.token}` }, signal
	});
	if (response.status !== 204) throw new Error('Unexpected revocation response');
}

// A missing capability disables new protected links only. Reading is always available.
export async function canCreateProtected(): Promise<boolean> {
	try {
		const capabilities = await requestJSON('/api/capabilities', { method: 'GET' });
		return capabilities?.protectedCreation === true;
	} catch {
		return false;
	}
}

export async function createSecret(
	ciphertext: string,
	{ version, expiresIn, burnAfterRead }: ShareOptions,
	legacyType?: SecretType,
	signal?: AbortSignal
): Promise<{ id: string; expiresAt: string; receipt?: Receipt }> {
	const body = JSON.stringify({
		ciphertext, expiresIn, burnAfterRead,
		type: version === 'legacy' ? legacyType : undefined
	});
	// All fields are ASCII. The body budget also bounds decoded ciphertext to 1.5 MiB.
	if (body.length > 2 * 1024 * 1024) throw new ApiError(413);
	const result = await requestJSON(routes[version], {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		signal, body
	});
	if (typeof result?.id !== 'string' || !IDs[version].test(result.id) ||
		typeof result.expiresAt !== 'string' || !Number.isFinite(Date.parse(result.expiresAt))) {
		throw new Error('Invalid creation response');
	}
	const { id, expiresAt, revokeToken } = result;
	const receipt = version !== 'legacy' && isToken(revokeToken)
		? { version: 1 as const, origin: location.origin, id, token: revokeToken }
		: undefined;
	return { id, expiresAt, receipt };
}

export async function getSecret(version: Version, id: string): Promise<{
	ciphertext: string;
	burnAfterRead: boolean;
	type: SecretType;
}> {
	if (!IDs[version].test(id)) throw new Error('Invalid ID');
	const path = `${routes[version]}/${id}`;
	const raw = version === 'legacy'
		? await requestJSON(path, { method: 'GET' })
		: await requestJSON(`${path}/consume`, { method: 'POST' });
	if (typeof raw?.ciphertext !== 'string' || typeof raw.burnAfterRead !== 'boolean') {
		throw new Error('Invalid retrieval response');
	}
	return {
		ciphertext: raw.ciphertext,
		burnAfterRead: raw.burnAfterRead,
		type: isSecretType(raw.type) ? raw.type : 'text'
	};
}
