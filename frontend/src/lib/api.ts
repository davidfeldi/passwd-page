// The HTTP layer receives the public identifier and opaque ciphertext only.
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
	const res = await fetch(path, { ...options, cache: 'no-store', redirect: 'error' });
	if (!res.ok) {
		const body = await res.json().catch(() => null);
		const code = body?.error?.code;
		throw new ApiError(res.status, knownErrorCodes.has(code) ? code : undefined);
	}
	return res.json();
}

// A missing capability disables new protected links only. Reading is always available.
export async function canCreateProtected(): Promise<boolean> {
	try {
		const capabilities = await request('/api/capabilities', { method: 'GET' });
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
): Promise<{ id: string; expiresAt: string }> {
	const body = JSON.stringify({
		ciphertext, expiresIn, burnAfterRead,
		type: version === 'legacy' ? legacyType : undefined
	});
	// All fields are ASCII. The body budget also bounds decoded ciphertext to 1.5 MiB.
	if (body.length > 2 * 1024 * 1024) throw new ApiError(413);
	const result = await request(routes[version], {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		signal, body
	});
	if (typeof result?.id !== 'string' || !IDs[version].test(result.id) ||
		typeof result.expiresAt !== 'string' || !Number.isFinite(Date.parse(result.expiresAt))) {
		throw new Error('Invalid creation response');
	}
	return { id: result.id, expiresAt: result.expiresAt };
}

export async function getSecret(version: Version, id: string): Promise<{
	ciphertext: string;
	burnAfterRead: boolean;
	type: SecretType;
}> {
	if (!IDs[version].test(id)) throw new Error('Invalid ID');
	const path = `${routes[version]}/${id}`;
	const raw = version === 'legacy'
		? await request(path, { method: 'GET' })
		: await request(`${path}/consume`, { method: 'POST' });
	if (typeof raw?.ciphertext !== 'string' || typeof raw.burnAfterRead !== 'boolean') {
		throw new Error('Invalid retrieval response');
	}
	return {
		ciphertext: raw.ciphertext,
		burnAfterRead: raw.burnAfterRead,
		type: isSecretType(raw.type) ? raw.type : 'text'
	};
}
