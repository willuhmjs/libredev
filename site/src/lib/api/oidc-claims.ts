/**
 * Owner-scoped and deployment-admin OIDC claims reads.
 *
 * The server returns the merged claims object itself, not a `{ claims }`
 * envelope. `/users/me` is the complete owner scope and the server applies the
 * personal-owner authorization floor; the administrator view addresses an
 * explicit target through the deployment-read debug route.
 */
import { api } from './client';

/** The flattened top-level claims map returned by either OIDC claims route. */
export type OidcClaimsResponse = Record<string, unknown>;

/** Read only the authenticated user's merged OIDC claims. */
export function getMyOidcClaims(): Promise<OidcClaimsResponse> {
	return api<OidcClaimsResponse>('/users/me/oidc-claims');
}

/** Read a target user's claims through the deployment-read administrator route. */
export function getUserOidcClaims(user: string): Promise<OidcClaimsResponse> {
	return api<OidcClaimsResponse>(`/debug/users/${encodeURIComponent(user)}/oidc-claims`);
}

// Keep this list aligned with the server's shared sensitive-field redaction
// contract. The UI drops these fields entirely rather than rendering even the
// server's `[redacted]` placeholder. Camel-case normalization is deliberately
// a little more conservative for malformed or third-party claim payloads.
const SENSITIVE_EXACT = new Set([
	'password',
	'passwd',
	'passphrase',
	'secret',
	'token',
	'tokens',
	'psk',
	'key',
	'private_key',
	'api_key',
	'apikey',
	'authorization',
	'proxy_authorization',
	'cookie',
	'set_cookie',
	'credential',
	'credentials',
	'setup_token',
	'session_token',
	'refresh_token',
	'access_token',
	'id_token',
	'client_secret',
	'csrf_token',
	'totp',
	'backup_code',
	'connection_string',
	'database_url',
]);

const SENSITIVE_SUFFIXES = [
	'_password',
	'_passwd',
	'_passphrase',
	'_secret',
	'_token',
	'_psk',
	'_key',
	'_apikey',
	'_api_key',
	'_credential',
	'_credentials',
	'_authorization',
	'_cookie',
] as const;

function normalizeClaimKey(key: string): string {
	return key
		.replace(/([a-z0-9])([A-Z])/g, '$1_$2')
		.replace(/[-.]/g, '_')
		.toLowerCase();
}

/** Whether a claim key names a credential under the server redaction rules. */
export function isSensitiveOidcClaimKey(key: string): boolean {
	const normalized = normalizeClaimKey(key);
	return (
		SENSITIVE_EXACT.has(normalized) ||
		SENSITIVE_SUFFIXES.some((suffix) => normalized.endsWith(suffix))
	);
}

function withoutSensitiveClaims(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(withoutSensitiveClaims);
	if (value === null || typeof value !== 'object') return value;

	return Object.fromEntries(
		Object.entries(value)
			.filter(([key]) => !isSensitiveOidcClaimKey(key))
			.map(([key, nested]) => [key, withoutSensitiveClaims(nested)])
	);
}

/**
 * Pretty-print the flattened claims object for the troubleshooting view.
 * Sensitive keys are removed recursively, including keys inside arrays and
 * nested objects, so a mocked or unexpected server payload cannot leak them.
 */
export function formatOidcClaims(claims: OidcClaimsResponse): string {
	return JSON.stringify(withoutSensitiveClaims(claims), null, 2) ?? '{}';
}
