import { api } from './client';
import type { CreatedToken, Token } from './types.gen';

/**
 * A token row as the server returns it. Extends the generated `Token` with
 * the allow-list surface (the generated types are frozen until the OpenAPI
 * snapshot regenerates; these fields are additive at runtime).
 */
export type TokenRow = Token & {
	/** Concrete resource ids the token may reach; empty/absent = unrestricted. */
	allowed_resources?: string[];
	/** Owner name, carried only by fleet (`include_all`) listings. */
	username?: string;
};

/** `POST /users/me/tokens` and the fleet create request body. */
export interface CreateTokenInput {
	name: string;
	lifetime_ms?: number;
	scopes?: string[];
	/**
	 * Concrete resource ids the token may reach. Omitted inherits the caller
	 * token's list; a non-empty list must be covered by the caller's list.
	 */
	allowed_resources?: string[];
}

/** Filters accepted by every token listing route. */
export interface TokenListFilters {
	/** List every user's tokens (requires fleet read authority). */
	include_all?: boolean;
	/** `false` drops expired tokens from the page. */
	include_expired?: boolean;
	/** `false` drops revoked tokens from the page. */
	include_revoked?: boolean;
	/** Keep one credential kind: pat, session, provisioner, oauth_app. */
	kind?: string;
}

function filterParams(filters: TokenListFilters): Record<string, string | undefined> {
	return {
		include_all: filters.include_all === undefined ? undefined : String(filters.include_all),
		include_expired:
			filters.include_expired === undefined ? undefined : String(filters.include_expired),
		include_revoked:
			filters.include_revoked === undefined ? undefined : String(filters.include_revoked),
		kind: filters.kind,
	};
}

function query(filters: TokenListFilters): string {
	const search = new URLSearchParams();
	for (const [key, value] of Object.entries(filterParams(filters))) {
		if (value !== undefined) search.set(key, value);
	}
	const qs = search.toString();
	return qs ? `?${qs}` : '';
}

/**
 * `GET /users/{user}/tokens` (default: the caller). Filters narrow the page
 * server-side; `include_all` asks for every user the caller may read and
 * stamps each row with `username`.
 */
export function listUserTokens(user = 'me', filters: TokenListFilters = {}): Promise<TokenRow[]> {
	return api<TokenRow[]>(`/users/${encodeURIComponent(user)}/tokens${query(filters)}`);
}

/** `POST /users/me/tokens`. The returned secret is shown exactly once. */
export function createToken(input: CreateTokenInput): Promise<CreatedToken> {
	return api<CreatedToken>('/users/me/tokens', { method: 'POST', body: input });
}

/** `POST /users/{user}/tokens` creates a token for another user (fleet scope). */
export function createUserToken(user: string, input: CreateTokenInput): Promise<CreatedToken> {
	return api<CreatedToken>(`/users/${encodeURIComponent(user)}/tokens`, {
		method: 'POST',
		body: input,
	});
}

/** `DELETE /tokens/{id}` revokes the token; there is no un-revoke. */
export function deleteToken(id: string): Promise<void> {
	return api<void>(`/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

/** `DELETE /users/{user}/tokens/{token}` revokes one user's token (fleet scope). */
export function revokeUserToken(user: string, id: string): Promise<void> {
	return api<void>(`/users/${encodeURIComponent(user)}/tokens/${encodeURIComponent(id)}`, {
		method: 'DELETE',
	});
}

/** `DELETE /users/{user}/tokens` revokes every credential (offboarding sweep). */
export function revokeAllUserTokens(user: string): Promise<void> {
	return api<void>(`/users/${encodeURIComponent(user)}/tokens`, { method: 'DELETE' });
}

/** `GET /tokens/{id}` returns one owned token view or the 404 envelope. */
export function getToken(id: string): Promise<Token> {
	return api<Token>(`/tokens/${encodeURIComponent(id)}`);
}

/** Token lifetime policy enforced by the create endpoints. */
export interface TokenConfigView {
	default_token_lifetime_ms: number;
	max_token_lifetime_ms: number;
}

/** `GET /tokens/config` reads the deployment lifetime policy. */
export function getTokenConfig(): Promise<TokenConfigView> {
	return api<TokenConfigView>('/tokens/config');
}

/**
 * One entry of the public mintable-scope catalog (`GET /auth/scopes`).
 * `name` is a canonical scope the token mints accept verbatim;
 * `description` states honestly what authority it stands for. Aliases and
 * `resource:<uuid>` allow-list entries are excluded server-side.
 */
export interface ScopeCatalogEntry {
	name: string;
	description: string;
}

/**
 * `GET /auth/scopes`: the canonical mintable scope catalog. Public
 * read-only discovery; the server's mint-time validation stays the
 * authority on what a create request may name.
 */
export function listScopeCatalog(): Promise<ScopeCatalogEntry[]> {
	return api<{ scopes: ScopeCatalogEntry[] }>('/auth/scopes').then((body) => body.scopes);
}

/** Picker grouping for the catalog (see {@link groupScopeCatalog}). */
export interface ScopeGroup {
	label: string;
	entries: ScopeCatalogEntry[];
}

/**
 * Groups catalog entries for the scope pickers: full access first (it is
 * the dangerous one), then the bare verbs, then one group per
 * `name:`-prefix family sorted by prefix. Server catalog order is retained
 * inside each group, so the rendered list is stable across renders and
 * deployments that only reorder nothing.
 */
export function groupScopeCatalog(entries: ScopeCatalogEntry[]): ScopeGroup[] {
	const groups: ScopeGroup[] = [];
	const fullAccess = entries.filter((entry) => entry.name === 'libredev:all');
	if (fullAccess.length > 0) groups.push({ label: 'Full access', entries: fullAccess });
	const general = entries.filter((entry) => !entry.name.includes(':'));
	if (general.length > 0) groups.push({ label: 'General verbs', entries: general });
	const families = new Map<string, ScopeCatalogEntry[]>();
	for (const entry of entries) {
		if (!entry.name.includes(':') || entry.name === 'libredev:all') continue;
		const prefix = entry.name.slice(0, entry.name.indexOf(':'));
		const rows = families.get(prefix);
		if (rows) rows.push(entry);
		else families.set(prefix, [entry]);
	}
	for (const label of [...families.keys()].sort()) {
		groups.push({ label, entries: families.get(label) as ScopeCatalogEntry[] });
	}
	return groups;
}

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Splits a free-form allow-list textarea (comma or newline separated ids)
 * into deduplicated valid ids and the rejected entries, so forms can refuse
 * a partial narrowing instead of silently dropping ids.
 */
export function parseAllowedResources(input: string): { ids: string[]; invalid: string[] } {
	const ids: string[] = [];
	const invalid: string[] = [];
	for (const part of input.split(/[\s,]+/)) {
		const entry = part.trim();
		if (!entry) continue;
		if (UUID_PATTERN.test(entry)) {
			if (!ids.includes(entry)) ids.push(entry);
		} else {
			invalid.push(entry);
		}
	}
	return { ids, invalid };
}
