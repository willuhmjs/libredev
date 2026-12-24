/**
 * OAuth2 application management: the per-organization client CRUD
 * (`/oauth2/clients*`) and the caller-scoped authorized-application
 * grants surface (`/oauth2/grants*`). The provider settings switches live
 * in `./oauth2`; this module covers the applications themselves.
 *
 * Server contract notes:
 * - Client reads use the `organization_id` query parameter and remain visible
 *   to organization members and site owners. Create, update, delete, and secret
 *   rotation require scope `oauth2_app:manage` plus an RBAC `Allow` on the
 *   organization's `oauth2_app` resource (an organization administrative grant
 *   or the site-owner wildcard).
 * - The plaintext client secret rides ONLY on the create and rotate
 *   responses; list/get/patch carry `has_secret` instead.
 * - Secret issuance is ADDITIVE: rotation MINTS a replacement credential
 *   while every existing unexpired secret keeps verifying (grace window).
 *   The inventory (`listOAuth2ClientSecrets`) shows each credential's
 *   masked display form and last-used timestamp; retiring one credential
 *   (`retireOAuth2ClientSecret`) revokes exactly the grants issued
 *   through it, leaving the client's other credentials and their tokens
 *   alive. Nothing is ever auto-retired by rotating.
 * - Grant revocation is always subject-scoped: the caller removes their
 *   own grants. Per-app removal names the `client_id`; the all-apps purge
 *   is its own explicit route.
 */

import { api } from './client';

export interface OAuth2ClientApp {
	client_id: string;
	organization_id: string;
	name: string;
	icon: string;
	client_type: 'confidential' | 'public';
	redirect_uris: string[];
	grant_types: string[];
	scopes: string[];
	/** True when the client carries a secret (the secret itself is never returned here). */
	has_secret: boolean;
	created_by: string;
	created_at: string;
	updated_at: string;
}

/** Create response: the client plus the one-time plaintext secret. */
export interface OAuth2ClientCreated extends OAuth2ClientApp {
	client_secret?: string;
	/** Inventory row id of the minted secret — the retirement handle. */
	client_secret_id?: string;
}

/**
 * One credential in a client's inventory
 * (`GET /oauth2/clients/{client_id}/secrets`). Metadata only:
 * `display_secret` is the stored masked form, never a usable secret, and
 * no hash ever appears. `last_used_at` advances when THIS credential
 * authenticates the client, so it answers "is this secret still in use?"
 * before retirement. Rows come newest first; expired secrets are hidden.
 */
export interface OAuth2ClientSecretMetadata {
	id: string;
	display_secret: string;
	created_at: string;
	last_used_at: string | null;
	expires_at: string | null;
}

export interface OAuth2ClientCreateInput {
	name: string;
	icon?: string;
	client_type?: 'confidential' | 'public';
	redirect_uris: string[];
	grant_types?: string[];
	scopes?: string[];
}

export interface OAuth2ClientUpdateInput {
	name: string;
	icon: string;
	redirect_uris: string[];
	grant_types: string[];
	scopes: string[];
}

/** One application the caller (or, for owners, a queried subject) authorized. */
export interface OAuth2Grant {
	client_id: string;
	organization_id: string;
	name: string;
	icon: string;
	client_type: 'confidential' | 'public';
	scopes: string[];
	granted_at: string;
	last_used_at: string | null;
	access_expires_at: string;
	refresh_expires_at: string | null;
	active_grants: number;
	pending_codes: number;
}

/** What a revocation removed: live grant rows and consumed codes. */
export interface OAuth2RevokedSummary {
	revoked: number;
	codes: number;
}

/**
 * Join query parameters onto a path: the first parameter opens the query
 * with `?`, subsequent ones append with `&`, and a base path that ALREADY
 * carries a query is extended with `&` (never a second `?`). `undefined`
 * and empty values are dropped. Names and values are percent-encoded.
 *
 * Regression guard: the original client builder emitted `&parameter` with
 * no preceding `?` for suffixed paths (`/oauth2/clients/{id}&org=…`), which
 * the server parsed as a path-less query and answered as a missing
 * organization. First-versus-subsequent joining lives here, once.
 */
export function withQuery(path: string, params: Array<[string, string | undefined]>): string {
	const pairs = params
		.filter((entry): entry is [string, string] => entry[1] !== undefined && entry[1] !== '')
		.map(([name, value]) => `${encodeURIComponent(name)}=${encodeURIComponent(value)}`);
	if (pairs.length === 0) return path;
	const joiner = path.includes('?') ? '&' : '?';
	return `${path}${joiner}${pairs.join('&')}`;
}

function clientsPath(organizationId: string, suffix = ''): string {
	return withQuery(`/oauth2/clients${suffix}`, [['organization_id', organizationId]]);
}

/** `GET /oauth2/clients?organization_id=`: the `{ clients }` envelope. */
export function listOAuth2Clients(organizationId: string): Promise<OAuth2ClientApp[]> {
	return api<{ clients: OAuth2ClientApp[] }>(clientsPath(organizationId)).then(
		(body) => body.clients
	);
}

/** `POST /oauth2/clients?organization_id=`: creates and returns the secret once. */
export function createOAuth2Client(
	organizationId: string,
	input: OAuth2ClientCreateInput
): Promise<OAuth2ClientCreated> {
	return api<OAuth2ClientCreated>(clientsPath(organizationId), { method: 'POST', body: input });
}

/** `PATCH /oauth2/clients/{client_id}?organization_id=`: replace the editable fields. */
export function updateOAuth2Client(
	organizationId: string,
	clientId: string,
	input: OAuth2ClientUpdateInput
): Promise<OAuth2ClientApp> {
	return api<OAuth2ClientApp>(clientsPath(organizationId, `/${encodeURIComponent(clientId)}`), {
		method: 'PATCH',
		body: input,
	});
}

/** `DELETE /oauth2/clients/{client_id}?organization_id=`: soft-deletes and revokes every grant it minted. */
export function deleteOAuth2Client(organizationId: string, clientId: string): Promise<void> {
	return api<void>(clientsPath(organizationId, `/${encodeURIComponent(clientId)}`), {
		method: 'DELETE',
	});
}

/**
 * `POST /oauth2/clients/{client_id}/secret?organization_id=`: MINTS a
 * replacement credential (additive — existing unexpired secrets keep
 * verifying) and returns the new plaintext, shown once, plus its
 * inventory id. Retire the predecessor explicitly afterwards.
 */
export function rotateOAuth2ClientSecret(
	organizationId: string,
	clientId: string
): Promise<{ client_secret: string; client_secret_id: string }> {
	return api<{ client_secret: string; client_secret_id: string }>(
		clientsPath(organizationId, `/${encodeURIComponent(clientId)}/secret`),
		{ method: 'POST' }
	);
}

/** `GET /oauth2/clients/{client_id}/secrets?organization_id=`: metadata-only inventory. */
export function listOAuth2ClientSecrets(
	organizationId: string,
	clientId: string
): Promise<OAuth2ClientSecretMetadata[]> {
	return api<{ secrets: OAuth2ClientSecretMetadata[] }>(
		clientsPath(organizationId, `/${encodeURIComponent(clientId)}/secrets`)
	).then((body) => body.secrets);
}

/**
 * `DELETE /oauth2/clients/{client_id}/secrets/{secret_id}?organization_id=`:
 * retire ONE credential. Grants issued through it (its `app_secret_id`
 * lineage, refresh successors included) are revoked with it; tokens
 * minted under the client's other credentials survive.
 */
export function retireOAuth2ClientSecret(
	organizationId: string,
	clientId: string,
	secretId: string
): Promise<void> {
	return api<void>(
		clientsPath(organizationId, `/${encodeURIComponent(clientId)}/secrets/${encodeURIComponent(secretId)}`),
		{ method: 'DELETE' }
	);
}

/**
 * `GET /oauth2/grants`: the caller's authorized applications. `userId`
 * queries another subject (`me`, a user id, or an exact username) and
 * requires the site-owner bit server-side.
 */
export function listOAuth2Grants(userId?: string): Promise<OAuth2Grant[]> {
	return api<{ grants: OAuth2Grant[] }>(withQuery('/oauth2/grants', [['user_id', userId]])).then(
		(body) => body.grants
	);
}

/** `DELETE /oauth2/grants/{client_id}`: revoke the caller's grants to ONE application. */
export function revokeOAuth2Grant(clientId: string): Promise<OAuth2RevokedSummary> {
	return api<OAuth2RevokedSummary>(`/oauth2/grants/${encodeURIComponent(clientId)}`, {
		method: 'DELETE',
	});
}

/** `DELETE /oauth2/grants`: the explicit all-apps purge for the caller. */
export function revokeAllOAuth2Grants(): Promise<OAuth2RevokedSummary> {
	return api<OAuth2RevokedSummary>('/oauth2/grants', { method: 'DELETE' });
}
