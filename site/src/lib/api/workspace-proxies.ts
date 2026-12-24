/**
 * Workspace-proxy administration API against the delivered server module
 * `crates/libredev-server/src/workspace_proxy/`, mounted at:
 *
 *   GET    /workspaceproxies            ({ proxies: WorkspaceProxy[] })
 *   POST   /workspaceproxies            (CreatedWorkspaceProxy: row + the
 *                                        one-time `ldv_px_` token)
 *   GET    /workspaceproxies/{id|name}  (WorkspaceProxy)
 *   PATCH  /workspaceproxies/{id|name}  (UpdatedWorkspaceProxy: row + the
 *                                        one-time token ONLY when the body
 *                                        asked `rotate_token: true`)
 *   DELETE /workspaceproxies/{id|name}  (the removed WorkspaceProxy)
 *
 * Wire-contract notes: the surface is site-scoped RBAC (`workspace_proxy`
 * resource); row-addressed denies answer 404, denied mutations on readable
 * rows and the collection read deny answer 403. The plaintext token is
 * present only in the create response and in a rotation PATCH; delete is
 * revocation (the credential dies with the row) and a rotation revokes the
 * old credential in the same server-side transaction that commits the new
 * one. PATCH is a reviewed diff: absent fields keep their stored values,
 * `name` and the registration facts are not editable, and an empty body is
 * a 400. Status is derived at read time from registration plus heartbeat
 * freshness (`offline`, `connected`, `unhealthy`, `deregistered`) — a lapsed
 * heartbeat drops the region from `/regions` without any write. The
 * `/workspaceproxies/me/*` registration plane authenticates with the proxy
 * credential itself and must never be called from the browser.
 */

import { api } from './client';

export type WorkspaceProxyStatus =
	'offline' | 'connected' | 'unhealthy' | 'deregistered' | 'unknown';

/** Browser-safe proxy row. Never carries the credential: not the secret,
 *  not the hash, not even the public id segment. */
export interface WorkspaceProxy {
	id: string;
	name: string;
	display_name: string;
	icon: string;
	region_id: number;
	wildcard_hostname: string;
	endpoint_host: string;
	wss_path: string;
	stun_port: number;
	heartbeat_ttl_seconds: number;
	version: string;
	status: WorkspaceProxyStatus;
	registered_at: string | null;
	last_heartbeat_at: string | null;
	deregistered_at: string | null;
	created_at: string;
}

export interface CreateWorkspaceProxyRequest {
	name: string;
	display_name?: string;
	icon?: string;
	wildcard_hostname?: string;
	region_id?: number;
	heartbeat_ttl_seconds?: number;
}

export interface CreatedWorkspaceProxy {
	proxy: WorkspaceProxy;
	/** Shown exactly once by the server; unrecoverable afterwards. */
	token: string;
}

/**
 * PATCH body: only present keys are sent, and a present key asserts a
 * change (absent means keep). `rotate_token` is the explicit rotation verb.
 * `name` and the registration facts are not editable and must not appear.
 */
export interface UpdateWorkspaceProxyRequest {
	display_name?: string;
	icon?: string;
	wildcard_hostname?: string;
	heartbeat_ttl_seconds?: number;
	region_id?: number;
	rotate_token?: boolean;
}

export interface UpdatedWorkspaceProxy {
	proxy: WorkspaceProxy;
	/** Present only when the PATCH asked for rotation; shown exactly once. */
	token?: string;
}

interface WorkspaceProxiesResponse {
	proxies: WorkspaceProxy[];
}

export function listWorkspaceProxies(
	fetchImpl?: typeof globalThis.fetch
): Promise<WorkspaceProxy[]> {
	return api<WorkspaceProxiesResponse>('/workspaceproxies', { fetch: fetchImpl }).then(
		(response) => response.proxies
	);
}

export function createWorkspaceProxy(
	body: CreateWorkspaceProxyRequest,
	fetchImpl?: typeof globalThis.fetch
): Promise<CreatedWorkspaceProxy> {
	return api<CreatedWorkspaceProxy>('/workspaceproxies', {
		method: 'POST',
		body,
		fetch: fetchImpl,
	});
}

export function deleteWorkspaceProxy(
	id: string,
	fetchImpl?: typeof globalThis.fetch
): Promise<WorkspaceProxy> {
	return api<WorkspaceProxy>(`/workspaceproxies/${encodeURIComponent(id)}`, {
		method: 'DELETE',
		fetch: fetchImpl,
	});
}

/**
 * Reviewed metadata update and/or explicit rotation
 * (`PATCH /workspaceproxies/{selector}`). Send only the fields the operator
 * changed; an empty body is a server-side 400. `token` rides the response
 * only when `rotate_token` was requested — and rotation means the presented
 * credential is already dead server-side, so callers must surface the new
 * token exactly once and never cache it.
 */
export function updateWorkspaceProxy(
	selector: string,
	body: UpdateWorkspaceProxyRequest,
	fetchImpl?: typeof globalThis.fetch
): Promise<UpdatedWorkspaceProxy> {
	return api<UpdatedWorkspaceProxy>(`/workspaceproxies/${encodeURIComponent(selector)}`, {
		method: 'PATCH',
		body,
		fetch: fetchImpl,
	});
}

/** Rotate the proxy's `ldv_px_` credential (`rotate_token: true` and
 *  nothing else); the old token dies at the same commit. */
export function rotateWorkspaceProxyToken(
	selector: string,
	fetchImpl?: typeof globalThis.fetch
): Promise<UpdatedWorkspaceProxy> {
	return updateWorkspaceProxy(selector, { rotate_token: true }, fetchImpl);
}
