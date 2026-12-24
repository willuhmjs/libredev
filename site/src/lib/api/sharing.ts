/**
 * Sharing (row-level ACL) API for the workspace and template permission
 * pages, against the server's `workspaces/sharing.rs` and
 * `templates/sharing.rs`:
 *
 *   GET    /workspaces/{id}/permissions      (PermissionsView)
 *   PUT    /workspaces/{id}/permissions      (PermissionMutation -> PermissionsView)
 *   DELETE /workspaces/{id}/permissions      (PermissionMutation -> PermissionsView)
 *   GET    /templates/{id}/permissions       (same shapes)
 *   PUT    /templates/{id}/permissions
 *   DELETE /templates/{id}/permissions
 *   GET    /templates/{id}/permissions/principals (EligiblePrincipalsPage)
 *
 * PUT replaces one principal's full action set; DELETE removes the listed
 * actions, or the whole principal entry when `actions` is omitted. The
 * server answers every mutation with the fresh view, so callers can set
 * query data straight from the response. `share` itself is never
 * grantable here, and the UI never offers actions outside
 * `available_actions`.
 *
 * The principals route is the template lane's scoped picker: gated by
 * template update authority (403 for a readable-but-ungranted template,
 * 404 for an invisible one), constrained to active members and live groups
 * of the template's organization, and restricted to an id/handle/display
 * projection — it is not the general user directory and needs no
 * site-wide user read.
 */

import { api } from './client';

/** Which jsonb column a grant lives in. */
export type PrincipalType = 'user' | 'group';

/** One principal's grant row, with names resolved server-side. */
export interface PermissionGrant {
	principal_type: PrincipalType;
	principal_id: string;
	/** Username or group name; `deleted-<id-prefix>` for missing rows. */
	principal_name: string;
	/** Full name / display name; empty when the row is gone. */
	principal_display_name: string;
	/** Stored action spellings; may include a legacy `*`/`owner` alias. */
	actions: string[];
}

/** Response body of all six sharing routes. */
export interface PermissionsView {
	grants: PermissionGrant[];
	/** Whether the caller may PUT/DELETE right now. */
	can_manage: boolean;
	/** Grantable action spellings for this resource type. */
	available_actions: string[];
}

/** Request body of the PUT/DELETE routes. */
export interface PermissionMutation {
	principal_type: PrincipalType;
	principal_id: string;
	/** Full replacement set (PUT); omit on DELETE to drop the entry. */
	actions?: string[];
}

function permissionsPath(kind: 'workspace' | 'template', id: string): string {
	const resource = kind === 'workspace' ? 'workspaces' : 'templates';
	return `/${resource}/${encodeURIComponent(id)}/permissions`;
}

export function getWorkspacePermissions(
	id: string,
	fetch?: typeof globalThis.fetch
): Promise<PermissionsView> {
	return api<PermissionsView>(permissionsPath('workspace', id), { method: 'GET', fetch });
}

export function putWorkspacePermission(
	id: string,
	body: PermissionMutation,
	fetch?: typeof globalThis.fetch
): Promise<PermissionsView> {
	return api<PermissionsView>(permissionsPath('workspace', id), { method: 'PUT', body, fetch });
}

export function deleteWorkspacePermission(
	id: string,
	body: PermissionMutation,
	fetch?: typeof globalThis.fetch
): Promise<PermissionsView> {
	return api<PermissionsView>(permissionsPath('workspace', id), { method: 'DELETE', body, fetch });
}

export function getTemplatePermissions(
	id: string,
	fetch?: typeof globalThis.fetch
): Promise<PermissionsView> {
	return api<PermissionsView>(permissionsPath('template', id), { method: 'GET', fetch });
}

export function putTemplatePermission(
	id: string,
	body: PermissionMutation,
	fetch?: typeof globalThis.fetch
): Promise<PermissionsView> {
	return api<PermissionsView>(permissionsPath('template', id), { method: 'PUT', body, fetch });
}

export function deleteTemplatePermission(
	id: string,
	body: PermissionMutation,
	fetch?: typeof globalThis.fetch
): Promise<PermissionsView> {
	return api<PermissionsView>(permissionsPath('template', id), { method: 'DELETE', body, fetch });
}

/**
 * One row of the template picker's restricted projection: id, handle, and
 * display name only — never email, activity, roles, or memberships. The
 * field names mirror `PermissionGrant`, so a selection feeds straight into
 * a `PermissionMutation`.
 */
export interface EligiblePrincipal {
	principal_type: PrincipalType;
	principal_id: string;
	/** Username or group name. */
	name: string;
	/** Full name or group display name; may be empty. */
	display_name: string;
}

/** Bounded keyset page of eligible principals. */
export interface EligiblePrincipalsPage {
	items: EligiblePrincipal[];
	/** Opaque cursor for the next page; `null` on the last page. */
	next_cursor: string | null;
}

/** Query knobs for the principals route; all optional (server defaults). */
export interface EligiblePrincipalsParams {
	/** `'user'` (default) or `'group'`. */
	kind?: PrincipalType;
	/** Substring search, server-capped; never matches email. */
	q?: string;
	/** Page size, server-clamped to 1..=50. */
	limit?: number;
	/** Cursor from a previous `next_cursor`. */
	after?: string;
}

/**
 * `GET /templates/{id}/permissions/principals` — who the caller may grant
 * template access to. Requires template update authority plus the
 * `template:manage` token scope; a 403 means readable-but-ungranted, a 404
 * an invisible template.
 */
export function listTemplateEligiblePrincipals(
	id: string,
	params: EligiblePrincipalsParams = {},
	fetch?: typeof globalThis.fetch
): Promise<EligiblePrincipalsPage> {
	const search = new URLSearchParams();
	if (params.kind) search.set('kind', params.kind);
	const q = params.q?.trim();
	if (q) search.set('q', q);
	if (params.limit !== undefined) search.set('limit', String(params.limit));
	if (params.after) search.set('after', params.after);
	const suffix = search.size > 0 ? `?${search.toString()}` : '';
	return api<EligiblePrincipalsPage>(
		`${permissionsPath('template', id)}/principals${suffix}`,
		{ method: 'GET', fetch }
	);
}

/** Human labels for the action vocabulary, keyed by server spelling. */
export const ACTION_LABELS: Record<string, string> = {
	read: 'View',
	connect: 'Connect',
	start: 'Start',
	stop: 'Stop',
	update: 'Edit',
	delete: 'Delete',
};

/** Label for an action spelling, falling back to the raw spelling. */
export function actionLabel(action: string): string {
	return ACTION_LABELS[action] ?? action;
}

/** Whether a stored action list (possibly an all-actions alias) covers `action`. */
export function grantCovers(actions: string[], action: string): boolean {
	return actions.includes('*') || actions.includes('owner') || actions.includes(action);
}

/** Whether a stored list is one of the all-actions aliases. */
export function isAllActions(actions: string[]): boolean {
	return actions.includes('*') || actions.includes('owner');
}
