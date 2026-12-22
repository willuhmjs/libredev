/**
 * Directory (groups + quota) API against the delivered modules
 * `crates/libredev-server/src/users/{orgs_handlers.rs,groups_handlers.rs}` and
 * `crates/libredev-server/src/quotas/mod.rs`, mounted at:
 *
 *   GET /organizations/{organization}/groups   ({ groups: Group[] }, uncursored)
 *   GET /organizations/{organization}/quotas   (QuotaPolicy[], plain array)
 *   PUT /organizations/{organization}/quotas   (UpdateQuotaPolicy -> QuotaPolicy)
 *   GET /users/{user}/quota?organization_id=   (QuotaPolicy)
 *   GET /users/{user}/workspace-quota?organization_id=  (WorkspaceQuota[])
 *
 * Wire-contract notes (C04 unit contract): every quota value on these routes
 * is uptime milliseconds (`allowance_ms`, `consumed_ms`,
 * `quota_allowance_ms`); there are no credit-flavored fields. Quota policies
 * have no client-visible id; a policy is addressed by
 * `(owner_id, organization_id)`. The group list envelope is `{ groups }`, not
 * a `Page`, and the delivered group row carries `members_count` and
 * `quota_allowance_ms` with no embedded member array.
 */

import { api } from './client';
import type { Group, QuotaPolicy, UpdateQuotaPolicy, WorkspaceQuota } from './types.gen';

/** `GET /organizations/{organization}/groups`: the `{ groups }` envelope. */
export async function listOrganizationGroups(organizationId: string): Promise<Group[]> {
	const body = await api<{ groups: Group[] }>(
		`/organizations/${encodeURIComponent(organizationId)}/groups`
	);
	return body.groups;
}

/** `GET /organizations/{organization}/quotas`: every explicit policy, plain array. */
export function listQuotaPolicies(organizationId: string): Promise<QuotaPolicy[]> {
	return api<QuotaPolicy[]>(`/organizations/${encodeURIComponent(organizationId)}/quotas`);
}

/**
 * `PUT /organizations/{organization}/quotas`: upsert one owner's explicit
 * allowance in milliseconds (the body names `owner_id`). Lowering an
 * allowance never stops running workspaces.
 */
export function putQuotaPolicy(
	organizationId: string,
	request: UpdateQuotaPolicy
): Promise<QuotaPolicy> {
	return api<QuotaPolicy>(`/organizations/${encodeURIComponent(organizationId)}/quotas`, {
		method: 'PUT',
		body: request,
	});
}

/**
 * `GET /users/{user}/quota?organization_id=`: the effective budget and
 * consumption for one user in one organization. The organization query is
 * required server-side.
 */
export function getUserQuota(userId: string, organizationId: string): Promise<QuotaPolicy> {
	const qs = `?organization_id=${encodeURIComponent(organizationId)}`;
	return api<QuotaPolicy>(`/users/${encodeURIComponent(userId)}/quota${qs}`);
}

/** `GET /users/{user}/workspace-quota?organization_id=`: per-workspace uptime ledger. */
export function getUserWorkspaceQuota(
	userId: string,
	organizationId: string
): Promise<WorkspaceQuota[]> {
	const qs = `?organization_id=${encodeURIComponent(organizationId)}`;
	return api<WorkspaceQuota[]>(`/users/${encodeURIComponent(userId)}/workspace-quota${qs}`);
}
