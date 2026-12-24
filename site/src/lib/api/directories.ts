/**
 * Directory (groups + quota) API against the delivered modules
 * `crates/libredev-server/src/users/{orgs_handlers.rs,groups_handlers.rs}` and
 * `crates/libredev-server/src/quotas/mod.rs`, mounted at:
 *
 *   GET /organizations                       ({ organizations: Organization[] })
 *   GET /organizations/{organization}/groups   ({ groups: Group[] }, uncursored)
 *   POST /organizations/{organization}/groups  (CreateGroupRequest -> Group)
 *   GET /groups/{group}                       (Group)
 *   PATCH /groups/{group}                     (UpdateGroupRequest -> Group)
 *   DELETE /groups/{group}                    ({ id, deleted })
 *   GET /groups/{group}/members               ({ users: User[] })
 *   PUT /groups/{group}/members               (GroupMembersRequest -> { users: User[] })
 *   GET /organizations/{organization}/quotas   (QuotaPolicy[], plain array)
 *   PUT /organizations/{organization}/quotas   (UpdateQuotaPolicy -> QuotaPolicy)
 *   GET /users/{user}/quota?organization_id=   (QuotaPolicy)
 *   GET /users/{user}/workspace-quota?organization_id=  (WorkspaceQuota[])
 *
 * Wire-contract notes (quota schema v2): `allowance_credits`,
 * `consumed_credits`, and `quota_allowance_credits` are generic whole
 * credits/day. Deprecated `*_ms` fields remain uptime milliseconds and are
 * never converted. Group credit allowances sum unless an explicit per-user
 * credit override exists. Policies are addressed by `(owner_id,
 * organization_id)`. The group list envelope is `{ groups }`, not a `Page`.
 */

import { api } from './client';
import type {
	CreateGroupRequest,
	Group,
	GroupMembersRequest,
	Organization,
	QuotaPolicy,
	UpdateQuotaPolicy,
	User,
	WorkspaceQuota,
} from './types.gen';

/**
 * `PATCH /groups/{group}` body. This mirrors the delivered Rust DTO because
 * the generated catalog currently exposes only the create request. An omitted
 * credit field preserves the value; an explicit `null` clears it; zero is an
 * explicit zero-credit allowance. Legacy milliseconds are deliberately not
 * included in the administration UI patch.
 */
export interface UpdateGroupRequest {
	name?: string;
	display_name?: string;
	avatar_url?: string;
	quota_allowance_credits?: number | null;
}

export interface DeleteGroupResult {
	id: string;
	deleted: boolean;
}

/** `GET /organizations`: organizations the caller may read. */
export async function listOrganizations(): Promise<Organization[]> {
	const body = await api<{ organizations: Organization[] }>('/organizations');
	return body.organizations;
}

/** `POST /organizations/{organization}/groups`: create a user-managed group. */
export function createOrganizationGroup(
	organizationId: string,
	request: CreateGroupRequest
): Promise<Group> {
	return api<Group>(`/organizations/${encodeURIComponent(organizationId)}/groups`, {
		method: 'POST',
		body: request,
	});
}

/** `GET /organizations/{organization}/groups`: the `{ groups }` envelope. */
export async function listOrganizationGroups(organizationId: string): Promise<Group[]> {
	const body = await api<{ groups: Group[] }>(
		`/organizations/${encodeURIComponent(organizationId)}/groups`
	);
	return body.groups;
}

/** `GET /groups/{group}`: one readable group. */
export function getGroup(groupId: string): Promise<Group> {
	return api<Group>(`/groups/${encodeURIComponent(groupId)}`);
}

/** `PATCH /groups/{group}`: replace only the fields present in `request`. */
export function updateGroup(groupId: string, request: UpdateGroupRequest): Promise<Group> {
	return api<Group>(`/groups/${encodeURIComponent(groupId)}`, {
		method: 'PATCH',
		body: request,
	});
}

/** `DELETE /groups/{group}`: soft-delete the group and remove its memberships. */
export function deleteGroup(groupId: string): Promise<DeleteGroupResult> {
	return api<DeleteGroupResult>(`/groups/${encodeURIComponent(groupId)}`, { method: 'DELETE' });
}

/** `GET /groups/{group}/members`: full user payloads for the live member set. */
export async function listGroupMembers(groupId: string): Promise<User[]> {
	const body = await api<{ users: User[] }>(`/groups/${encodeURIComponent(groupId)}/members`);
	return body.users;
}

/**
 * `PUT /groups/{group}/members`: replace the complete member set. Add and
 * remove workflows must send the resulting full list, not a delta.
 */
export async function replaceGroupMembers(
	groupId: string,
	request: GroupMembersRequest
): Promise<User[]> {
	const body = await api<{ users: User[] }>(`/groups/${encodeURIComponent(groupId)}/members`, {
		method: 'PUT',
		body: request,
	});
	return body.users;
}

/** `GET /organizations/{organization}/quotas`: every explicit policy, plain array. */
export function listQuotaPolicies(organizationId: string): Promise<QuotaPolicy[]> {
	return api<QuotaPolicy[]>(`/organizations/${encodeURIComponent(organizationId)}/quotas`);
}

/**
 * `PUT /organizations/{organization}/quotas`: upsert one owner's explicit
 * allowance in exactly one unit family (the body names `owner_id`). Credit
 * allowances are generic credits/day. Lowering an allowance never stops
 * running workspaces.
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

/** `GET /users/{user}/workspace-quota?organization_id=`: latest-build credit ledger. */
export function getUserWorkspaceQuota(
	userId: string,
	organizationId: string
): Promise<WorkspaceQuota[]> {
	const qs = `?organization_id=${encodeURIComponent(organizationId)}`;
	return api<WorkspaceQuota[]>(`/users/${encodeURIComponent(userId)}/workspace-quota${qs}`);
}
