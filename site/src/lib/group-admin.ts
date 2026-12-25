import type { UpdateGroupRequest } from './api/directories';
import type { Group, User } from './api/types.gen';

export const GROUP_NAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
export const GROUP_ORGANIZATION_PARAM = 'organization';

/** The fields needed to address a group without confusing it with another row. */
export interface GroupRouteIdentity {
	id: string;
	name: string;
	organization_id: string;
}

export type GroupNameResolution<T extends GroupRouteIdentity = Group> =
	| { status: 'found'; group: T }
	| { status: 'not-found' }
	| { status: 'ambiguous'; matches: T[] };

/**
 * Resolve a route segment only against canonical names in one organization.
 *
 * Display names are deliberately not consulted: they are human-friendly
 * search aliases and are not unique. A case-insensitive duplicate in the same
 * organization is an inconsistent scoped result, so fail closed rather than
 * letting list order choose a row.
 */
export function resolveGroupName<T extends GroupRouteIdentity>(
	items: readonly T[],
	name: string,
	organizationId: string
): GroupNameResolution<T> {
	const needle = name.trim().toLowerCase();
	const organization = organizationId.trim();
	if (!needle || !organization) return { status: 'not-found' };

	const matches = items.filter(
		(item) => item.organization_id === organization && item.name.toLowerCase() === needle
	);
	if (matches.length === 0) return { status: 'not-found' };
	if (matches.length > 1) return { status: 'ambiguous', matches };
	return { status: 'found', group: matches[0] };
}

/**
 * Return a mutation target only for the currently verified resolution.
 * `expected` prevents an async membership workflow from reusing a row after
 * the route or organization has changed.
 */
export function groupMutationTarget<T extends GroupRouteIdentity>(
	resolution: GroupNameResolution<T>,
	expected?: Pick<T, 'id' | 'organization_id'>
): T | null {
	if (resolution.status !== 'found') return null;
	if (
		expected &&
		(expected.id !== resolution.group.id ||
			expected.organization_id !== resolution.group.organization_id)
	) {
		return null;
	}
	return resolution.group;
}

/** Carry the resolving organization on a name-addressed group link. */
export function withGroupOrganization(href: string, organizationId: string): string {
	const organization = organizationId.trim();
	if (!organization) return href;

	const hashAt = href.indexOf('#');
	const hash = hashAt >= 0 ? href.slice(hashAt) : '';
	const withoutHash = hashAt >= 0 ? href.slice(0, hashAt) : href;
	const queryAt = withoutHash.indexOf('?');
	const path = queryAt >= 0 ? withoutHash.slice(0, queryAt) : withoutHash;
	const params = new URLSearchParams(queryAt >= 0 ? withoutHash.slice(queryAt + 1) : '');
	// set, rather than append, keeps organization switching from leaving a
	// stale deep-link override alongside the new selection.
	params.set(GROUP_ORGANIZATION_PARAM, organization);
	return `${path}?${params.toString()}${hash}`;
}

export interface GroupIdentityInput {
	name: string;
	displayName: string;
	avatarUrl: string;
}

/**
 * Build a partial identity patch. Empty optional fields are meaningful: they
 * clear the display name or icon, while unchanged fields are omitted.
 */
export function groupIdentityPatch(
	group: Pick<Group, 'name' | 'display_name' | 'avatar_url'>,
	input: GroupIdentityInput
): UpdateGroupRequest {
	const request: UpdateGroupRequest = {};
	const name = input.name.trim();
	const displayName = input.displayName.trim();
	const avatarUrl = input.avatarUrl.trim();
	if (name !== group.name) request.name = name;
	if (displayName !== group.display_name) request.display_name = displayName;
	if (avatarUrl !== group.avatar_url) request.avatar_url = avatarUrl;
	return request;
}

export interface QuotaAllowanceParseResult {
	/** `null` means the allowance is explicitly unconfigured. */
	value: number | null;
	error: string | null;
}

/** Parse the credit/day input without confusing blank, zero, or invalid input. */
export function parseQuotaAllowance(value: string): QuotaAllowanceParseResult {
	if (!value.trim()) return { value: null, error: null };
	const credits = Number(value);
	if (!Number.isSafeInteger(credits) || credits < 0) {
		return {
			value: null,
			error: 'Enter zero or a positive whole number of credits/day.',
		};
	}
	return { value: credits, error: null };
}

/** Build a quota patch, preserving omission, explicit null, and zero semantics. */
export function quotaAllowancePatch(
	group: Pick<Group, 'quota_allowance_credits'>,
	value: string
): UpdateGroupRequest {
	const parsed = parseQuotaAllowance(value);
	if (parsed.error || parsed.value === group.quota_allowance_credits) return {};
	return { quota_allowance_credits: parsed.value };
}

/** Add one id while retaining the complete existing membership. */
export function addGroupMemberId(current: readonly string[], userId: string): string[] {
	if (!userId || current.includes(userId)) return [...current];
	return [...current, userId];
}

/** Remove one id while retaining every other member. */
export function removeGroupMemberId(current: readonly string[], userId: string): string[] {
	return current.filter((id) => id !== userId);
}

/** Normalize a complete replacement set and prevent duplicate membership rows. */
export function replaceGroupMemberIds(ids: readonly string[]): string[] {
	return [...new Set(ids)];
}

/** Prevent the administration form from adding a user from another organization. */
export function userBelongsToOrganization(
	user: Pick<User, 'organization_ids'>,
	organizationId: string
): boolean {
	return user.organization_ids.includes(organizationId);
}
