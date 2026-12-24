import type { UpdateGroupRequest } from './api/directories';
import type { Group, User } from './api/types.gen';

export const GROUP_NAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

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
