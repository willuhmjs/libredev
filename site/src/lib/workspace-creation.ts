/** UI authorization for the template-version control on workspace creation. */
import type { UserRef } from '$lib/api/types.gen';

/** Fail closed while the permission check is loading or unavailable. */
export function canPickTemplateVersion(allowed: boolean | undefined): boolean {
	return allowed === true;
}

/**
 * Resolve the version submitted by a creation form. Template managers keep
 * their explicit selection; everyone else is pinned to the active version.
 */
export function workspaceVersionForSubmit(
	requestedVersionId: string,
	activeVersionId: string | null | undefined,
	canManageTemplate: boolean
): string {
	return canManageTemplate ? requestedVersionId : (activeVersionId ?? '');
}

/**
 * Resolve the owner selection submitted by a creation form. An empty
 * selection — or one naming the caller themselves — returns `null`, meaning
 * "self-service": submit through `POST /workspaces`. Any other value is the
 * target owner's username and must go through
 * `POST /users/{user}/workspaces`, so the owner never travels as a body
 * field. The server re-derives the owner from the path and keeps the caller
 * as the build initiator and audit actor.
 */
export function ownerForSubmit(
	selectedOwner: string,
	meUsername: string | null | undefined
): string | null {
	const trimmed = selectedOwner.trim();
	if (!trimmed) return null;
	if (meUsername && trimmed === meUsername) return null;
	return trimmed;
}

/**
 * Owner-picker rows: the available-owners listing minus the caller (the
 * picker carries a dedicated "yourself" entry, so listing the caller twice
 * would let a form submit them as a "delegated" target).
 */
export function ownerPickerEntries(
	owners: readonly UserRef[],
	meUsername: string | null | undefined
): UserRef[] {
	if (!meUsername) return [...owners];
	return owners.filter((owner) => owner.username !== meUsername);
}
