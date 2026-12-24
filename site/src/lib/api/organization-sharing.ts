/**
 * Organization workspace-sharing policy API against the server's
 * `sharing_policy` module (`crates/libredev-server/src/sharing_policy/`),
 * mounted at:
 *
 *   GET   /organizations/{organization}/settings/workspace-sharing
 *   PATCH /organizations/{organization}/settings/workspace-sharing
 *
 * The policy decides whose workspaces in the organization may carry sharing
 * ACLs. `none` forbids workspace sharing entirely, `everyone` allows every
 * workspace owner to share (the product default), and `service_accounts`
 * restricts sharing to workspaces owned by machine principals.
 *
 * Switching to a stricter mode is an EMERGENCY REVOCATION: the server
 * strips the ACLs the new mode no longer permits in the same transaction
 * that persists the mode, so previously shared principals lose access on
 * the spot. The UI therefore confirms revoking changes before sending them.
 *
 * `{organization}` resolves by UUID or name server-side. Types are
 * hand-maintained mirrors of the Rust DTOs; `types.gen.ts` is generated and
 * stays untouched.
 */

import { api } from './client';

/** The three persisted modes (the wire and column vocabulary). */
export type ShareableWorkspaceOwners = 'none' | 'everyone' | 'service_accounts';

/** `GET .../settings/workspace-sharing` response (`WorkspaceSharingSettings`). */
export interface WorkspaceSharingSettings {
	/** Derived convenience flag: true exactly when the mode is `none`. */
	sharing_disabled: boolean;
	shareable_workspace_owners: ShareableWorkspaceOwners;
}

/**
 * `PATCH .../settings/workspace-sharing` request. The mode wins when both
 * fields are sent; the deprecated boolean applies only when the mode is
 * absent (server-side compatibility rule).
 */
export interface UpdateWorkspaceSharingSettingsRequest {
	shareable_workspace_owners?: ShareableWorkspaceOwners;
	/** @deprecated prefer `shareable_workspace_owners`. */
	sharing_disabled?: boolean;
}

function settingsPath(organization: string): string {
	return `/organizations/${encodeURIComponent(organization)}/settings/workspace-sharing`;
}

/** Whether PATCHing `mode` away from the current mode strips existing shares. */
export function changeRevokesShares(
	current: ShareableWorkspaceOwners,
	mode: ShareableWorkspaceOwners
): boolean {
	// `everyone` revokes nothing; any stricter target revokes, and moving
	// from `service_accounts` to `none` additionally strips SA workspaces.
	if (mode === 'everyone') return false;
	return current !== mode;
}

/** `GET .../settings/workspace-sharing`: the organization's current policy. */
export function getWorkspaceSharingSettings(
	organization: string
): Promise<WorkspaceSharingSettings> {
	return api<WorkspaceSharingSettings>(settingsPath(organization));
}

/**
 * `PATCH .../settings/workspace-sharing`. A successful response is the new
 * settings; a stricter mode has already revoked the now-invalid workspace
 * shares by the time this resolves.
 */
export function updateWorkspaceSharingSettings(
	organization: string,
	request: UpdateWorkspaceSharingSettingsRequest
): Promise<WorkspaceSharingSettings> {
	return api<WorkspaceSharingSettings>(settingsPath(organization), {
		method: 'PATCH',
		body: request,
	});
}
