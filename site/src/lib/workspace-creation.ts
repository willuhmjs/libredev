/** UI authorization for the template-version control on workspace creation. */
import type { TemplateVersionExternalAuth } from '$lib/api/external-auth';
import type { UserRef } from '$lib/api/types.gen';

export const WORKSPACE_EXTERNAL_AUTH_POLL_INTERVAL_MS = 2_000;
export const WORKSPACE_EXTERNAL_AUTH_MAX_POLLS = 5;

export interface WorkspaceExternalAuthPollState {
	attempt: number;
	active: boolean;
}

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

/** Credential-shaped destination values never belong in an OAuth return URL. */
export function isCredentialParameterName(name: string): boolean {
	const normalized = name.toLowerCase().replace(/[^a-z0-9]/g, '');
	return (
		/(?:password|passwd|secret|token|apikey|accesskey|credential|authorization)/.test(
			normalized
		) ||
		normalized === 'auth' ||
		normalized.endsWith('auth')
	);
}

/**
 * Local readiness/reset identity for the shared requirements panel. The
 * owner is deliberately not part of the server query key: the endpoint always
 * answers for the session user and must never become a target-owner oracle.
 */
export function workspaceExternalAuthContext(
	versionId: string,
	ownerUsername: string,
	delegating: boolean
): string {
	return versionId ? JSON.stringify([versionId, ownerUsername.trim(), delegating]) : '';
}

/**
 * A resolved self-service row is ready only when every required provider is
 * both configured and authenticated. Optional rows never block creation.
 * Delegated creation cannot borrow the caller's `authenticated` bit: the
 * target owner's links are intentionally unresolved by this self-only read.
 */
export function workspaceExternalAuthReady(
	requirements: readonly TemplateVersionExternalAuth[] | null | undefined,
	delegating = false
): boolean {
	if (!requirements) return false;
	return requirements.every(
		(requirement) =>
			requirement.optional ||
			(!delegating && requirement.configured && requirement.authenticated)
	);
}

/** Advance the bounded status refresh after each resolved, unready response. */
export function advanceWorkspaceExternalAuthPoll(
	state: Readonly<WorkspaceExternalAuthPollState>,
	ready: boolean,
	delegating: boolean
): WorkspaceExternalAuthPollState {
	if (ready || delegating || state.attempt >= WORKSPACE_EXTERNAL_AUTH_MAX_POLLS) {
		return { attempt: state.attempt, active: false };
	}
	const attempt = state.attempt + 1;
	return { attempt, active: attempt < WORKSPACE_EXTERNAL_AUTH_MAX_POLLS };
}

/**
 * Build a same-origin, form-local OAuth return target. Callback markers and
 * credential-shaped values are removed; organization/template identity and
 * safe destination parameters survive. Automatic mode still requires its
 * separate confirmation after the callback.
 */
export function workspaceExternalAuthReturnPath(url: URL): string {
	const pathname = /^\/(?!\/)/.test(url.pathname) ? url.pathname : '/';
	const params = new URLSearchParams(url.search);
	for (const key of new Set(params.keys())) {
		if (
			key === 'provider' ||
			key === 'external_auth' ||
			key === 'code' ||
			key === 'state' ||
			isCredentialParameterName(key)
		) {
			params.delete(key);
		}
	}
	const search = params.toString();
	return `${pathname}${search ? `?${search}` : ''}`;
}
