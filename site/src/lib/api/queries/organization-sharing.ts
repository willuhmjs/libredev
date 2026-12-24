/**
 * Query/mutation factories for the organization workspace-sharing policy.
 * Keys nest under the shared `['organizations']` root like the organization
 * CRUD factories do, and embed the organization id so switching
 * organizations can never serve another organization's policy.
 *
 * Lives in its own module (rather than `./organizations.ts`) so the
 * sharing-policy lane can evolve the surface without touching the
 * organization CRUD files; the invalidation contract below keeps both
 * halves fresh together.
 */

import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import { ApiError } from '../client';
import {
	getWorkspaceSharingSettings,
	updateWorkspaceSharingSettings,
	type UpdateWorkspaceSharingSettingsRequest,
	type WorkspaceSharingSettings,
} from '../organization-sharing';

export const organizationSharingKeys = {
	all: ['organizations', 'sharing'] as const,
	settings: (organizationId: string) =>
		['organizations', 'sharing', 'settings', organizationId] as const,
};

/** `GET .../settings/workspace-sharing` for the selected organization. */
export const workspaceSharingSettingsQueryOptions = (organizationId: string | undefined) =>
	queryOptions({
		queryKey: organizationSharingKeys.settings(organizationId ?? ''),
		queryFn: () => getWorkspaceSharingSettings(organizationId ?? ''),
		enabled: Boolean(organizationId),
		retry: 0,
	});

export interface UpdateWorkspaceSharingInput {
	organizationId: string;
	request: UpdateWorkspaceSharingSettingsRequest;
}

/**
 * Set the organization's mode. A stricter mode has already revoked the
 * now-invalid workspace shares when this resolves, so callers invalidate
 * the workspace sharing views (the selected organization's permission
 * panels) alongside the settings key.
 */
export const updateWorkspaceSharingMutationOptions = (): CreateMutationOptions<
	WorkspaceSharingSettings,
	ApiError,
	UpdateWorkspaceSharingInput
> => ({
	mutationKey: ['organizations', 'sharing', 'update'] as const,
	mutationFn: ({ organizationId, request }) =>
		updateWorkspaceSharingSettings(organizationId, request),
});
