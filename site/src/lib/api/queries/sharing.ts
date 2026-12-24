/**
 * Query/mutation factories for the sharing surfaces
 * (`$lib/api/sharing`). Both resource lanes (workspace, template) share
 * the wire shapes; the resource kind selects the route pair. Mutations
 * answer with the fresh `PermissionsView`, so `onSuccess` seeds the
 * cache and additionally invalidates the key to settle names/flags.
 */

import { queryOptions, type CreateMutationOptions, type QueryClient } from '@tanstack/svelte-query';
import {
	deleteTemplatePermission,
	deleteWorkspacePermission,
	getTemplatePermissions,
	getWorkspacePermissions,
	listTemplateEligiblePrincipals,
	putTemplatePermission,
	putWorkspacePermission,
	type PermissionMutation,
	type PermissionsView,
	type PrincipalType,
} from '../sharing';

/** Which sharing lane a factory targets. */
export type SharingResource = 'workspace' | 'template';

export const sharingKeys = {
	all: ['sharing'] as const,
	permissions: (resource: SharingResource, id: string) =>
		[...sharingKeys.all, resource, 'permissions', id] as const,
};

/**
 * Template-ACL eligible-principal cache keys. The picker is template-lane
 * only (the workspace lane keeps the general directory reads), and the key
 * carries kind + search so each tab/query settles independently.
 */
export const eligiblePrincipalKeys = {
	all: [...sharingKeys.all, 'principals'] as const,
	list: (templateId: string, kind: PrincipalType, q: string) =>
		[...eligiblePrincipalKeys.all, templateId, kind, q] as const,
};

/** `GET /{workspaces|templates}/{id}/permissions`. */
export const permissionsQueryOptions = (resource: SharingResource, id: string | undefined) =>
	queryOptions({
		queryKey: sharingKeys.permissions(resource, id ?? ''),
		queryFn: () =>
			resource === 'workspace'
				? getWorkspacePermissions(id ?? '')
				: getTemplatePermissions(id ?? ''),
		enabled: Boolean(id),
		retry: 0,
	});

/**
 * `PUT .../permissions` — replaces one principal's action set. The
 * server answers 400 (validation), 403 (no share, or an action the
 * caller does not hold), and 404 (invisible resource); all render
 * inline on the page.
 */
export const putPermissionMutationOptions = (
	resource: SharingResource,
	id: string | undefined,
	queryClient: QueryClient
): CreateMutationOptions<PermissionsView, Error, PermissionMutation> => ({
	mutationKey: [...sharingKeys.all, resource, 'put', id ?? ''] as const,
	mutationFn: (input) => {
		if (!id) throw new Error(`Missing ${resource} id`);
		return resource === 'workspace'
			? putWorkspacePermission(id, input)
			: putTemplatePermission(id, input);
	},
	onSuccess: (view) => {
		if (!id) return;
		queryClient.setQueryData(sharingKeys.permissions(resource, id), view);
		void queryClient.invalidateQueries({
			queryKey: sharingKeys.permissions(resource, id),
		});
	},
});

/**
 * `DELETE .../permissions` — removes the listed actions, or the whole
 * principal entry when `actions` is omitted.
 */
export const deletePermissionMutationOptions = (
	resource: SharingResource,
	id: string | undefined,
	queryClient: QueryClient
): CreateMutationOptions<PermissionsView, Error, PermissionMutation> => ({
	mutationKey: [...sharingKeys.all, resource, 'delete', id ?? ''] as const,
	mutationFn: (input) => {
		if (!id) throw new Error(`Missing ${resource} id`);
		return resource === 'workspace'
			? deleteWorkspacePermission(id, input)
			: deleteTemplatePermission(id, input);
	},
	onSuccess: (view) => {
		if (!id) return;
		queryClient.setQueryData(sharingKeys.permissions(resource, id), view);
		void queryClient.invalidateQueries({
			queryKey: sharingKeys.permissions(resource, id),
		});
	},
});

export interface EligiblePrincipalsQueryInput {
	/** Template row id. */
	templateId: string | undefined;
	/** Which principal table the picker tab reads. */
	kind: PrincipalType;
	/** Submitted search term; empty string means no filter. */
	q: string;
	/** Extra gate — the picker only queries while it is shown. */
	enabled?: boolean;
}

/**
 * `GET /templates/{id}/permissions/principals` — the template lane's
 * restricted picker source, replacing the general user list and the
 * organization group list there. The server owns the authority gate
 * (template update + `template:manage` scope) and the organization scope
 * (always the template's own); the caller supplies only display state.
 * The page is the first bounded window; narrowing happens through `q`.
 */
export const eligiblePrincipalsQueryOptions = (input: EligiblePrincipalsQueryInput) =>
	queryOptions({
		queryKey: eligiblePrincipalKeys.list(input.templateId ?? '', input.kind, input.q),
		queryFn: () =>
			listTemplateEligiblePrincipals(input.templateId ?? '', {
				kind: input.kind,
				q: input.q || undefined,
				limit: 10,
			}),
		enabled: (input.enabled ?? true) && Boolean(input.templateId),
		retry: 0,
	});
