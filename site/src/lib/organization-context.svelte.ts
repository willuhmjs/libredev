/**
 * Route-bound organization context. `useOrganizationContext` is the single
 * entry point pages use to answer "which organization am I viewing?":
 *
 *   1. `?organization=<id|slug>` deep-link override on the current URL;
 *   2. the persisted switcher selection (`stores/organization.svelte.ts`);
 *   3. the first organization the signed-in user belongs to;
 *   4. the first organization the caller can read (deployment owners).
 *
 * Call it during component setup with the layout-provided `me`. The returned
 * `organizationId` is empty while everything is still loading or when no
 * organization applies, and pages render their no-organization state then.
 */

import { page } from '$app/state';
import { fromStore } from 'svelte/store';
import { createQuery, type CreateQueryResult } from '@tanstack/svelte-query';
import { organizationsQueryOptions } from './api/queries/directories';
import type { Organization, User } from './api/types.gen';
import {
	adoptOrganization,
	organizationLabel,
	resolveActiveOrganizationId,
	selectedOrganizationId,
} from './stores/organization.svelte';

export interface OrganizationContext {
	/** The active organization id (or slug from the URL); '' when none. */
	organizationId: string;
	/** Readable organization rows backing the resolution. */
	organizations: CreateQueryResult<Organization[], Error>;
	/** The active organization row when it is in the readable list. */
	organization: Organization | undefined;
	/** `display_name || name` of the active organization ('' when unknown). */
	label: string;
}

/** Call during component setup; binds runes effect context like `createQuery`. */
export function useOrganizationContext(me: User | null | undefined): OrganizationContext {
	const organizations = createQuery(() => organizationsQueryOptions());
	const selected = fromStore(selectedOrganizationId);

	const organizationId = $derived(
		resolveActiveOrganizationId({
			urlOrganizationId: page.url.searchParams.get('organization'),
			storedOrganizationId: selected.current,
			memberOrganizationIds: me?.organization_ids ?? null,
			organizations: organizations.data,
		})
	);

	// Deep links and fallback resolutions become the app-wide selection so
	// the shell and every other page show the same current organization.
	$effect(() => {
		adoptOrganization(organizationId);
	});

	const organization = $derived(
		organizations.data?.find(
			(candidate) => candidate.id === organizationId || candidate.name === organizationId
		)
	);

	return {
		get organizationId() {
			return organizationId;
		},
		organizations,
		get organization() {
			return organization;
		},
		get label() {
			return organizationLabel(organization) || organizationId;
		},
	};
}
