/**
 * Route-bound template identity. `useTemplateIdentity` is the single entry
 * point every `templates/[name]/...` route uses to answer "which template
 * row am I addressing?":
 *
 *   1. the organization — `?organization=` deep link → persisted switcher
 *      selection → first membership → first readable organization (exactly
 *      `useOrganizationContext`, so organization switching keeps working and
 *      a deep link always wins);
 *   2. the optional `?template=` id pin carried by workspace→template
 *      navigations — the resolved row must be exactly that id;
 *   3. the route's `name` param, resolved against the organization-scoped
 *      listing with "exactly one match" semantics (never a first-match
 *      heuristic, never another organization's same-named template).
 *
 * `resolving` and `missing` are the accessible pre-query states: the by-name
 * query stays disabled until an organization resolves, so pages render a
 * loading/no-organization state instead of a perpetual spinner or a wrong
 * row. `search` / `withIdentity` keep the organization on every downstream
 * link (tabs, settings sections, version links, workspace creation).
 */

import { page } from '$app/state';
import { templateByNameQueryOptions } from './api/queries/templates';
import type { Organization, User } from './api/types.gen';
import { useOrganizationContext } from './organization-context.svelte';
import { TEMPLATE_ID_PARAM, templateIdentitySearch, withTemplateIdentity } from './template-identity';

export interface TemplateIdentity {
	/** The `name` route param this route addresses. */
	readonly name: string;
	/** The resolving organization id (or URL slug); '' while unresolved. */
	readonly organizationId: string;
	/** The active organization row when it is in the readable list. */
	readonly organization: Organization | undefined;
	/** `display_name || name` of the resolving organization ('' when none). */
	readonly label: string;
	/** `?template=` id pin from the navigation source ('' when absent). */
	readonly expectedTemplateId: string;
	/** True while the organization is still loading and nothing resolved. */
	readonly resolving: boolean;
	/** True when the organization finished loading and nothing applies. */
	readonly missing: boolean;
	/** Identity query suffix (`?organization=…`) for downstream links. */
	readonly search: string;
	/** Append the identity suffix to an already-resolved href. */
	withIdentity(href: string): string;
	/** Strict by-name options scoped to this identity; call inside `reactiveQuery`. */
	byName(): ReturnType<typeof templateByNameQueryOptions>;
}

/** Call during component setup with the layout-provided `me`. */
export function useTemplateIdentity(me: User | null | undefined): TemplateIdentity {
	const context = useOrganizationContext(me);
	const name = $derived(page.params.name ?? '');
	const expectedTemplateId = $derived(page.url.searchParams.get(TEMPLATE_ID_PARAM)?.trim() ?? '');
	const resolving = $derived(!context.organizationId && context.organizations.isPending);
	const missing = $derived(!context.organizationId && !context.organizations.isPending);
	const search = $derived(templateIdentitySearch(context.organizationId));

	return {
		get name() {
			return name;
		},
		get organizationId() {
			return context.organizationId;
		},
		get organization() {
			return context.organization;
		},
		get label() {
			return context.label;
		},
		get expectedTemplateId() {
			return expectedTemplateId;
		},
		get resolving() {
			return resolving;
		},
		get missing() {
			return missing;
		},
		get search() {
			return search;
		},
		withIdentity: (href: string) =>
			withTemplateIdentity(href, context.organizationId, expectedTemplateId),
		byName: () =>
			templateByNameQueryOptions(name, context.organizationId, { expectedTemplateId }),
	};
}
