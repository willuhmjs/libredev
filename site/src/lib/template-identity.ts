/**
 * Template identity for name-addressed routes (`/templates/[name]/...`).
 *
 * Template names are unique per organization only
 * (`templates_org_name_active ON templates (organization_id, lower(name))`
 * in `0001_baseline_core.sql`), and the delivered `GET /templates` list
 * deliberately spans every organization the caller belongs to. Resolving a
 * name therefore REQUIRES an organization: these helpers carry the
 * organization id in the `?organization=` query parameter (the same
 * deep-link override `stores/organization.svelte.ts` already validates) and,
 * where a workspace hands off the exact template row, the template id in
 * `?template=`. No first-match heuristic exists anywhere on this lane:
 * `resolveTemplateName` demands exactly one case-insensitive match inside
 * the organization-scoped listing and reports everything else honestly.
 *
 * Pure module (no `$app/*` imports) so resolution stays unit-testable; the
 * route-bound composable lives in `template-identity.svelte.ts`.
 */

import type { TemplateRecord } from './api/templates';

/** Query parameter carrying the resolving organization (id or slug). */
export const TEMPLATE_ORGANIZATION_PARAM = 'organization';

/** Query parameter pinning the exact template id a link navigated from. */
export const TEMPLATE_ID_PARAM = 'template';

export type TemplateNameResolution =
	| { status: 'found'; template: TemplateRecord }
	| { status: 'not-found' }
	| { status: 'ambiguous'; matches: TemplateRecord[] };

/**
 * Require exactly one case-insensitive name match in an
 * organization-scoped listing. `not-found` and `ambiguous` are first-class
 * outcomes — callers render them as accessible empty/error states and never
 * pick a row (and never fall back to a same-named template in another
 * organization, which is out of scope of `items` by construction).
 */
export function resolveTemplateName(
	items: readonly TemplateRecord[],
	name: string
): TemplateNameResolution {
	const needle = name.trim().toLowerCase();
	if (!needle) return { status: 'not-found' };
	const matches = items.filter((template) => template.name.toLowerCase() === needle);
	if (matches.length === 0) return { status: 'not-found' };
	// Per-organization uniqueness is `(organization_id, lower(name))`, so
	// more than one match means the scoped listing itself is inconsistent;
	// fail closed instead of guessing.
	if (matches.length > 1) return { status: 'ambiguous', matches };
	return { status: 'found', template: matches[0] };
}

/**
 * Identity query suffix for template links, e.g. `?organization=<id>` plus
 * `&template=<id>` when the caller can pin the exact row ('' when nothing
 * is known, so links degrade to the active-organization context).
 */
export function templateIdentitySearch(organizationId: string, templateId = ''): string {
	const params = new URLSearchParams();
	if (organizationId) params.set(TEMPLATE_ORGANIZATION_PARAM, organizationId);
	if (templateId) params.set(TEMPLATE_ID_PARAM, templateId);
	const query = params.toString();
	return query ? `?${query}` : '';
}

/** Append the identity suffix to an already-resolved href. */
export function withTemplateIdentity(
	href: string,
	organizationId: string,
	templateId = ''
): string {
	const search = templateIdentitySearch(organizationId, templateId);
	if (!search) return href;
	return `${href}${href.includes('?') ? '&' : '?'}${search.slice(1)}`;
}
