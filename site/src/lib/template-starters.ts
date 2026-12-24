/**
 * Pure helpers for the starter-catalog flow: browse starters on the
 * Templates page, publish one through the template creation flow
 * (`?starter=<exampleId>`), and land on workspace creation with the new
 * template selected (`?template=<templateId>`). Route strings keep their
 * `/(app)` route-id form so callers pass them to `goto`/`resolve`; keeping
 * the query building here keeps the flow testable without SvelteKit.
 */

import type { TemplateExample, TemplateRecord } from './api/templates';

/** Draft name pattern on the template creation form. */
const TEMPLATE_NAME_PATTERN = /^[a-z0-9]$|^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$/;

/** Find one shipped starter by id; unknown ids resolve to `null`. */
export function findTemplateExample(
	examples: TemplateExample[] | undefined,
	exampleId: string | null | undefined
): TemplateExample | null {
	if (!examples || !exampleId) return null;
	return examples.find((example) => example.id === exampleId) ?? null;
}

/** Derive a template-name-safe slug from a starter id or display name. */
export function starterDraftName(example: Pick<TemplateExample, 'id' | 'name'>): string {
	const slug = (example.id || example.name)
		.toLowerCase()
		.replace(/[^a-z0-9_-]+/g, '-')
		.replace(/^[-_]+|[-_]+$/g, '')
		.slice(0, 64)
		.replace(/[-_]+$/g, '');
	return TEMPLATE_NAME_PATTERN.test(slug) ? slug : 'starter-template';
}

/** Prefill for the template creation form when publishing from a starter. */
export function starterTemplateDraft(example: TemplateExample): {
	name: string;
	display_name: string;
	description: string;
} {
	return {
		name: starterDraftName(example),
		display_name: example.name,
		description: example.description,
	};
}

/** Route link (query included) into the template creation flow for one starter. */
export function starterPublishHref(exampleId: string): `/(app)/templates/new?${string}` {
	return `/(app)/templates/new?starter=${encodeURIComponent(exampleId)}`;
}

/** Route link (query included) to workspace creation with a template selected. */
export function workspaceCreationHref(templateId: string): `/(app)/workspaces/new?${string}` {
	return `/(app)/workspaces/new?template=${encodeURIComponent(templateId)}`;
}

/**
 * Resolve the `?template=` preselection against the loaded template list.
 * Returns the id only when it matches a visible template, so a stale or
 * foreign link leaves the picker on its empty default instead of submitting
 * an unusable id.
 */
export function initialTemplateSelection(
	rawParam: string | null | undefined,
	templates: TemplateRecord[] | undefined
): string {
	if (!rawParam) return '';
	return templates?.some((template) => template.id === rawParam) ? rawParam : '';
}
