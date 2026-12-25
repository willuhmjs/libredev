import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(path: string): string {
	return readFileSync(new URL(path, import.meta.url), 'utf8');
}

function linkWithText(pageSource: string, text: string): string {
	const link = pageSource
		.match(/<a\b[\s\S]*?<\/a>/g)
		?.find((candidate) => candidate.includes(text));
	if (!link) throw new Error(`Missing link containing: ${text}`);
	return link;
}

const layout = source('./+layout.svelte');
const overview = source('./+page.svelte');
const docs = source('./docs/+page.svelte');
const versions = source('./versions/+page.svelte');
const versionDetail = source('./versions/[num]/+page.svelte');
const settings = source('./settings/+page.svelte');
const variables = source('./settings/variables/+page.svelte');
const newWorkspace = source('./new-workspace/+page.svelte');
const identityComposable = source('../../../../lib/template-identity.svelte.ts');
const templateQueries = source('../../../../lib/api/queries/templates.ts');

/**
 * Name-addressed template routes must carry organization identity end to
 * end: `/templates/<name>` means different rows in different organizations
 * (names are unique per organization only), so every page resolves through
 * `useTemplateIdentity` (strict, org-scoped, never first-match) and every
 * in-lane link re-carries `?organization=` (plus any `?template=` pin).
 */
describe('template route organization identity', () => {
	it('resolves every section through the strict identity lookup, never a bare by-name call', () => {
		for (const page of [
			layout,
			overview,
			docs,
			versions,
			versionDetail,
			settings,
			variables,
			newWorkspace,
		]) {
			expect(page).toContain('useTemplateIdentity');
			expect(page).toContain('identity.byName()');
			// The composable is the only entry point on this lane; a stray
			// direct call would skip organization scoping.
			expect(page).not.toMatch(/templateByNameQueryOptions\(/);
		}
	});

	it('re-carries identity on every tab and section link in the layout', () => {
		expect(layout).toContain('href={identity.withIdentity(tab.path)}');
	});

	it('keeps identity across overview navigation and workspace creation', () => {
		// "Create workspace" and "All versions" keep the organization, and
		// creation submits against the resolved row's id.
		expect(overview).toContain('goto(identity.withIdentity(path))');
		expect(overview).toContain(
			"gotoIdentity(resolve('/(app)/templates/[name]/new-workspace', { name }))"
		);
		expect(overview).toContain(
			"href={identity.withIdentity(resolve('/(app)/templates/[name]/versions', { name }))}"
		);
		expect(newWorkspace).toContain('createWorkspaceMutationOptions()');
		// Back navigation out of creation preserves the identity query.
		expect(newWorkspace).toContain(
			"href={identity.withIdentity(resolve('/(app)/templates/[name]', { name }))}"
		);
	});

	it('follows a rename with the same organization identity', () => {
		// Settings PATCHes the resolved id and the rename redirect keeps
		// `?organization=`, so the followed route cannot retarget.
		expect(settings).toContain('updateTemplateMutationOptions(templateId)');
		expect(settings).toContain('identity.withIdentity(');
		expect(settings).toContain("'/(app)/templates/[name]/settings', { name: updated.name }");
	});

	it('renders honest resolving and no-organization states before query states', () => {
		for (const page of [layout, overview, docs, versions, settings, variables, newWorkspace]) {
			expect(page).toContain('identity.resolving');
			expect(page).toContain('identity.missing');
			expect(page).toContain('No organization selected');
		}
		// The not-found copy names the organization, because a missing row
		// here means "missing in THIS organization".
		expect(overview).toContain('No template with this name exists in the selected organization');
	});

	it('never renders the bare-identity navigation for template pages', () => {
		// The old first-match links addressed the name with no organization
		// at all; they must not come back on this lane.
		expect(overview).not.toContain("href={resolve('/(app)/templates/[name]/versions', { name })}");
		expect(layout).not.toContain('href={tab.path}');
		expect(variables).not.toContain(
			"href={resolve('/(app)/templates/[name]/versions/[num]/edit'"
		);
		expect(variables).not.toContain(
			"href={resolve('/(app)/templates/[name]/versions/[num]'"
		);
	});

	it('preserves organization and template ID identity on all three variable-page links', () => {
		const links = [
			{
				text: 'Edit template source',
				route: '/(app)/templates/[name]/versions/[num]/edit',
				num: 'activeVersion.name || activeVersion.id',
			},
			{
				text: 'View {published.name}',
				route: '/(app)/templates/[name]/versions/[num]',
				num: 'published.name',
			},
			{
				text: 'Edit source instead',
				route: '/(app)/templates/[name]/versions/[num]/edit',
				num: 'activeVersion.name || activeVersion.id',
			},
		];
		for (const { text, route, num } of links) {
			const link = linkWithText(variables, text);
			expect(link).toContain('href={identity.withIdentity(');
			expect(link).toContain(`resolve('${route}'`);
			expect(link).toContain('name,');
			expect(link).toContain(`num: ${num}`);
			expect(link).not.toContain('href={resolve(');
		}
		// withIdentity carries both the strict organization scope and the
		// exact template ID pin; byName rejects a stale or mismatched pin.
		expect(identityComposable).toContain(
			'withTemplateIdentity(href, context.organizationId, expectedTemplateId)'
		);
		expect(identityComposable).toContain(
			'templateByNameQueryOptions(name, context.organizationId, { expectedTemplateId })'
		);
	});

	it('keeps direct template ID lookups and resolved-ID mutations unchanged', () => {
		expect(templateQueries).toContain('export const templateByIdQueryOptions');
		expect(templateQueries).toContain("queryKey: templateKeys.byId(templateId ?? '')");
		expect(templateQueries).toContain("queryFn: () => getTemplate(templateId ?? '')");
		expect(templateQueries).toContain('enabled: enabled && Boolean(templateId)');
		expect(settings).toContain('deleteTemplateMutationOptions(templateId)');
		expect(variables).toContain('publishTemplateVersion(');
		expect(variables).toContain('currentTemplate.id,');
	});

	it('preserves accessible variable-page loading, error, and empty states', () => {
		expect(variables).toContain('role="status"');
		for (const state of [
			'Loading the active version…',
			'Versions unavailable',
			'No active version',
			'Loading classic variables…',
			'Variables unavailable',
			'No classic variables',
			'Loading template…',
			'Template unavailable',
			'Template not found',
		]) {
			expect(variables).toContain(state);
		}
	});
});
