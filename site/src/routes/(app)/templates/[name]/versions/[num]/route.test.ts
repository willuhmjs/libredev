import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(path: string): string {
	return readFileSync(new URL(path, import.meta.url), 'utf8');
}

const page = source('./+page.svelte');
const editPage = source('./edit/+page.svelte');
const versionsPage = source('../+page.svelte');
const queries = source('../../../../../../lib/api/queries/templates.ts');

describe('template version source comparison', () => {
	it('provides an accessible comparison tab backed by both retained-source queries', () => {
		expect(page).toContain("activeTab === 'compare'");
		expect(page).toContain('role="tabpanel"');
		expect(page).toContain('<TemplateVersionCompare');
		expect(page).toContain('templateVersionPredecessors(versionList, version)');
		expect(page).toContain('selectedComparison?.id');
		expect(page).toContain('comparisonCurrentSource');
	});

	it('reuses the edit page current source and preserves the cleanup panel', () => {
		expect(editPage).toContain('<TemplateVersionCompare');
		expect(editPage).toContain('currentSource={source.data}');
		expect(editPage).toContain('previousSource={previousSource.data}');
		expect(versionsPage).toContain('<TemplateCleanupPanel');
	});
});

describe('template version Resources tab', () => {
	it('provides Details and Resources tabs and reuses the resource display', () => {
		expect(page).toContain('role="tablist"');
		expect(page).toContain("activeTab === 'resources'");
		expect(page).toContain('<TemplateVersionResources');
		expect(page).toContain('resources={resources.data}');
		expect(page).toContain("hidden={activeTab !== 'details'}");
	});

	it('loads the import projection only while the Resources tab is active', () => {
		expect(page).toContain(
			"templateVersionResourcesQueryOptions(versionId, activeTab === 'resources')"
		);
		expect(queries).toContain("getTemplateVersionResources(versionId ?? '')");
		expect(queries).toContain('enabled: enabled && Boolean(versionId)');
		expect(queries).toContain('resources: (versionId: string)');
	});

	it('keeps the declaration semantics distinct from a live workspace build', () => {
		const panel = source('../../../../../../lib/components/template-version-resources.svelte');
		expect(panel).toContain('version&apos;s import');
		expect(panel).toContain('Inspecting them does not');
		expect(panel).toContain('create a workspace or apply infrastructure');
	});
});
