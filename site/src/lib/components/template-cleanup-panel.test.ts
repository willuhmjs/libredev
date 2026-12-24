import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import type { TemplateRecord, TemplateVersionRecord } from '$lib/api/templates';
import TemplateCleanupPanel from './template-cleanup-panel.svelte';

const template = {
	id: 'tpl-1',
	name: 'docker',
	active_version_id: 'ver-active',
} as unknown as TemplateRecord;

const version = (
	id: string,
	overrides: Partial<TemplateVersionRecord> = {}
): TemplateVersionRecord =>
	({
		id,
		template_id: 'tpl-1',
		organization_id: 'org-1',
		name: id,
		message: '',
		readme: '',
		source_file_id: null,
		import_job_id: `job-${id}`,
		archived: false,
		job_status: 'succeeded',
		workspace_count: 0,
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
		...overrides,
	}) as unknown as TemplateVersionRecord;

function panelHtml(versions: TemplateVersionRecord[]): string {
	const { body } = render(TemplateCleanupPanel, {
		props: {
			template,
			versions,
			runCleanup: async () => ({ archived_version_ids: [] }),
		},
	});
	return body;
}

describe('template cleanup panel', () => {
	it('keeps the destructive confirm inert until acknowledged', () => {
		const html = panelHtml([
			version('ver-active'),
			version('ver-idle'),
			version('ver-failed', { job_status: 'failed' }),
		]);
		// The sweep trigger is reachable, but the archive button starts
		// disabled (no acknowledgement) and names the exact mode.
		expect(html).toContain('Clean up unused versions…');
		expect(html).toContain('id="cleanup-failed-only"');
		expect(html).toContain('Restrict to failed imports');
		expect(html).toContain('Archive 2 versions (all unused versions)');
		// Exactly one disabled button on the page: the unacknowledged confirm.
		expect(html.match(/disabled=""/g) ?? []).toHaveLength(1);
		expect(html).toMatch(/disabled=""[\s\S]*?Archive 2 versions \(all unused versions\)/);
	});

	it('labels the preview as an upper bound decided by the server', () => {
		const html = panelHtml([
			version('ver-active'),
			version('ver-idle'),
			version('ver-consumed', { workspace_count: 1 }),
			version('ver-archived', { archived: true }),
		]);
		expect(html).toMatch(/Preview: up to 2\s+versions \(all unused versions\)/);
		expect(html).toMatch(/The server decides the\s+final set\./);
		// The dialog wires its title and description for assistive tech.
		expect(html).toMatch(/aria-labelledby="ld-dialog-title-\d+"/);
		expect(html).toMatch(/aria-describedby="ld-dialog-description-\d+"/);
		expect(html).toContain(
			'The server archives exactly the versions that qualify and nothing else.'
		);
	});

	it('shows no success projection before a sweep runs', () => {
		const html = panelHtml([version('ver-idle')]);
		expect(html).not.toContain('role="status"');
		expect(html).not.toContain('role="alert"');
	});
});
