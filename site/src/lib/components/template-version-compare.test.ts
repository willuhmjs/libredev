import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import { ApiError } from '$lib/api/client';
import type {
	TemplateSource,
	TemplateVersionRecord,
} from '$lib/api/templates';
import TemplateVersionCompare from './template-version-compare.svelte';

function version(id: string, name: string): TemplateVersionRecord {
	return {
		id,
		template_id: 'tpl-1',
		organization_id: 'org-1',
		name,
		message: '',
		readme: '',
		source_file_id: `file-${id}`,
		import_job_id: `job-${id}`,
		archived: false,
		job_status: 'succeeded',
		workspace_count: 0,
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
	};
}

function source(versionId: string, content: string): TemplateSource {
	return {
		version_id: versionId,
		source_file_id: `file-${versionId}`,
		files: [{ path: 'main.tf', content }],
	};
}

const previous = version('ver-1', 'v1');
const current = version('ver-2', 'v2');
const noop = () => {};

describe('TemplateVersionCompare', () => {
	it('renders an accessible line diff and redacts sensitive source', () => {
		const { body } = render(TemplateVersionCompare, {
			props: {
				currentVersion: current,
				predecessors: [previous],
				selectedVersion: previous,
				onSelect: noop,
				previousSource: source(previous.id, 'one\npassword = "old-secret"\nthree'),
				currentSource: source(current.id, 'one\npassword = "new-secret"\nthree\nfour'),
			},
		});
		expect(body).toContain('<table');
		expect(body).toContain('Previous line');
		expect(body).toContain('Current line');
		expect(body).toContain('Added');
		expect(body).toContain('Removed');
		expect(body).toContain('main.tf');
		expect(body).toContain('***REDACTED***');
		expect(body).not.toContain('old-secret');
		expect(body).not.toContain('new-secret');
	});

	it('has honest loading and first-version states', () => {
		const loading = render(TemplateVersionCompare, {
			props: {
				currentVersion: current,
				predecessors: [previous],
				selectedVersion: previous,
				onSelect: noop,
				pending: true,
			},
		});
		expect(loading.body).toContain('Loading previous and current retained source');
		expect(loading.body).toContain('role="status"');

		const first = render(TemplateVersionCompare, {
			props: { currentVersion: previous, predecessors: [], onSelect: noop },
		});
		expect(first.body).toContain('No previous version exists');
		expect(first.body).toContain('first');
	});

	it('distinguishes permission errors from other source failures', () => {
		const denied = render(TemplateVersionCompare, {
			props: {
				currentVersion: current,
				predecessors: [previous],
				selectedVersion: previous,
				onSelect: noop,
				error: new ApiError(403, { message: 'manage required' }),
			},
		});
		expect(denied.body).toContain('Permission required for source comparison');
		expect(denied.body).toContain('permission to manage this template');
		expect(denied.body).toContain('role="alert"');

		const failed = render(TemplateVersionCompare, {
			props: {
				currentVersion: current,
				predecessors: [previous],
				selectedVersion: previous,
				onSelect: noop,
				error: new Error('archive is not retained'),
			},
		});
		expect(failed.body).toContain('Source comparison unavailable');
		expect(failed.body).toContain('archive is not retained');
	});
});
