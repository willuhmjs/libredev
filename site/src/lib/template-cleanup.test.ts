import { describe, expect, it } from 'vitest';
import {
	cleanupCandidates,
	cleanupConfirmLabel,
	cleanupModeLabel,
	cleanupPreviewCount,
	cleanupResultMessage,
	failedCleanupCandidates,
} from './template-cleanup';
import type {
	CleanupTemplateVersionsResult,
	TemplateRecord,
	TemplateVersionRecord,
} from './api/templates';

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

const versions = [
	version('ver-active'),
	version('ver-idle'),
	version('ver-failed', { job_status: 'failed' }),
	version('ver-archived', { archived: true }),
	// Newest-build consumers are invisible to every preview here: the
	// versions list cannot express the rule, so the module must treat the
	// preview as an upper bound and never claim authority over the result.
	version('ver-consumed', { workspace_count: 2 }),
];

describe('cleanup preview (informational upper bound)', () => {
	it('excludes the active version and archived versions', () => {
		expect(cleanupCandidates(template, versions).map((v) => v.id)).toEqual([
			'ver-idle',
			'ver-failed',
			'ver-consumed',
		]);
	});

	it('narrows the preview to failed imports', () => {
		expect(failedCleanupCandidates(template, versions).map((v) => v.id)).toEqual(['ver-failed']);
		expect(cleanupPreviewCount(template, versions, 'failed-only')).toBe(1);
		expect(cleanupPreviewCount(template, versions, 'all-unused')).toBe(3);
	});
});

describe('cleanup confirmation copy', () => {
	it('names the mode in labels', () => {
		expect(cleanupModeLabel('all-unused')).toBe('all unused versions');
		expect(cleanupModeLabel('failed-only')).toBe('failed imports only');
		expect(cleanupConfirmLabel('failed-only', 1)).toBe('Archive 1 version (failed imports only)');
		expect(cleanupConfirmLabel('all-unused', 3)).toBe('Archive 3 versions (all unused versions)');
	});
});

describe('cleanup result projection', () => {
	it('projects the committed sweep from the server reply', () => {
		const reply: CleanupTemplateVersionsResult = {
			archived_version_ids: ['ver-idle', 'ver-failed'],
		};
		expect(cleanupResultMessage(reply, versions)).toBe(
			'Archived 2 versions: ver-idle, ver-failed.'
		);
	});

	it('reports an idempotent replay as a no-op', () => {
		expect(cleanupResultMessage({ archived_version_ids: [] }, versions)).toBe(
			'Nothing to archive — every version is still in use, active, or already archived.'
		);
	});

	it('falls back to the raw id for versions the page never listed', () => {
		const reply: CleanupTemplateVersionsResult = {
			archived_version_ids: ['018f-gone'],
		};
		expect(cleanupResultMessage(reply, versions)).toBe('Archived 1 version: 018f-gone.');
	});
});
