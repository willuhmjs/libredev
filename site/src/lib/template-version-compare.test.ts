import { describe, expect, it } from 'vitest';
import type { TemplateVersionRecord } from './api/templates';
import {
	diffTemplateSourceFiles,
	previousTemplateVersion,
	redactSensitiveSourceLine,
	templateVersionPredecessors,
} from './template-version-compare';

function version(
	id: string,
	name: string,
	createdAt: string,
	templateId = 'tpl-1'
): TemplateVersionRecord {
	return {
		id,
		template_id: templateId,
		organization_id: 'org-1',
		name,
		message: '',
		readme: '',
		source_file_id: `file-${id}`,
		import_job_id: `job-${id}`,
		archived: false,
		job_status: 'succeeded',
		workspace_count: 0,
		created_at: createdAt,
		updated_at: createdAt,
	};
}

describe('template version predecessor selection', () => {
	it('returns no predecessor for the first version', () => {
		const first = version('ver-1', 'v1', '2026-01-01T00:00:00Z');
		expect(previousTemplateVersion([first], first)).toBeUndefined();
		expect(templateVersionPredecessors([first], first)).toEqual([]);
	});

	it('uses created_at and then name ascending for ordering ties', () => {
		const first = version('ver-1', 'v1', '2026-01-01T00:00:00Z');
		const second = version('ver-2', 'v2', '2026-01-01T00:00:00Z');
		const third = version('ver-3', 'v3', '2026-01-01T00:00:00Z');
		const predecessors = templateVersionPredecessors([third, second, first], third);
		expect(predecessors.map((item) => item.id)).toEqual(['ver-1', 'ver-2']);
		expect(previousTemplateVersion([third, second, first], third)?.id).toBe('ver-2');
	});

	it('never selects a row from another template', () => {
		const first = version('ver-1', 'v1', '2026-01-01T00:00:00Z');
		const current = version('ver-2', 'v2', '2026-01-02T00:00:00Z');
		const foreign = version('ver-foreign', 'aaa', '2025-01-01T00:00:00Z', 'tpl-2');
		expect(previousTemplateVersion([foreign, current], current)).toBeUndefined();
		expect(previousTemplateVersion([foreign, first, current], current)?.id).toBe('ver-1');
		expect(previousTemplateVersion([first, current], foreign)).toBeUndefined();
	});
});

describe('retained source diff and redaction', () => {
	it('presents line changes with line numbers and redacts sensitive assignments', () => {
		const diff = diffTemplateSourceFiles(
			[{ path: 'main.tf', content: 'one\npassword = "old-secret"\nthree' }],
			[{ path: 'main.tf', content: 'one\npassword = "new-secret"\nthree\nfour' }]
		);
		expect(diff).toHaveLength(1);
		expect(diff[0].status).toBe('modified');
		const removed = diff[0].lines.find((line) => line.kind === 'deletion');
		const added = diff[0].lines.find((line) => line.kind === 'addition' && line.currentLine === 2);
		expect(removed).toMatchObject({ previousLine: 2, currentLine: null });
		expect(added).toMatchObject({ previousLine: null, currentLine: 2 });
		expect(removed?.content).toBe('password = ***REDACTED***');
		expect(added?.content).toBe('password = ***REDACTED***');
		expect(diff[0].lines.some((line) => line.currentLine === 4)).toBe(true);
		expect(JSON.stringify(diff)).not.toContain('old-secret');
		expect(JSON.stringify(diff)).not.toContain('new-secret');
	});

	it('marks added and removed files and redacts likely secret lines', () => {
		const diff = diffTemplateSourceFiles(
			[{ path: 'a-old.tfvars', content: 'token: old-token' }],
			[{ path: 'z-new.tfvars', content: 'api_key = "new-key"' }]
		);
		expect(diff.map((file) => file.status)).toEqual(['removed', 'added']);
		expect(diff[0].lines[0].content).toBe('token: ***REDACTED***');
		expect(diff[1].lines[0].content).toBe('api_key = ***REDACTED***');
		expect(JSON.stringify(diff)).not.toContain('old-token');
		expect(JSON.stringify(diff)).not.toContain('new-key');
	});

	it('redacts private-key headers without treating ordinary config as secret', () => {
		expect(redactSensitiveSourceLine('-----BEGIN PRIVATE KEY-----')).toContain('REDACTED');
		expect(redactSensitiveSourceLine('image = "debian"')).toBe('image = "debian"');
	});

	it('redacts private-key bodies on both sides of a diff', () => {
		const diff = diffTemplateSourceFiles(
			[
				{
					path: 'main.tf',
					content: '-----BEGIN PRIVATE KEY-----\nold-private-material\n-----END PRIVATE KEY-----',
				},
			],
			[
				{
					path: 'main.tf',
					content: '-----BEGIN PRIVATE KEY-----\nnew-private-material\n-----END PRIVATE KEY-----',
				},
			]
		);
		expect(JSON.stringify(diff)).not.toContain('old-private-material');
		expect(JSON.stringify(diff)).not.toContain('new-private-material');
		expect(diff[0].lines.some((line) => line.content.includes('REDACTED'))).toBe(true);
	});
});
