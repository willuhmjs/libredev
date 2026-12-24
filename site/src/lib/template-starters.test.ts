import { describe, expect, it } from 'vitest';
import {
	findTemplateExample,
	initialTemplateSelection,
	starterDraftName,
	starterPublishHref,
	starterTemplateDraft,
	workspaceCreationHref,
} from './template-starters';
import type { TemplateExample, TemplateRecord } from './api/templates';

function example(overrides: Partial<TemplateExample> = {}): TemplateExample {
	return {
		id: 'docker-local',
		name: 'Docker (local)',
		description: 'A local Docker container workspace.',
		icon: '/icon/docker.svg',
		tags: ['linux', 'docker'],
		path: 'templates/docker-local',
		markdown: '',
		...overrides,
	};
}

function template(overrides: Partial<TemplateRecord> = {}): TemplateRecord {
	return {
		id: 'tpl-id',
		organization_id: 'org-id',
		name: 'docker-local',
		display_name: '',
		description: '',
		icon: '',
		provisioner: 'terraform',
		active_version_id: 'ver-id',
		created_by: 'user-id',
		deprecated_reason: '',
		allow_renames: false,
		max_port_share_level: 'owner',
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
		...overrides,
	};
}

describe('starter lookup', () => {
	it('finds the shipped starter by id', () => {
		expect(findTemplateExample([example()], 'docker-local')?.name).toBe('Docker (local)');
	});

	it('resolves unknown or missing ids to null', () => {
		expect(findTemplateExample([example()], 'nope')).toBeNull();
		expect(findTemplateExample([example()], '')).toBeNull();
		expect(findTemplateExample(undefined, 'docker-local')).toBeNull();
	});
});

describe('starter publish draft', () => {
	it('keeps an already-valid starter id as the template name', () => {
		expect(starterDraftName(example())).toBe('docker-local');
	});

	it('sanitizes ids that are not template-name safe', () => {
		expect(starterDraftName(example({ id: 'Docker Local!' }))).toBe('docker-local');
		expect(starterDraftName(example({ id: '-aws--linux-', name: '' }))).toBe('aws--linux');
	});

	it('falls back when the slug cannot form a valid name', () => {
		expect(starterDraftName(example({ id: '!!!', name: '' }))).toBe('starter-template');
		expect(starterDraftName(example({ id: '---', name: '' }))).toBe('starter-template');
	});

	it('derives the slug from the display name when the id is blank', () => {
		expect(starterDraftName(example({ id: '', name: 'Kubernetes Cluster' }))).toBe(
			'kubernetes-cluster'
		);
	});

	it('carries the starter display name and description into the draft', () => {
		expect(starterTemplateDraft(example())).toEqual({
			name: 'docker-local',
			display_name: 'Docker (local)',
			description: 'A local Docker container workspace.',
		});
	});
});

describe('starter flow links', () => {
	it('links the catalog action into the template creation flow', () => {
		expect(starterPublishHref('docker local')).toBe('/(app)/templates/new?starter=docker%20local');
	});

	it('continues to workspace creation with the template selected', () => {
		expect(workspaceCreationHref('tpl/id')).toBe('/(app)/workspaces/new?template=tpl%2Fid');
	});
});

describe('workspace creation template preselection', () => {
	it('keeps the query id when it matches a visible template', () => {
		expect(initialTemplateSelection('tpl-id', [template()])).toBe('tpl-id');
	});

	it('drops stale, foreign, or missing query ids', () => {
		expect(initialTemplateSelection('gone', [template()])).toBe('');
		expect(initialTemplateSelection('tpl-id', [])).toBe('');
		expect(initialTemplateSelection('tpl-id', undefined)).toBe('');
		expect(initialTemplateSelection(null, [template()])).toBe('');
	});
});
