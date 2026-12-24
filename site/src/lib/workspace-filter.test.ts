import { describe, expect, it } from 'vitest';
import {
	filterWorkspaces,
	isWorkspaceFilterActive,
	workspaceStatusChoices,
	type FilterableWorkspace,
} from './workspace-filter';

function workspace(
	name: string,
	overrides: Partial<FilterableWorkspace> = {}
): FilterableWorkspace {
	return {
		name,
		template_name: 'docker',
		status: 'running',
		is_prebuild: false,
		owner: { username: 'ada' },
		...overrides,
	};
}

const items: FilterableWorkspace[] = [
	workspace('alpha', { status: 'running' }),
	workspace('beta', { status: 'stopped', template_name: 'kubernetes' }),
	workspace('gamma', { is_prebuild: true, template_name: 'docker-base' }),
	workspace('delta', {
		status: 'failed',
		template_name: 'terraform',
		owner: { username: 'grace' },
	}),
];

const none = { query: '', status: '', hidePrebuilt: false };

describe('filterWorkspaces', () => {
	it('passes everything through with no filters', () => {
		expect(filterWorkspaces(items, none).map((ws) => ws.name)).toEqual([
			'alpha',
			'beta',
			'gamma',
			'delta',
		]);
	});

	it('matches the search substring across name, owner, and template', () => {
		expect(filterWorkspaces(items, { ...none, query: 'bet' }).map((ws) => ws.name)).toEqual([
			'beta',
		]);
		expect(filterWorkspaces(items, { ...none, query: 'grace' }).map((ws) => ws.name)).toEqual([
			'delta',
		]);
		expect(filterWorkspaces(items, { ...none, query: 'KUBE' }).map((ws) => ws.name)).toEqual([
			'beta',
		]);
		// 'docker' is a substring of 'docker-base' too.
		expect(filterWorkspaces(items, { ...none, query: 'docker' }).map((ws) => ws.name)).toEqual([
			'alpha',
			'gamma',
		]);
	});

	it('trims and ignores whitespace-only searches', () => {
		expect(filterWorkspaces(items, { ...none, query: '  alpha  ' }).map((ws) => ws.name)).toEqual([
			'alpha',
		]);
		expect(filterWorkspaces(items, { ...none, query: '   ' })).toHaveLength(4);
	});

	it('filters by exact status', () => {
		expect(filterWorkspaces(items, { ...none, status: 'running' }).map((ws) => ws.name)).toEqual([
			'alpha',
			'gamma',
		]);
		expect(filterWorkspaces(items, none)).toHaveLength(4);
	});

	it('drops prebuild pool members when asked', () => {
		expect(filterWorkspaces(items, { ...none, hidePrebuilt: true }).map((ws) => ws.name)).toEqual([
			'alpha',
			'beta',
			'delta',
		]);
	});

	it('composes search, status, and the prebuild toggle conjunctively', () => {
		// query + hidePrebuilt: "docker" alone keeps gamma, together it drops.
		expect(
			filterWorkspaces(items, { query: 'docker', status: '', hidePrebuilt: true }).map(
				(ws) => ws.name
			)
		).toEqual(['alpha']);
		// query + status: beta matches the query but not the status.
		expect(
			filterWorkspaces(items, { query: 'beta', status: 'running', hidePrebuilt: false }).map(
				(ws) => ws.name
			)
		).toEqual([]);
		// All three at once.
		expect(
			filterWorkspaces(items, { query: 'gam', status: 'running', hidePrebuilt: true })
		).toEqual([]);
	});

	it('yields an empty projection when nothing matches', () => {
		expect(filterWorkspaces(items, { ...none, query: 'zzz' })).toEqual([]);
	});
});

describe('workspaceStatusChoices', () => {
	it('lists unique statuses in lifecycle order, extras sorted after', () => {
		const mixed = [
			workspace('a', { status: 'failed' }),
			workspace('b', { status: 'running' }),
			workspace('c', { status: 'quarantined' }),
			workspace('d', { status: 'running' }),
			workspace('e', { status: 'pending' }),
			workspace('f', { status: 'apologizing' }),
		];
		expect(workspaceStatusChoices(mixed)).toEqual([
			'pending',
			'running',
			'failed',
			'apologizing',
			'quarantined',
		]);
	});

	it('is empty for an empty list', () => {
		expect(workspaceStatusChoices([])).toEqual([]);
	});
});

describe('isWorkspaceFilterActive', () => {
	it('is only active when a filter actually narrows the list', () => {
		expect(isWorkspaceFilterActive(none)).toBe(false);
		expect(isWorkspaceFilterActive({ ...none, query: '   ' })).toBe(false);
		expect(isWorkspaceFilterActive({ ...none, query: 'a' })).toBe(true);
		expect(isWorkspaceFilterActive({ ...none, status: 'running' })).toBe(true);
		expect(isWorkspaceFilterActive({ ...none, hidePrebuilt: true })).toBe(true);
	});
});
