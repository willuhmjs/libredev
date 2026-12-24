import { describe, expect, it } from 'vitest';
import {
	canSelectWorkspace,
	pruneWorkspaceSelection,
	selectionIdsEqual,
	toggleSelectAllWorkspaces,
	toggleWorkspaceSelection,
	workspaceSelectionState,
	type SelectableWorkspace,
} from './workspace-selection';
import { filterWorkspaces } from './workspace-filter';

function workspace(id: string, overrides: Partial<SelectableWorkspace> = {}): SelectableWorkspace {
	return {
		id,
		name: id,
		status: 'running',
		...overrides,
	};
}

const rows = [
	workspace('alpha', { status: 'stopped' }),
	workspace('beta'),
	workspace('denied', { can_update: false }),
	workspace('pending', { status: 'pending' }),
	workspace('deleting', { status: 'deleting' }),
];

describe('workspace selection', () => {
	it('toggles an eligible row without mutating the previous set', () => {
		const original = new Set<string>();
		const selected = toggleWorkspaceSelection(original, rows[0]);
		expect([...selected]).toEqual(['alpha']);
		expect(original.size).toBe(0);
		expect([...toggleWorkspaceSelection(selected, rows[0])]).toEqual([]);
	});

	it('does not select RBAC-denied or transition rows', () => {
		expect(canSelectWorkspace(rows[2])).toBe(false);
		expect(canSelectWorkspace(rows[3])).toBe(false);
		expect(canSelectWorkspace(rows[4])).toBe(false);
		expect([...toggleWorkspaceSelection(new Set(), rows[2])]).toEqual([]);
	});

	it('select-all uses only eligible rows in the current filtered projection', () => {
		const filtered = filterWorkspaces(
			rows.map((row) => ({
				...row,
				template_name: 'docker',
				is_prebuild: false,
				owner: { username: 'ada' },
			})),
			{ query: 'alpha', status: '', hidePrebuilt: false }
		);
		const selected = toggleSelectAllWorkspaces(filtered, new Set());
		expect([...selected]).toEqual(['alpha']);

		// A different filter is a new interaction context, not a hidden bulk target.
		const nextProjection = filterWorkspaces(
			rows.map((row) => ({
				...row,
				template_name: 'docker',
				is_prebuild: false,
				owner: { username: 'ada' },
			})),
			{ query: 'beta', status: '', hidePrebuilt: false }
		);
		expect([...pruneWorkspaceSelection(nextProjection, selected)]).toEqual([]);
	});

	it('select-all selects all eligible visible rows and toggles them off together', () => {
		const first = toggleSelectAllWorkspaces(rows, new Set());
		expect([...first].sort()).toEqual(['alpha', 'beta']);
		const second = toggleSelectAllWorkspaces(rows, first);
		expect(second.size).toBe(0);
	});

	it('reports none, mixed, and all select-all states', () => {
		expect(workspaceSelectionState(rows, new Set())).toEqual({
			all: false,
			some: false,
			eligibleCount: 2,
		});
		expect(workspaceSelectionState(rows, new Set(['alpha']))).toMatchObject({
			all: false,
			some: true,
		});
		expect(workspaceSelectionState(rows, new Set(['alpha', 'beta']))).toMatchObject({
			all: true,
			some: true,
		});
	});

	it('prunes rows that disappeared or became RBAC-denied on refresh', () => {
		const selected = new Set(['alpha', 'beta', 'missing']);
		const refreshed = [workspace('alpha'), workspace('beta', { can_update: false })];
		const pruned = pruneWorkspaceSelection(refreshed, selected);
		expect([...pruned]).toEqual(['alpha']);
		expect(selectionIdsEqual(pruned, new Set(['alpha']))).toBe(true);
	});
});
