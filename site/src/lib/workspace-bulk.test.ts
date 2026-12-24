import { describe, expect, it, vi } from 'vitest';
import {
	runWorkspaceBulkAction,
	workspacesForBulkAction,
	WORKSPACE_BULK_CONCURRENCY,
} from './workspace-bulk';
import type { SelectableWorkspace } from './workspace-selection';

function workspace(id: string, status = 'stopped'): SelectableWorkspace {
	return { id, name: id, status };
}

describe('workspacesForBulkAction', () => {
	it('targets only meaningful start and stop rows and excludes denied rows', () => {
		const items = [
			workspace('stopped', 'stopped'),
			workspace('running', 'running'),
			workspace('failed', 'failed'),
			{ ...workspace('denied', 'stopped'), can_update: false },
		];
		expect(workspacesForBulkAction(items, 'start').map((item) => item.id)).toEqual(['stopped']);
		expect(workspacesForBulkAction(items, 'stop').map((item) => item.id)).toEqual(['running']);
		expect(workspacesForBulkAction(items, 'delete').map((item) => item.id)).toEqual([
			'stopped',
			'running',
			'failed',
		]);
	});
});

describe('runWorkspaceBulkAction', () => {
	it('never exceeds the requested concurrency and runs every item once', async () => {
		const items = Array.from({ length: 7 }, (_, index) => workspace(`ws-${index}`));
		let active = 0;
		let maximum = 0;
		const action = vi.fn(async () => {
			active += 1;
			maximum = Math.max(maximum, active);
			await new Promise((resolve) => setTimeout(resolve, 2));
			active -= 1;
		});

		const results = await runWorkspaceBulkAction(items, action, 2);
		expect(action).toHaveBeenCalledTimes(items.length);
		expect(maximum).toBe(2);
		expect(results.every((result) => result.ok)).toBe(true);
		expect(WORKSPACE_BULK_CONCURRENCY).toBeGreaterThan(0);
	});

	it('uses the safe default for an invalid concurrency value', async () => {
		const items = Array.from({ length: 8 }, (_, index) => workspace(`ws-${index}`));
		let active = 0;
		let maximum = 0;
		await runWorkspaceBulkAction(
			items,
			async () => {
				active += 1;
				maximum = Math.max(maximum, active);
				await new Promise((resolve) => setTimeout(resolve, 2));
				active -= 1;
			},
			Number.POSITIVE_INFINITY
		);
		expect(maximum).toBeLessThanOrEqual(WORKSPACE_BULK_CONCURRENCY);
	});

	it('reports partial failures in input order and continues after rejection', async () => {
		const items = [workspace('one'), workspace('two'), workspace('three')];
		const results = await runWorkspaceBulkAction(items, async (item) => {
			if (item.id === 'two') throw new Error('RBAC denied');
		});

		expect(results.map((result) => [result.workspace.id, result.ok])).toEqual([
			['one', true],
			['two', false],
			['three', true],
		]);
		expect(results[1].error).toBe('RBAC denied');
		expect(results[0].error).toBeNull();
	});

	it('preserves API-style error messages for per-item reporting', async () => {
		const [result] = await runWorkspaceBulkAction([workspace('denied')], () =>
			Promise.reject({ message: 'You do not have permission to start this workspace.' })
		);
		expect(result.ok).toBe(false);
		expect(result.error).toBe('You do not have permission to start this workspace.');
	});

	it('handles an empty selection without calling the action', async () => {
		const action = vi.fn();
		await expect(runWorkspaceBulkAction([], action)).resolves.toEqual([]);
		expect(action).not.toHaveBeenCalled();
	});
});
