import type { SelectableWorkspace } from './workspace-selection';
import { canSelectWorkspace } from './workspace-selection';

export type WorkspaceBulkAction = 'start' | 'stop' | 'delete';

/** Keep request fan-out bounded even when a large list is selected. */
export const WORKSPACE_BULK_CONCURRENCY = 3;

export interface BulkActionResult<T extends SelectableWorkspace> {
	workspace: T;
	ok: boolean;
	error: string | null;
}

/** Select only rows for which the requested lifecycle action is meaningful. */
export function workspacesForBulkAction<T extends SelectableWorkspace>(
	items: readonly T[],
	action: WorkspaceBulkAction
): T[] {
	return items.filter((workspace) => {
		if (!canSelectWorkspace(workspace)) return false;
		if (action === 'start') return workspace.status === 'stopped';
		if (action === 'stop') return workspace.status === 'running';
		return true;
	});
}

function errorMessage(error: unknown): string {
	if (error instanceof Error && error.message) return error.message;
	if (typeof error === 'string' && error) return error;
	if (typeof error === 'object' && error !== null && 'message' in error) {
		const message = (error as { message?: unknown }).message;
		if (typeof message === 'string' && message) return message;
	}
	return 'The request failed.';
}

function workerCount(requested: number, itemCount: number): number {
	const concurrency =
		Number.isFinite(requested) && requested > 0
			? Math.floor(requested)
			: WORKSPACE_BULK_CONCURRENCY;
	return Math.min(Math.max(1, concurrency), itemCount);
}

/**
 * Run one authorized operation per item with a small worker pool.
 *
 * A rejected operation is recorded on that item and does not cancel the other
 * workers. Results retain input order, making partial failures straightforward
 * to render and retry without hiding successful requests.
 */
export async function runWorkspaceBulkAction<T extends SelectableWorkspace>(
	items: readonly T[],
	action: (workspace: T) => Promise<unknown> | unknown,
	concurrency = WORKSPACE_BULK_CONCURRENCY
): Promise<BulkActionResult<T>[]> {
	if (items.length === 0) return [];

	const results = new Array<BulkActionResult<T> | undefined>(items.length);
	let nextIndex = 0;
	const count = workerCount(concurrency, items.length);

	async function worker(): Promise<void> {
		while (nextIndex < items.length) {
			const index = nextIndex++;
			const workspace = items[index];
			try {
				await action(workspace);
				results[index] = { workspace, ok: true, error: null };
			} catch (error) {
				results[index] = { workspace, ok: false, error: errorMessage(error) };
			}
		}
	}

	await Promise.all(Array.from({ length: count }, () => worker()));
	return results as BulkActionResult<T>[];
}
