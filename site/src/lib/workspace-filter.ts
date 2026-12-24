/**
 * Client-side filtering for the workspace list.
 *
 * `GET /workspaces` ignores search/status filters (spec 16 exposes only
 * pagination plus exact owner/name), so search, status, and the prebuild
 * toggle are one composed client-side projection over the fetched page.
 * Kept as a pure function so the composition is unit-testable without a DOM.
 */

/** The subset of `WorkspaceView` the list filter reads. */
export interface FilterableWorkspace {
	name: string;
	template_name: string;
	status: string;
	is_prebuild: boolean;
	owner: { username: string };
}

export interface WorkspaceFilterState {
	/** Free-text substring, matched against name, owner, and template. */
	query: string;
	/** Exact workspace status, or `''` for "all statuses". */
	status: string;
	/** Drop unclaimed prebuild pool members. */
	hidePrebuilt: boolean;
}

/** Lifecycle order the status dropdown follows; unknown values sort last. */
const STATUS_ORDER: readonly string[] = [
	'pending',
	'starting',
	'running',
	'stopping',
	'stopped',
	'deleting',
	'deleted',
	'failed',
	'canceling',
	'canceled',
	'unknown',
];

/** True when any filter narrows the list away from "everything". */
export function isWorkspaceFilterActive(filter: WorkspaceFilterState): boolean {
	return filter.query.trim() !== '' || filter.status !== '' || filter.hidePrebuilt;
}

/** Apply all three filters conjunctively; order-preserving. */
export function filterWorkspaces<T extends FilterableWorkspace>(
	items: readonly T[],
	filter: WorkspaceFilterState
): T[] {
	const needle = filter.query.trim().toLowerCase();
	return items.filter((workspace) => {
		if (filter.hidePrebuilt && workspace.is_prebuild) return false;
		if (filter.status && workspace.status !== filter.status) return false;
		if (needle === '') return true;
		return [workspace.name, workspace.owner.username, workspace.template_name].some((field) =>
			field.toLowerCase().includes(needle)
		);
	});
}

/** Unique statuses present in `items`, in lifecycle order plus sorted extras. */
export function workspaceStatusChoices(items: readonly FilterableWorkspace[]): string[] {
	const present = new Set(items.map((workspace) => workspace.status));
	const known = STATUS_ORDER.filter((status) => present.has(status));
	const extras = [...present].filter((status) => !STATUS_ORDER.includes(status)).sort();
	return [...known, ...extras];
}
