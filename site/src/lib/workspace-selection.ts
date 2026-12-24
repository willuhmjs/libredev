/**
 * Selection rules for the workspaces list.
 *
 * Selection is deliberately limited to rows that can be offered for a bulk
 * mutation. The server remains authoritative for action-specific RBAC and
 * token scopes; `can_update === false` is the list's explicit denial signal.
 */
export interface SelectableWorkspace {
	id: string;
	name: string;
	status: string;
	can_update?: boolean;
	deleting_at?: string;
}

/** A row is selectable only when it is not explicitly denied or transitioning away. */
export function canSelectWorkspace(workspace: SelectableWorkspace): boolean {
	return (
		workspace.can_update !== false &&
		workspace.status !== 'pending' &&
		workspace.status !== 'deleting' &&
		!workspace.deleting_at
	);
}

/** Toggle one row without mutating the caller's selection set. */
export function toggleWorkspaceSelection<T extends SelectableWorkspace>(
	selectedIds: ReadonlySet<string>,
	workspace: T
): Set<string> {
	const next = new Set(selectedIds);
	if (!canSelectWorkspace(workspace)) return next;
	if (next.has(workspace.id)) next.delete(workspace.id);
	else next.add(workspace.id);
	return next;
}

/**
 * Toggle select-all for the current filtered projection.
 *
 * Only eligible rows in `visibleItems` participate. Existing selections outside
 * that projection are left alone; the page clears selection when filters change
 * so a hidden row can never become an accidental bulk target.
 */
export function toggleSelectAllWorkspaces<T extends SelectableWorkspace>(
	visibleItems: readonly T[],
	selectedIds: ReadonlySet<string>
): Set<string> {
	const next = new Set(selectedIds);
	const eligible = visibleItems.filter(canSelectWorkspace);
	const allSelected = eligible.length > 0 && eligible.every((workspace) => next.has(workspace.id));

	// Also remove stale selections for rows that are now ineligible.
	for (const workspace of visibleItems) {
		if (!canSelectWorkspace(workspace)) next.delete(workspace.id);
	}
	for (const workspace of eligible) {
		if (allSelected) next.delete(workspace.id);
		else next.add(workspace.id);
	}
	return next;
}

/** Drop selections for rows that disappeared or became ineligible on refresh. */
export function pruneWorkspaceSelection<T extends SelectableWorkspace>(
	items: readonly T[],
	selectedIds: ReadonlySet<string>
): Set<string> {
	const available = new Map(items.map((workspace) => [workspace.id, workspace]));
	return new Set(
		[...selectedIds].filter((id) => {
			const workspace = available.get(id);
			return workspace !== undefined && canSelectWorkspace(workspace);
		})
	);
}

export function selectionIdsEqual(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
	return a.size === b.size && [...a].every((id) => b.has(id));
}

export interface WorkspaceSelectionState {
	all: boolean;
	some: boolean;
	eligibleCount: number;
}

/** Native-checkbox state for the filtered select-all control. */
export function workspaceSelectionState<T extends SelectableWorkspace>(
	visibleItems: readonly T[],
	selectedIds: ReadonlySet<string>
): WorkspaceSelectionState {
	const eligible = visibleItems.filter(canSelectWorkspace);
	const selectedCount = eligible.filter((workspace) => selectedIds.has(workspace.id)).length;
	return {
		all: eligible.length > 0 && selectedCount === eligible.length,
		some: selectedCount > 0,
		eligibleCount: eligible.length,
	};
}
