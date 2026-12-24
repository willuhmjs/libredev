/**
 * Gate for the workspace delete confirmation dialog.
 *
 * Deletion enqueues a tear-down build and cannot be undone from the UI, so
 * the dialog demands the exact workspace name. The comparison is literal —
 * no trimming, no case folding: workspace names are already lowercase
 * `[a-z0-9-]` (see `WORKSPACE_NAME_PATTERN`), so any whitespace or casing
 * difference is a mistyped confirmation, not a confirmed one.
 */
export function deleteConfirmationMatches(
	input: string,
	workspaceName: string | null | undefined
): boolean {
	if (typeof workspaceName !== 'string' || workspaceName.length === 0) return false;
	return input === workspaceName;
}

/** Multiple-row deletion uses an exact decimal count rather than a prefix or trim. */
export function deleteCountConfirmationMatches(input: string, count: number): boolean {
	return Number.isInteger(count) && count > 0 && input === String(count);
}

/**
 * Single-workspace deletion requires its exact name; bulk deletion requires the
 * exact selected count. Both comparisons are literal and case/whitespace sensitive.
 */
export function bulkDeleteConfirmationMatches(
	input: string,
	workspaces: readonly { name: string }[]
): boolean {
	if (workspaces.length === 1) return deleteConfirmationMatches(input, workspaces[0]?.name);
	return deleteCountConfirmationMatches(input, workspaces.length);
}
