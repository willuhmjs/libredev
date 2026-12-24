/**
 * Pure logic behind the bulk version-cleanup panel
 * (`templates/[name]/versions`). The server owns the eligibility predicate
 * (`templates/lifecycle.rs` + `store.rs::cleanup_versions_on`): a version is
 * archived only when it is unarchived, is not the template's active version,
 * and no live workspace consumes it through its NEWEST build, optionally
 * restricted to failed imports. The UI cannot evaluate the newest-build rule
 * from the versions list, so everything here is an informational preview
 * (upper bound) — the confirmation copy always tells the operator the server
 * decides the final set, and the result projection is built from the
 * authoritative reply, never from the preview.
 */

import type {
	CleanupTemplateVersionsResult,
	TemplateRecord,
	TemplateVersionRecord,
} from './api/templates';

export type CleanupMode = 'all-unused' | 'failed-only';

/**
 * Preview upper bound: unarchived versions that are not the active version.
 * Newest-build consumers may still appear here; the server keeps them.
 */
export function cleanupCandidates(
	template: TemplateRecord,
	versions: TemplateVersionRecord[]
): TemplateVersionRecord[] {
	return versions.filter(
		(version) => !version.archived && version.id !== template.active_version_id
	);
}

/** Preview for `failed-only` mode: the candidates whose import failed. */
export function failedCleanupCandidates(
	template: TemplateRecord,
	versions: TemplateVersionRecord[]
): TemplateVersionRecord[] {
	return cleanupCandidates(template, versions).filter((version) => version.job_status === 'failed');
}

/** Preview count for the mode the operator is about to run. */
export function cleanupPreviewCount(
	template: TemplateRecord,
	versions: TemplateVersionRecord[],
	mode: CleanupMode
): number {
	return mode === 'failed-only'
		? failedCleanupCandidates(template, versions).length
		: cleanupCandidates(template, versions).length;
}

/** Human name of the sweep mode for labels and the confirmation dialog. */
export function cleanupModeLabel(mode: CleanupMode): string {
	return mode === 'failed-only' ? 'failed imports only' : 'all unused versions';
}

/** Destructive-action label; always states what the click will archive. */
export function cleanupConfirmLabel(mode: CleanupMode, previewCount: number): string {
	const noun = previewCount === 1 ? 'version' : 'versions';
	return `Archive ${previewCount} ${noun} (${cleanupModeLabel(mode)})`;
}

/**
 * Success projection for the committed sweep. Built from the server reply
 * (the authoritative changed set); version names resolve through the listed
 * rows, falling back to the raw id for anything the page has not loaded.
 */
export function cleanupResultMessage(
	result: CleanupTemplateVersionsResult,
	versions: TemplateVersionRecord[]
): string {
	const ids = result.archived_version_ids;
	if (ids.length === 0) {
		return 'Nothing to archive — every version is still in use, active, or already archived.';
	}
	const names = ids.map((id) => versions.find((version) => version.id === id)?.name || id);
	const noun = ids.length === 1 ? 'version' : 'versions';
	return `Archived ${ids.length} ${noun}: ${names.join(', ')}.`;
}
