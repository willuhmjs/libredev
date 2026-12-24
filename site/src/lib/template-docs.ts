/** Resolve documentation from the template's active version, never its newest row. */
export function findActiveTemplateVersion<T extends { id: string }>(
	activeVersionId: string | null | undefined,
	versions: readonly T[] | undefined
): T | undefined {
	if (!activeVersionId) return undefined;
	return versions?.find((version) => version.id === activeVersionId);
}
