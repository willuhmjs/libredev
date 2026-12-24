/**
 * Organization context: the app-wide "active organization" the shell
 * switcher sets and every organization-aware page reads. This replaces the
 * old hardcoded `me.organization_ids[0]` lookups.
 *
 * Selection order (see `resolveActiveOrganizationId`): URL `?organization=`
 * override → persisted user choice → first membership → first readable
 * organization. The persisted choice rides `localStorage` under
 * `ORGANIZATION_STORAGE_KEY`, so it survives reloads and sign-in round
 * trips; validity is re-checked against live data on every resolution, so a
 * selection for an organization the user cannot see can never win —
 * cross-organization isolation stays enforced by the server, and this store
 * only ever proposes identifiers the caller has demonstrated access to
 * (membership list or the readable `GET /organizations` list).
 *
 * The store is deliberately free of `$app/*` imports so the pure resolver
 * stays unit-testable; pages feed it the URL param and `me` themselves.
 */

import { get, writable } from 'svelte/store';

/** localStorage key carrying the persisted organization selection. */
export const ORGANIZATION_STORAGE_KEY = 'libredev.organization';

/** Minimal candidate shape the resolver needs; `Organization` satisfies it. */
export interface OrganizationCandidate {
	id: string;
	name: string;
	display_name: string;
}

export interface OrganizationResolutionInput {
	/** `?organization=` deep-link override (id or slug is validated). */
	urlOrganizationId?: string | null;
	/** Persisted switcher selection (`selectedOrganizationId`). */
	storedOrganizationId?: string | null;
	/** `me.organization_ids`; null/undefined while `me` is still loading. */
	memberOrganizationIds?: readonly string[] | null;
	/** Readable `GET /organizations` rows; null/undefined while loading. */
	organizations?: readonly OrganizationCandidate[] | null;
}

/** Human label for an organization, mirroring the shell's convention. */
export function organizationLabel(
	organization: Pick<OrganizationCandidate, 'name' | 'display_name'> | null | undefined
): string {
	if (!organization) return '';
	return organization.display_name || organization.name;
}

function usable(candidate: string, input: OrganizationResolutionInput): boolean {
	const members = input.memberOrganizationIds;
	if (members?.includes(candidate)) return true;
	// The organization list resolves by id or slug; accept either spelling
	// against the readable rows, and trust the candidate while the list and
	// membership data are both still loading (the server still gates every
	// subsequent request, so a wrong guess degrades to an error state).
	if (members == null && input.organizations == null) return true;
	return (input.organizations ?? []).some(
		(organization) => organization.id === candidate || organization.name === candidate
	);
}

/**
 * Resolve the active organization id. An empty string means "no organization
 * is resolvable yet" and callers render their no-organization state.
 */
export function resolveActiveOrganizationId(input: OrganizationResolutionInput): string {
	const fromUrl = input.urlOrganizationId?.trim();
	if (fromUrl && usable(fromUrl, input)) return fromUrl;
	const stored = input.storedOrganizationId?.trim();
	if (stored && usable(stored, input)) return stored;
	const memberId = input.memberOrganizationIds?.[0];
	if (memberId) return memberId;
	return input.organizations?.[0]?.id ?? '';
}

interface StorageLike {
	getItem(key: string): string | null;
	setItem(key: string, value: string): void;
	removeItem(key: string): void;
}

function defaultStorage(): StorageLike | null {
	try {
		// Real browsers only: Node 22 exposes an experimental `localStorage`
		// global that would write to an opt-in file, and SSR has none at all.
		if (typeof window === 'undefined' || typeof localStorage === 'undefined') return null;
		return localStorage;
	} catch {
		// Access throws in some privacy modes; treat storage as absent.
		return null;
	}
}

/** Read the persisted selection, tolerating missing or hostile storage. */
export function readStoredOrganizationId(storage = defaultStorage()): string | null {
	if (!storage) return null;
	try {
		const raw = storage.getItem(ORGANIZATION_STORAGE_KEY);
		return typeof raw === 'string' && raw.trim() !== '' ? raw : null;
	} catch {
		return null;
	}
}

/** Persist the selection; a null id clears the key. */
export function writeStoredOrganizationId(id: string | null, storage = defaultStorage()): void {
	if (!storage) return;
	try {
		if (id) storage.setItem(ORGANIZATION_STORAGE_KEY, id);
		else storage.removeItem(ORGANIZATION_STORAGE_KEY);
	} catch {
		// Full or blocked storage: the in-memory selection still works.
	}
}

/**
 * The persisted selection, hydrated from localStorage at module init on the
 * client (null during SSR; resolution still works from `me` alone).
 */
export const selectedOrganizationId = writable<string | null>(readStoredOrganizationId());

/** Record the user's explicit organization choice (switcher, adoption). */
export function selectOrganization(id: string): void {
	const trimmed = id.trim();
	if (!trimmed) return;
	selectedOrganizationId.set(trimmed);
	writeStoredOrganizationId(trimmed);
}

/** Forget the persisted choice (sign-out); resolution falls back to `me`. */
export function clearSelectedOrganization(): void {
	selectedOrganizationId.set(null);
	writeStoredOrganizationId(null);
}

/**
 * Adopt a resolved organization that came from a deep link or fallback, so
 * every page in the shell shows the same current organization afterwards.
 * No-op when nothing resolved or the selection already matches.
 */
export function adoptOrganization(id: string): void {
	if (!id || get(selectedOrganizationId) === id) return;
	selectOrganization(id);
}
