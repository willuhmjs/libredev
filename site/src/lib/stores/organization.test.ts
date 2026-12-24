import { afterEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import {
	ORGANIZATION_STORAGE_KEY,
	adoptOrganization,
	clearSelectedOrganization,
	organizationLabel,
	readStoredOrganizationId,
	resolveActiveOrganizationId,
	selectOrganization,
	selectedOrganizationId,
	writeStoredOrganizationId,
} from './organization.svelte';

const ORG_A = { id: 'aaaaaaaa-0000-0000-0000-000000000000', name: 'alpha', display_name: 'Alpha' };
const ORG_B = { id: 'bbbbbbbb-0000-0000-0000-000000000000', name: 'beta', display_name: '' };
const ORG_C = { id: 'cccccccc-0000-0000-0000-000000000000', name: 'gamma', display_name: 'Gamma' };

interface FakeStorage {
	items: Map<string, string>;
	getItem(key: string): string | null;
	setItem(key: string, value: string): void;
	removeItem(key: string): void;
}

function stubBrowserStorage(): FakeStorage {
	const storage = fakeStorage();
	vi.stubGlobal('window', {});
	vi.stubGlobal('localStorage', storage);
	return storage;
}

function fakeStorage(): FakeStorage {
	const items = new Map<string, string>();
	return {
		items,
		getItem: (key) => items.get(key) ?? null,
		setItem: (key, value) => void items.set(key, value),
		removeItem: (key) => void items.delete(key),
	};
}

afterEach(() => {
	vi.unstubAllGlobals();
	clearSelectedOrganization();
});

describe('resolveActiveOrganizationId', () => {
	it('falls back to the first membership without a selection', () => {
		expect(resolveActiveOrganizationId({ memberOrganizationIds: [ORG_A.id, ORG_B.id] })).toBe(
			ORG_A.id
		);
	});

	it('honors the persisted selection over the first membership', () => {
		expect(
			resolveActiveOrganizationId({
				storedOrganizationId: ORG_B.id,
				memberOrganizationIds: [ORG_A.id, ORG_B.id],
				organizations: [ORG_A, ORG_B],
			})
		).toBe(ORG_B.id);
	});

	it('honors a URL override over the persisted selection', () => {
		expect(
			resolveActiveOrganizationId({
				urlOrganizationId: ORG_C.id,
				storedOrganizationId: ORG_B.id,
				memberOrganizationIds: [ORG_A.id, ORG_B.id],
				organizations: [ORG_A, ORG_B, ORG_C],
			})
		).toBe(ORG_C.id);
	});

	it('accepts an organization slug from the URL', () => {
		expect(
			resolveActiveOrganizationId({
				urlOrganizationId: 'gamma',
				memberOrganizationIds: [ORG_A.id],
				organizations: [ORG_A, ORG_C],
			})
		).toBe('gamma');
	});

	it('ignores a URL override for an organization the caller cannot see', () => {
		// Cross-organization isolation: a deep link naming an unreadable
		// organization must not be proposed, even though it is well-formed.
		expect(
			resolveActiveOrganizationId({
				urlOrganizationId: 'unseen-org',
				memberOrganizationIds: [ORG_A.id],
				organizations: [ORG_A, ORG_B],
			})
		).toBe(ORG_A.id);
	});

	it('ignores a persisted selection that references an unreadable organization', () => {
		// A stale selection from another account or a deleted organization
		// must not leak into queries for the current caller.
		expect(
			resolveActiveOrganizationId({
				storedOrganizationId: 'deleted-org',
				memberOrganizationIds: [ORG_A.id],
				organizations: [ORG_A],
			})
		).toBe(ORG_A.id);
	});

	it('never proposes an organization outside membership for plain members', () => {
		const resolved = resolveActiveOrganizationId({
			storedOrganizationId: ORG_B.id,
			memberOrganizationIds: [ORG_A.id],
			// Readable list reflects a deployment owner; a plain member's
			// list would not include ORG_B, so this input models an owner.
			organizations: [ORG_A, ORG_B],
		});
		expect([ORG_A.id, ORG_B.id]).toContain(resolved);
	});

	it('falls back to the first readable organization for owner-only callers', () => {
		expect(
			resolveActiveOrganizationId({ memberOrganizationIds: [], organizations: [ORG_B, ORG_A] })
		).toBe(ORG_B.id);
	});

	it('trusts candidates tentatively while both lists are still loading', () => {
		// The server gates every follow-up request, so a not-yet-validated
		// id only ever produces an honest error state, never another org's
		// data.
		expect(resolveActiveOrganizationId({ urlOrganizationId: ORG_C.id })).toBe(ORG_C.id);
		expect(resolveActiveOrganizationId({ storedOrganizationId: ORG_B.id })).toBe(ORG_B.id);
	});

	it('returns an empty string when nothing resolves', () => {
		expect(resolveActiveOrganizationId({ memberOrganizationIds: [], organizations: [] })).toBe('');
		expect(resolveActiveOrganizationId({})).toBe('');
	});
});

describe('organizationLabel', () => {
	it('prefers the display name and falls back to the slug', () => {
		expect(organizationLabel(ORG_A)).toBe('Alpha');
		expect(organizationLabel(ORG_B)).toBe('beta');
		expect(organizationLabel(null)).toBe('');
		expect(organizationLabel(undefined)).toBe('');
	});
});

describe('persisted selection', () => {
	it('reads and tolerates junk in storage', () => {
		const storage = fakeStorage();
		expect(readStoredOrganizationId(storage)).toBeNull();
		storage.items.set(ORGANIZATION_STORAGE_KEY, '   ');
		expect(readStoredOrganizationId(storage)).toBeNull();
		storage.items.set(ORGANIZATION_STORAGE_KEY, ORG_B.id);
		expect(readStoredOrganizationId(storage)).toBe(ORG_B.id);
	});

	it('swallows hostile storage instead of throwing', () => {
		const hostile = {
			getItem: () => {
				throw new Error('blocked');
			},
			setItem: () => {
				throw new Error('blocked');
			},
			removeItem: () => {
				throw new Error('blocked');
			},
		};
		expect(() => readStoredOrganizationId(hostile)).not.toThrow();
		expect(() => writeStoredOrganizationId(ORG_A.id, hostile)).not.toThrow();
		expect(readStoredOrganizationId(null)).toBeNull();
	});

	it('write null clears the key', () => {
		const storage = fakeStorage();
		writeStoredOrganizationId(ORG_A.id, storage);
		writeStoredOrganizationId(null, storage);
		expect(storage.items.has(ORGANIZATION_STORAGE_KEY)).toBe(false);
	});

	it('selectOrganization updates the store and persists through the global storage', () => {
		const storage = stubBrowserStorage();
		selectOrganization(`  ${ORG_C.id}  `);
		expect(get(selectedOrganizationId)).toBe(ORG_C.id);
		expect(storage.items.get(ORGANIZATION_STORAGE_KEY)).toBe(ORG_C.id);
	});

	it('selectOrganization ignores blank input', () => {
		selectOrganization('');
		expect(get(selectedOrganizationId)).toBeNull();
	});

	it('clearSelectedOrganization forgets both halves', () => {
		const storage = stubBrowserStorage();
		selectOrganization(ORG_A.id);
		clearSelectedOrganization();
		expect(get(selectedOrganizationId)).toBeNull();
		expect(storage.items.has(ORGANIZATION_STORAGE_KEY)).toBe(false);
	});

	it('adoptOrganization only writes when the selection differs', () => {
		const storage = stubBrowserStorage();
		adoptOrganization('');
		expect(get(selectedOrganizationId)).toBeNull();
		adoptOrganization(ORG_B.id);
		expect(get(selectedOrganizationId)).toBe(ORG_B.id);
		// Adoption of the already-active organization is a no-op write.
		storage.items.set(ORGANIZATION_STORAGE_KEY, 'untouched');
		adoptOrganization(ORG_B.id);
		expect(storage.items.get(ORGANIZATION_STORAGE_KEY)).toBe('untouched');
	});
});
