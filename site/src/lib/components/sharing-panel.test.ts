import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * Sharing panel picker lanes. The template lane must render the scoped
 * eligible-principals endpoint (`GET /templates/{id}/permissions/principals`
 * — restricted projection, update-gated) with honest loading/error/empty
 * states, while the workspace lane keeps the general directory reads and
 * never mounts the picker query. A read-only viewer must never see the
 * grant form (and thus never fire discovery).
 */

interface FakeQuery {
	data: unknown;
	error: unknown;
	isPending: boolean;
	isError: boolean;
}

function query(overrides: Partial<FakeQuery> = {}): FakeQuery {
	return { data: undefined, error: null, isPending: false, isError: false, ...overrides };
}

const mocks = vi.hoisted(() => ({
	permissions: query(),
	principals: query(),
	groups: query({ data: [] }),
	me: undefined as { id: string } | undefined,
	createdQueries: [] as { key: string[]; enabled: boolean }[],
}));

vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: (options: unknown) => options,
	createQuery: (factory: () => { queryKey: readonly unknown[]; enabled?: boolean }) => {
		const options = factory();
		const key = options.queryKey.map(String);
		// Hook order is stable, so every lane creates every query; what
		// differs is the `enabled` gate, which these tests pin.
		mocks.createdQueries.push({ key, enabled: options.enabled ?? true });
		if (key.includes('principals')) return mocks.principals;
		if (key.includes('permissions')) return mocks.permissions;
		if (key.includes('groups')) return mocks.groups;
		return query();
	},
	createMutation: () => ({
		mutateAsync: vi.fn(),
		error: null,
		isPending: false,
	}),
	useQueryClient: () => ({ setQueryData: vi.fn(), invalidateQueries: vi.fn() }),
}));

vi.mock('$app/stores', () => ({
	page: {
		subscribe: (run: (value: { data: { me: unknown } }) => void) => {
			run({ data: { me: mocks.me } });
			return () => {};
		},
	},
}));

import SharingPanel from './sharing-panel.svelte';

const TEMPLATE = {
	resource: 'template' as const,
	id: 'tpl-1',
	organizationId: 'org-1',
	resourceName: 'docker',
	noun: 'template',
};

function view(canManage: boolean, grants: unknown[] = []) {
	return {
		grants,
		can_manage: canManage,
		available_actions: ['read', 'update', 'delete'],
	};
}

beforeEach(() => {
	mocks.permissions = query({ data: view(true) });
	mocks.principals = query({ data: { items: [], next_cursor: null } });
	mocks.groups = query({ data: [] });
	mocks.me = undefined;
	mocks.createdQueries = [];
});

describe('template lane scoped picker', () => {
	it('renders the restricted projection rows and flags already-granted ones', () => {
		mocks.principals = query({
			data: {
				items: [
					{
						principal_type: 'user',
						principal_id: 'u1',
						name: 'alice',
						display_name: 'Alice Chen',
					},
					{
						principal_type: 'user',
						principal_id: 'me-1',
						name: 'me',
						display_name: 'Caller',
					},
					{
						principal_type: 'group',
						principal_id: 'g1',
						name: 'platform',
						display_name: 'Platform',
					},
				],
				next_cursor: null,
			},
		});
		mocks.me = { id: 'me-1' };
		mocks.permissions = query({
			data: view(true, [
				{
					principal_type: 'group',
					principal_id: 'g1',
					principal_name: 'platform',
					principal_display_name: 'Platform',
					actions: ['read'],
				},
			]),
		});
		const { body } = render(SharingPanel, { props: TEMPLATE });
		expect(body).toContain('Alice Chen');
		expect(body).toContain('@alice');
		expect(body).toContain('Already shared');
		// The caller never appears as a grant target.
		expect(body).not.toContain('@me<');
		// Discovery is live on the template lane.
		expect(
			mocks.createdQueries.some((q) => q.key.includes('principals') && q.enabled)
		).toBe(true);
	});

	it('shows an honest loading state while discovery runs', () => {
		mocks.principals = query({ isPending: true });
		const { body } = render(SharingPanel, { props: TEMPLATE });
		expect(body).toContain('Searching…');
		expect(body).toContain('role="status"');
	});

	it('surfaces the authority gate denial from discovery', () => {
		mocks.principals = query({
			isError: true,
			error: new Error('You do not have permission to update this template.'),
		});
		const { body } = render(SharingPanel, { props: TEMPLATE });
		expect(body).toContain('You do not have permission to update this template.');
		expect(body).toContain('role="alert"');
	});

	it('states emptiness instead of a blank picker', () => {
		const { body } = render(SharingPanel, { props: TEMPLATE });
		expect(body).toContain('no other active users to share with');
	});

	it('never mounts discovery for a read-only viewer', () => {
		mocks.permissions = query({ data: view(false) });
		const { body } = render(SharingPanel, { props: TEMPLATE });
		expect(body).toContain('You can view these permissions but not change them');
		expect(body).not.toContain('Grant access');
		// The picker query exists (stable hook order) but stays disabled,
		// so discovery never fires without managing authority.
		expect(
			mocks.createdQueries.some((q) => q.key.includes('principals') && q.enabled)
		).toBe(false);
		expect(body).not.toContain('Searching');
	});
});

describe('workspace lane keeps the general directory reads', () => {
	it('does not wire the scoped picker into the workspace panel', () => {
		const { body } = render(SharingPanel, {
			props: {
				resource: 'workspace',
				id: 'ws-1',
				organizationId: 'org-1',
				resourceName: 'dev',
				noun: 'workspace',
			},
		});
		expect(body).toContain('Grant access');
		expect(
			mocks.createdQueries.some((q) => q.key.includes('principals') && q.enabled)
		).toBe(false);
		// The organization group list stays the workspace lane's source.
		expect(mocks.createdQueries.some((q) => q.key[0] === 'groups' && q.enabled)).toBe(true);
	});
});
