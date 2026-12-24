import type { QueryClient } from '@tanstack/svelte-query';
import { afterEach, describe, expect, it, vi } from 'vitest';

// The node test environment cannot load the svelte-query barrel's components.
vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));

const {
	appKeys,
	appsQueryOptions,
	appQueryOptions,
	createAppMutationOptions,
	deleteAppMutationOptions,
	invalidateAppQueries,
	updateAppMutationOptions,
} = await import('./apps');

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('app query keys and mutation wiring', () => {
	it('isolates list and detail caches by agent and slug', () => {
		expect(appKeys.list('agent-a')).toEqual(['workspace-apps', 'list', 'agent-a']);
		expect(appKeys.detail('agent-a', 'hub')).toEqual([
			'workspace-apps',
			'detail',
			'agent-a',
			'hub',
		]);
		expect(appKeys.detail('agent-a', 'hub')).not.toEqual(appKeys.detail('agent-b', 'hub'));
	});

	it('disables queries until their coordinates exist', () => {
		expect(appsQueryOptions(undefined).enabled).toBe(false);
		expect(appQueryOptions('agent-a', undefined).enabled).toBe(false);
		expect(appsQueryOptions('agent-a').enabled).toBe(true);
		expect(appQueryOptions('agent-a', 'hub').enabled).toBe(true);
	});

	it('uses the typed create, update, and delete mutation functions', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async (_input, init) =>
			init?.method === 'DELETE'
				? new Response(null, { status: 204 })
				: jsonResponse({ id: 'app-1', slug: 'hub' })
		);
		vi.stubGlobal('fetch', fetchMock);

		await createAppMutationOptions('agent-a').mutationFn({ slug: 'hub' });
		await updateAppMutationOptions('agent-a', 'hub').mutationFn({ hidden: true });
		await deleteAppMutationOptions('agent-a', 'hub').mutationFn();
		expect(fetchMock.mock.calls.map((call) => call[1]?.method)).toEqual([
			'POST',
			'PATCH',
			'DELETE',
		]);
		expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({ hidden: true });
	});

	it('refuses to issue a mutation without its coordinates', () => {
		expect(() => createAppMutationOptions(undefined).mutationFn({ slug: 'hub' })).toThrow(
			'Missing agent id'
		);
		expect(() => updateAppMutationOptions('agent-a', undefined).mutationFn({})).toThrow(
			'Missing app slug'
		);
		expect(() => deleteAppMutationOptions(undefined, 'hub').mutationFn()).toThrow(
			'Missing agent id'
		);
	});

	it('invalidates management and workspace projections after a write', async () => {
		const invalidateQueries = vi.fn().mockResolvedValue(undefined);
		const queryClient = { invalidateQueries } as unknown as QueryClient;

		await invalidateAppQueries(queryClient);
		expect(invalidateQueries).toHaveBeenCalledWith({ queryKey: appKeys.all });
		expect(invalidateQueries).toHaveBeenCalledWith({ queryKey: ['workspaces'] });
	});
});
