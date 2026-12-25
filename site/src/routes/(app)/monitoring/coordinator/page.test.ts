import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '$lib/api/client';
import type { CoordinatorDebugSnapshot } from '$lib/api/coordinator';

const mocks = vi.hoisted(() => ({
	coordinator: {
		data: undefined as unknown,
		error: null as unknown,
		isPending: true,
		isError: false,
		isFetching: false,
		refetch: vi.fn(),
	},
}));

vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: (options: unknown) => options,
	createQuery: (factory: () => unknown) => {
		factory();
		return mocks.coordinator;
	},
}));
vi.mock('$app/paths', () => ({ resolve: (path: string) => path }));

import CoordinatorPage from './+page.svelte';

function loaded(data: CoordinatorDebugSnapshot): void {
	mocks.coordinator.data = data;
	mocks.coordinator.error = null;
	mocks.coordinator.isPending = false;
	mocks.coordinator.isError = false;
}

function failed(error: unknown): void {
	mocks.coordinator.data = undefined;
	mocks.coordinator.error = error;
	mocks.coordinator.isPending = false;
	mocks.coordinator.isError = true;
}

beforeEach(() => {
	mocks.coordinator.data = undefined;
	mocks.coordinator.error = null;
	mocks.coordinator.isPending = true;
	mocks.coordinator.isError = false;
	mocks.coordinator.isFetching = false;
});

describe('mesh coordinator monitoring view', () => {
	it('announces loading without presenting an empty mesh', () => {
		const body = render(CoordinatorPage).body;
		expect(body).toContain('Loading mesh coordinator…');
		expect(body).toContain('role="status"');
		expect(body).not.toContain('No mesh peers or authorized tunnels');
	});

	it('renders accessible read-only nodes and tunnels without endpoint canaries', () => {
		loaded({
			nodes: [
				{
					node_id: 'node-live',
					status: 'live',
					endpoints: [
						'https://user:CANARY_USERINFO@mesh.example:443/CANARY_PATH?token=CANARY_QUERY',
						'host.example:51820?token=CANARY_QUERY',
						'CANARY_SESSION_NONCE',
					],
				},
				{ node_id: 'node-lost', status: 'lost', endpoints: [] },
			],
			tunnels: [{ source_node_id: 'node-live', destination_node_id: 'node-lost' }],
		});
		const body = render(CoordinatorPage).body;

		expect(body).toContain('read-only');
		expect(body).toContain('Mesh nodes');
		expect(body).toContain('node-live');
		expect(body).toContain('node-lost');
		expect(body).toContain('data-status="live"');
		expect(body).toContain('data-status="lost"');
		expect(body).toContain('https://mesh.example:443');
		expect(body).toContain('host.example:51820');
		expect(body).toContain('[redacted]');
		expect(body).toContain('Authorized tunnel pairs');
		expect(body).toContain('Live and lost mesh coordinator nodes');
		expect(body).not.toContain('CANARY');
		expect(body).not.toContain('<form');
	});

	it('distinguishes an available empty mesh from loading and unavailable', () => {
		loaded({ nodes: [], tunnels: [] });
		const body = render(CoordinatorPage).body;
		expect(body).toContain('No mesh peers or authorized tunnels');
		expect(body).toContain('coordinator is available');
		expect(body).toContain('role="status"');
		expect(body).not.toContain('Loading mesh coordinator…');
		expect(body).not.toContain('Mesh coordinator unavailable');
	});

	it('explains unavailable mesh separately from an empty success', () => {
		failed(new ApiError(503, { message: 'CANARY_ERROR_BODY' }));
		const body = render(CoordinatorPage).body;
		expect(body).toContain('Mesh coordinator unavailable');
		expect(body).toContain('HTTP 503');
		expect(body).toContain('not an available empty mesh');
		expect(body).toContain('role="alert"');
		expect(body).not.toContain('No mesh peers or authorized tunnels');
		expect(body).not.toContain('CANARY_ERROR_BODY');
	});

	it('explains forbidden access with the deployment-read requirement', () => {
		failed(new ApiError(403, { message: 'Forbidden' }));
		const body = render(CoordinatorPage).body;
		expect(body).toContain('Coordinator access is forbidden');
		expect(body).toContain('Deployment read permission');
		expect(body).toContain('role="alert"');
		expect(body).not.toContain('Mesh coordinator unavailable');
	});

	it('shows a generic error without echoing the response body', () => {
		failed(new ApiError(500, { message: 'CANARY_ERROR_BODY' }));
		const body = render(CoordinatorPage).body;
		expect(body).toContain('Could not load mesh coordinator');
		expect(body).toContain('HTTP 500');
		expect(body).toContain('Try again later');
		expect(body).not.toContain('CANARY_ERROR_BODY');
	});
});
