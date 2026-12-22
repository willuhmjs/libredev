import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	claimPrebuild,
	deletePrebuildPool,
	listPrebuildPools,
	listPrebuildPoolStatuses,
	prebuildPoolHealth,
	putPrebuildPool,
} from './prebuilds';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function pool(overrides: Record<string, unknown> = {}) {
	return {
		id: 'pool-id',
		template_id: 'tpl-id',
		preset_id: 'preset-id',
		min_ready: 2,
		max_ready: 5,
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-02T00:00:00Z',
		...overrides,
	};
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('prebuild pool CRUD wire shapes', () => {
	it('lists pools as a plain uncursored array', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([pool()]));
		vi.stubGlobal('fetch', fetchMock);

		await expect(listPrebuildPools('tpl id')).resolves.toMatchObject([{ id: 'pool-id' }]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl%20id/prebuild-pools');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});

	it('reads reconciler status through the status sub-route', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{
					pool_id: 'pool-id',
					preset_id: 'preset-id',
					preset_name: 'small',
					status: 'backoff',
					failure_count: 2,
					hard_failure_limit: 10,
					desired_instances: 2,
					in_window: true,
					ready_count: 0,
					building_count: 1,
					claimed_count: 3,
				},
			])
		);
		vi.stubGlobal('fetch', fetchMock);

		const statuses = await listPrebuildPoolStatuses('tpl-id');
		expect(statuses[0]).toMatchObject({ status: 'backoff', failure_count: 2 });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl-id/prebuild-pools/status');
	});

	it('upserts through PUT and reads back the 200 answer (never 201)', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(pool(), 200));
		vi.stubGlobal('fetch', fetchMock);

		const saved = await putPrebuildPool('tpl-id', {
			preset_id: 'preset-id',
			min_ready: 2,
			max_ready: 5,
		});

		expect(saved.id).toBe('pool-id');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl-id/prebuild-pools');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('PUT');
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
		expect(JSON.parse(String(init?.body))).toEqual({
			preset_id: 'preset-id',
			min_ready: 2,
			max_ready: 5,
		});
	});

	it('sends the optional schedule fields when set', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(pool()));
		vi.stubGlobal('fetch', fetchMock);

		await putPrebuildPool('tpl-id', {
			preset_id: 'preset-id',
			min_ready: 0,
			max_ready: 0,
			schedule_cron: '0 9 * * 1-5',
			schedule_timezone: 'UTC',
		});

		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			preset_id: 'preset-id',
			min_ready: 0,
			max_ready: 0,
			schedule_cron: '0 9 * * 1-5',
			schedule_timezone: 'UTC',
		});
	});

	it('deletes a pool and resolves undefined on the 204', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(deletePrebuildPool('tpl-id', 'pool id')).resolves.toBeUndefined();
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl-id/prebuild-pools/pool%20id');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
	});
});

describe('claim-prebuild contract', () => {
	function claimed(overrides: Record<string, unknown> = {}) {
		return {
			id: 'ws-id',
			name: 'dev',
			organization_id: 'org-id',
			owner: { id: 'user-id', username: 'alice', name: 'Alice', avatar_url: '' },
			template_id: 'tpl-id',
			template_name: 'docker',
			last_used_at: '2026-01-01T00:00:00Z',
			created_at: '2026-01-01T00:00:00Z',
			updated_at: '2026-01-01T00:00:00Z',
			is_prebuild: false,
			status: 'starting',
			...overrides,
		};
	}

	it('posts the claim contract and returns the workspace view for a warm claim', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(claimed()));
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			claimPrebuild({
				template_id: 'tpl-id',
				preset_id: 'preset-id',
				name: 'dev',
				parameters: [{ name: 'region', value: 'eu' }],
			})
		).resolves.toMatchObject({ id: 'ws-id', is_prebuild: false });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces/claim-prebuild');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			template_id: 'tpl-id',
			preset_id: 'preset-id',
			name: 'dev',
			parameters: [{ name: 'region', value: 'eu' }],
		});
	});

	it('resolves the same way on the cold create-or-claim fallback (200)', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(claimed(), 200));
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			claimPrebuild({ template_id: 'tpl-id', name: 'dev', parameters: [] })
		).resolves.toMatchObject({ name: 'dev' });
	});
});

describe('prebuildPoolHealth', () => {
	it('maps the reconciler vocabulary and folds anything else to unknown', () => {
		expect(prebuildPoolHealth('healthy')).toBe('healthy');
		expect(prebuildPoolHealth('backoff')).toBe('backoff');
		expect(prebuildPoolHealth('hard_limited')).toBe('hard_limited');
		expect(prebuildPoolHealth('validation_failed')).toBe('validation_failed');
		expect(prebuildPoolHealth('something_new')).toBe('unknown');
	});
});
