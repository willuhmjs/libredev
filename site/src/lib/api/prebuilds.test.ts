import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	claimPrebuild,
	deletePrebuildPool,
	invalidateActiveVersionPresets,
	listPrebuildPools,
	listPrebuildPoolStatuses,
	listTemplatePresets,
	listTemplateVersionPresets,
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

describe('template preset listing wire shape', () => {
	it('lists the active version presets as a plain array on the presets route', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{
					id: 'preset-id',
					template_version_id: 'version-id',
					name: 'medium',
					description: 'balanced',
					icon: '',
					is_default: true,
					default_values: [{ name: 'size', value: 'm' }],
					created_at: '2026-01-01T00:00:00Z',
					updated_at: '2026-01-01T00:00:00Z',
				},
			])
		);
		vi.stubGlobal('fetch', fetchMock);

		const presets = await listTemplatePresets('tpl/odd');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl%2Fodd/presets');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
		expect(presets[0].is_default).toBe(true);
		expect(presets[0].default_values).toEqual([{ name: 'size', value: 'm' }]);
	});

	it('empty listings resolve to an empty array', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([]));
		vi.stubGlobal('fetch', fetchMock);
		await expect(listTemplatePresets('tpl-id')).resolves.toEqual([]);
	});
});

describe('version-scoped preset listing wire shape', () => {
	it('lists one version\'s presets on the nested version route', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{
					id: 'preset-id',
					template_version_id: 'version-id',
					name: 'v1-only',
					description: 'pinned',
					icon: '',
					is_default: false,
					default_values: [{ name: 'region', value: 'eu' }],
					created_at: '2026-01-01T00:00:00Z',
					updated_at: '2026-01-01T00:00:00Z',
				},
			])
		);
		vi.stubGlobal('fetch', fetchMock);

		const presets = await listTemplateVersionPresets('tpl/odd', 'ver/odd');
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/templates/tpl%2Fodd/versions/ver%2Fodd/presets'
		);
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
		expect(presets[0].name).toBe('v1-only');
		expect(presets[0].template_version_id).toBe('version-id');
	});

	it('empty and foreign-version listings keep their plain shapes', async () => {
		const emptyFetch = vi.fn<Fetch>(async () => jsonResponse([]));
		vi.stubGlobal('fetch', emptyFetch);
		await expect(listTemplateVersionPresets('tpl-id', 'version-id')).resolves.toEqual([]);

		vi.unstubAllGlobals();
		const notFound = vi.fn<Fetch>(async () =>
			jsonResponse({ message: 'Not found.', code: 'NOT_FOUND' }, 404)
		);
		vi.stubGlobal('fetch', notFound);
		await expect(listTemplateVersionPresets('tpl-id', 'foreign-version')).rejects.toMatchObject({
			status: 404,
		});
	});
});

describe('bulk active-version preset invalidation wire shape', () => {
	it('posts the empty-bodied sweep to the prebuilds route and decodes the stamp view', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				active_version_id: 'version-id',
				invalidated_at: '2026-12-23T12:34:56Z',
				preset_ids: ['preset-a', 'preset-b'],
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(invalidateActiveVersionPresets('tpl/odd')).resolves.toEqual({
			active_version_id: 'version-id',
			invalidated_at: '2026-12-23T12:34:56Z',
			preset_ids: ['preset-a', 'preset-b'],
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl%2Fodd/prebuilds/invalidate');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');
		expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get('X-CSRF-Token')).toBe('proof');
	});

	it('the empty sweep resolves with an empty id list (nothing to conflict about)', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				active_version_id: 'version-id',
				invalidated_at: '2026-12-23T12:34:56Z',
				preset_ids: [],
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const sweep = await invalidateActiveVersionPresets('tpl-id');
		expect(sweep.preset_ids).toEqual([]);
	});

	it('denials keep their pinned envelopes: 404 hides, 403 refuses, 409 conflicts', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const hidden = vi.fn<Fetch>(async () =>
			jsonResponse(
				{
					message: 'Resource not found or you do not have access to this resource',
					code: 'NOT_FOUND',
				},
				404
			)
		);
		vi.stubGlobal('fetch', hidden);
		await expect(invalidateActiveVersionPresets('tpl-id')).rejects.toMatchObject({ status: 404 });

		vi.unstubAllGlobals();
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const refused = vi.fn<Fetch>(async () =>
			jsonResponse(
				{ message: 'You do not have permission to perform this action.', code: 'FORBIDDEN' },
				403
			)
		);
		vi.stubGlobal('fetch', refused);
		await expect(invalidateActiveVersionPresets('tpl-id')).rejects.toMatchObject({ status: 403 });

		vi.unstubAllGlobals();
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const conflicted = vi.fn<Fetch>(async () =>
			jsonResponse(
				{
					message: 'The template has no active version whose presets could be invalidated.',
					code: 'CONFLICT',
					validations: [{ field: 'template_id', detail: 'template has no active version' }],
				},
				409
			)
		);
		vi.stubGlobal('fetch', conflicted);
		await expect(invalidateActiveVersionPresets('tpl-id')).rejects.toMatchObject({
			status: 409,
		});
	});
});
