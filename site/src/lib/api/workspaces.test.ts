import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	createWorkspace,
	availableWorkspaceOwners,
	createWorkspaceForUser,
	deleteWorkspace,
	extendWorkspace,
	favoriteWorkspace,
	findWorkspaceByName,
	getAutostartPreflight,
	getDeploymentQuietHours,
	getUserDefaultSchedule,
	getWorkspaceScheduling,
	listAllWorkspaces,
	listWorkspaces,
	malformedWorkspaceIds,
	setWorkspaceDormancy,
	unfavoriteWorkspace,
	updateDeploymentQuietHours,
	updateUserDefaultSchedule,
	updateWorkspace,
	updateWorkspaceScheduling,
	WORKSPACE_NAME_PATTERN,
	type WorkspaceView,
} from './workspaces';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function workspace(owner: string, name: string): WorkspaceView {
	return {
		id: `${owner}-${name}`,
		name,
		organization_id: 'org-id',
		owner: { id: `user-${owner}`, username: owner, name: owner, avatar_url: '' },
		template_id: 'template-id',
		template_name: 'docker',
		last_used_at: '2026-01-01T00:00:00Z',
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
		is_prebuild: false,
		favorite: false,
		automatic_updates: 'never',
		lock_updates: false,
		outdated: false,
		status: 'running',
	};
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('WORKSPACE_NAME_PATTERN', () => {
	it('mirrors the server rule ^[a-z][a-z0-9-]{0,63}$', () => {
		expect(WORKSPACE_NAME_PATTERN.test('dev')).toBe(true);
		expect(WORKSPACE_NAME_PATTERN.test('a'.repeat(64))).toBe(true);
		expect(WORKSPACE_NAME_PATTERN.test('a'.repeat(65))).toBe(false);
		expect(WORKSPACE_NAME_PATTERN.test('Dev')).toBe(false);
		expect(WORKSPACE_NAME_PATTERN.test('1dev')).toBe(false);
		expect(WORKSPACE_NAME_PATTERN.test('dev_1')).toBe(false);
		expect(WORKSPACE_NAME_PATTERN.test('')).toBe(false);
	});
});

describe('workspace CRUD wire shapes', () => {
	it('lists the caller workspaces as a spec-16 cursor page', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ items: [workspace('alice', 'dev')], next_cursor: null })
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(listWorkspaces()).resolves.toMatchObject({
			items: [{ name: 'dev' }],
			next_cursor: null,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces');
	});

	it('sends the limit/after/owner/name/favorites filters as query parameters', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ items: [], next_cursor: null }));
		vi.stubGlobal('fetch', fetchMock);

		await listWorkspaces({
			limit: 10,
			after: 'cursor-1',
			owner: 'me',
			name: 'dev',
			favorites: true,
		});

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'http://control.test');
		expect(url.pathname).toBe('/api/v1/workspaces');
		expect(url.searchParams.get('limit')).toBe('10');
		expect(url.searchParams.get('after')).toBe('cursor-1');
		expect(url.searchParams.get('owner')).toBe('me');
		expect(url.searchParams.get('name')).toBe('dev');
		expect(url.searchParams.get('favorites')).toBe('true');

		// Undefined favorites never rides the query string.
		const clean = vi.fn<Fetch>(async () => jsonResponse({ items: [], next_cursor: null }));
		vi.stubGlobal('fetch', clean);
		await listWorkspaces({ owner: 'me' });
		expect(String(clean.mock.calls[0][0])).not.toContain('favorites');
	});

	it('posts the create contract and keeps preset_id out of the body', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(workspace('alice', 'dev'), 201));
		vi.stubGlobal('fetch', fetchMock);

		await createWorkspace({
			name: 'dev',
			template_id: 'template-id',
			template_version_id: 'version-id',
			parameters: [],
		});

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({
			name: 'dev',
			template_id: 'template-id',
			template_version_id: 'version-id',
			parameters: [],
		});
	});

	it('passes preset_id through so the server-side prebuild claim can ride the create', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(workspace('alice', 'dev'), 201));
		vi.stubGlobal('fetch', fetchMock);

		await createWorkspace({
			name: 'dev',
			template_id: 'template-id',
			preset_id: 'preset-id',
			parameters: [],
		});

		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			name: 'dev',
			template_id: 'template-id',
			preset_id: 'preset-id',
			parameters: [],
		});
	});

	it('surfaces the is_prebuild flag from the list view', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				items: [{ ...workspace('alice', 'member-1'), is_prebuild: true }],
				next_cursor: null,
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(listWorkspaces()).resolves.toMatchObject({
			items: [{ is_prebuild: true }],
		});
	});

	it('deletes with the optional orphan flag as a query parameter', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const plain = vi.fn<Fetch>(async () => new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', plain);
		await expect(deleteWorkspace('ws id')).resolves.toBeUndefined();
		expect(plain.mock.calls[0][0]).toBe('/api/v1/workspaces/ws%20id');
		expect(plain.mock.calls[0][1]?.method).toBe('DELETE');

		const orphan = vi.fn<Fetch>(async () => new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', orphan);
		await deleteWorkspace('ws-id', { orphan: true });
		expect(orphan.mock.calls[0][0]).toBe('/api/v1/workspaces/ws-id?orphan=true');
	});

	it('toggles favorites on the dedicated sub-resource with 204 answers', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const star = vi.fn<Fetch>(async () => new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', star);
		await expect(favoriteWorkspace('ws id')).resolves.toBeUndefined();
		expect(star.mock.calls[0][0]).toBe('/api/v1/workspaces/ws%20id/favorite');
		expect(star.mock.calls[0][1]?.method).toBe('PUT');

		const unstar = vi.fn<Fetch>(async () => new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', unstar);
		await expect(unfavoriteWorkspace('ws-id')).resolves.toBeUndefined();
		expect(unstar.mock.calls[0][0]).toBe('/api/v1/workspaces/ws-id/favorite');
		expect(unstar.mock.calls[0][1]?.method).toBe('DELETE');
	});

	it('marks and clears dormancy without requiring a start, including 304 no-ops', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const changed = vi.fn<Fetch>(async () =>
			jsonResponse({ ...workspace('alice', 'dev'), dormant_at: '2026-01-01T00:00:00Z' })
		);
		vi.stubGlobal('fetch', changed);
		await expect(setWorkspaceDormancy('ws id', true)).resolves.toMatchObject({
			dormant_at: '2026-01-01T00:00:00Z',
		});
		expect(changed.mock.calls[0][0]).toBe('/api/v1/workspaces/ws%20id/dormant');
		expect(changed.mock.calls[0][1]?.method).toBe('PUT');
		expect(JSON.parse(String(changed.mock.calls[0][1]?.body))).toEqual({ dormant: true });

		const unchanged = vi.fn<Fetch>(async () => new Response(null, { status: 304 }));
		vi.stubGlobal('fetch', unchanged);
		await expect(setWorkspaceDormancy('ws-id', false)).resolves.toBeNull();
		expect(JSON.parse(String(unchanged.mock.calls[0][1]?.body))).toEqual({ dormant: false });
	});

	it('surfaces refusal codes so the UI can render a real failure', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () => jsonResponse({ code: 'FORBIDDEN', message: 'denied' }, 403))
		);
		await expect(favoriteWorkspace('ws-id')).rejects.toMatchObject({ status: 403 });
	});

	it('serves the favorite flag from the list view', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				items: [{ ...workspace('alice', 'dev'), favorite: true, outdated: true }],
				next_cursor: null,
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(listWorkspaces({ favorites: true })).resolves.toMatchObject({
			items: [{ favorite: true, outdated: true }],
		});
	});
});

describe('findWorkspaceByName', () => {
	it('resolves the canonical owner/name pair through the list filters', async () => {
		const fetchMock = vi.fn<Fetch>(async (input) => {
			const url = new URL(String(input), 'http://control.test');
			const matched =
				url.searchParams.get('owner') === 'alice' && url.searchParams.get('name') === 'dev';
			return jsonResponse({
				items: matched ? [workspace('alice', 'dev')] : [],
				next_cursor: null,
			});
		});
		vi.stubGlobal('fetch', fetchMock);

		await expect(findWorkspaceByName('alice', 'dev')).resolves.toMatchObject({
			name: 'dev',
		});
		const url = new URL(String(fetchMock.mock.calls[0][0]), 'http://control.test');
		expect(url.searchParams.get('limit')).toBe('1');
	});

	it('rejects foreign owners and missing names with a 404 the UI reads as not found', async () => {
		const fetchMock = vi.fn<Fetch>(async (input) => {
			const url = new URL(String(input), 'http://control.test');
			const matched =
				url.searchParams.get('owner') === 'alice' && url.searchParams.get('name') === 'dev';
			return jsonResponse({
				items: matched ? [workspace('alice', 'dev')] : [],
				next_cursor: null,
			});
		});
		vi.stubGlobal('fetch', fetchMock);

		await expect(findWorkspaceByName('bob', 'dev')).rejects.toMatchObject({ status: 404 });
		await expect(findWorkspaceByName('alice', 'prod')).rejects.toMatchObject({ status: 404 });
	});
});

describe('workspace scheduling wire shapes', () => {
	it('reads the scheduling resource by workspace id', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				autostart_schedule: '30 9 * * 1-5',
				ttl_ms: 3_600_000,
				effective_ttl_ms: 3_600_000,
				default_ttl_ms: 604_800_000,
				automatic_updates: 'never',
				next_start_at: '2026-12-21T09:30:00Z',
				deadline_at: null,
				allow_user_autostart: true,
				allow_user_autostop: true,
				lock_autostart: false,
				lock_autostop: false,
				lock_updates: false,
				can_update: true,
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		await expect(getWorkspaceScheduling('ws id')).resolves.toMatchObject({
			autostart_schedule: '30 9 * * 1-5',
			can_update: true,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces/ws%20id/scheduling');
	});

	it('puts only changed scheduling fields and preserves explicit nulls', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({}));
		vi.stubGlobal('fetch', fetchMock);
		await updateWorkspaceScheduling('ws-id', { autostart_schedule: null, ttl_ms: 0 });
		const init = fetchMock.mock.calls[0][1];
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces/ws-id/scheduling');
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual({ autostart_schedule: null, ttl_ms: 0 });
	});

	it('supports the workspace merge and relative deadline-extension contracts', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(workspace('alice', 'dev')));
		vi.stubGlobal('fetch', fetchMock);
		await updateWorkspace('ws-id', { name: 'dev-2' });
		await extendWorkspace('ws-id', 3_600_000);
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PATCH');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ name: 'dev-2' });
		expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/workspaces/ws-id/extend');
		expect(fetchMock.mock.calls[1][1]?.method).toBe('POST');
		expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({
			duration_ms: 3_600_000,
		});
	});

	it('sends a rename as a one-key PATCH body without scheduling fields', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(workspace('alice', 'dev-2')));
		vi.stubGlobal('fetch', fetchMock);

		await updateWorkspace('ws id', { name: 'dev-2' });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces/ws%20id');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PATCH');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ name: 'dev-2' });
	});

	it.each(['never', 'always'] as const)(
		'puts the existing automatic_updates field for %s',
		async (automaticUpdates) => {
			vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
			const fetchMock = vi.fn<Fetch>(async () => jsonResponse({}));
			vi.stubGlobal('fetch', fetchMock);

			await updateWorkspaceScheduling('ws-id', { automatic_updates: automaticUpdates });

			expect(fetchMock.mock.calls[0][1]?.method).toBe('PUT');
			expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
				automatic_updates: automaticUpdates,
			});
		}
	);

	it('surfaces rename and automatic-update API validation errors', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(
				jsonResponse(
					{
						code: 'CONFLICT',
						message: 'Workspace name is already in use.',
					},
					409
				)
			)
			.mockResolvedValueOnce(
				jsonResponse(
					{
						message: 'Invalid workspace scheduling document.',
						validations: [
							{ field: 'automatic_updates', detail: "must be either 'always' or 'never'" },
						],
					},
					400
				)
			);
		vi.stubGlobal('fetch', fetchMock);

		await expect(updateWorkspace('ws-id', { name: 'Dev' })).rejects.toMatchObject({
			status: 409,
			code: 'CONFLICT',
		});
		await expect(
			updateWorkspaceScheduling('ws-id', { automatic_updates: 'unknown' })
		).rejects.toMatchObject({
			status: 400,
			validations: [{ field: 'automatic_updates', detail: "must be either 'always' or 'never'" }],
		});
	});
});

describe('delegated create surface', () => {
	it('posts the identical create document to the owner-scoped route', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(workspace('bob', 'dev'), 201));
		vi.stubGlobal('fetch', fetchMock);

		const view = await createWorkspaceForUser('bob', {
			name: 'dev',
			template_id: 'template-id',
			parameters: [],
		});

		// Owner comes from the path only; the body stays the ordinary
		// create document with no owner field anywhere.
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/bob/workspaces');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({
			name: 'dev',
			template_id: 'template-id',
			parameters: [],
		});
		expect(view.owner.username).toBe('bob');
	});

	it('url-encodes the target owner segment', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(workspace('bob', 'dev'), 201));
		vi.stubGlobal('fetch', fetchMock);
		await createWorkspaceForUser('018f%2fabc', { name: 'dev', template_id: 't', parameters: [] });
		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/users/018f%252fabc/workspaces');
	});

	it('lists available owners from the template route', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				owners: [
					{ id: 'u1', username: 'ada', name: 'Ada', avatar_url: '' },
					{ id: 'u2', username: 'bob', name: 'Bob', avatar_url: '' },
				],
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const owners = await availableWorkspaceOwners('docker');

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/docker/available-owners');
		expect(owners.owners.map((owner) => owner.username)).toEqual(['ada', 'bob']);
	});

	it('url-encodes the template segment of the owners route', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ owners: [] }));
		vi.stubGlobal('fetch', fetchMock);
		await availableWorkspaceOwners('a b/c');
		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/templates/a%20b%2Fc/available-owners');
	});
});

describe('deployment quiet-hours API contract', () => {
	it('reads the deployment document from the typed endpoint', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ raw_schedule: 'CRON_TZ=UTC 0 2 * * *', allow_custom: true })
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(getDeploymentQuietHours()).resolves.toEqual({
			raw_schedule: 'CRON_TZ=UTC 0 2 * * *',
			allow_custom: true,
		});
		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/deployment/quiet-hours');
		expect(fetchMock.mock.calls[0][1]?.method ?? 'GET').toBe('GET');
	});

	it('sends a default schedule edit as schedule plus allow_custom, never raw_schedule', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				raw_schedule: 'CRON_TZ=Europe/Amsterdam 30 2 * * *',
				allow_custom: true,
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		await updateDeploymentQuietHours({
			schedule: 'CRON_TZ=Europe/Amsterdam 30 2 * * *',
			allow_custom: true,
		});

		const [url, init] = fetchMock.mock.calls[0];
		expect(String(url)).toBe('/api/v1/deployment/quiet-hours');
		expect(init?.method).toBe('PUT');
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
		expect(JSON.parse(String(init?.body))).toEqual({
			schedule: 'CRON_TZ=Europe/Amsterdam 30 2 * * *',
			allow_custom: true,
		});
		expect(JSON.parse(String(init?.body))).not.toHaveProperty('raw_schedule');
	});

	it('preserves an explicit allow_custom false toggle and an empty default', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ raw_schedule: '', allow_custom: false })
		);
		vi.stubGlobal('fetch', fetchMock);

		await updateDeploymentQuietHours({ schedule: '', allow_custom: false });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			schedule: '',
			allow_custom: false,
		});
	});

	it('surfaces save denials with the API error envelope', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(
					{
						message: 'Forbidden',
						code: 'FORBIDDEN',
						request_id: 'quiet-hours-request',
					},
					403
				)
			)
		);

		await expect(
			updateDeploymentQuietHours({ schedule: '0 2 * * *', allow_custom: true })
		).rejects.toMatchObject({ status: 403, message: 'Forbidden', requestId: 'quiet-hours-request' });
	});
});

describe('autostart preflight wire shapes', () => {
	it('reads the prediction at the exact route and decodes the mismatch answer', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				workspace_id: 'ws-1',
				automatic_updates: 'always',
				lock_updates: false,
				applicable: true,
				latest_build_id: 'build-9',
				latest_version_id: 'version-1',
				target_version_id: 'version-2',
				template_active_version_id: 'version-2',
				outdated: true,
				parameter_mismatch: true,
				missing_parameters: ['subnet'],
				diagnostics: [{ field: 'subnet', message: 'is required with the current values' }],
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const preflight = await getAutostartPreflight('ws-1');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces/ws-1/autostart-preflight');
		expect(preflight.applicable).toBe(true);
		expect(preflight.outdated).toBe(true);
		expect(preflight.parameter_mismatch).toBe(true);
		expect(preflight.target_version_id).toBe('version-2');
		expect(preflight.missing_parameters).toEqual(['subnet']);
		expect(preflight.diagnostics[0]?.field).toBe('subnet');
	});

	it('defaults the evaluation lists on the unevaluated non-always answer', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				workspace_id: 'ws-1',
				automatic_updates: 'never',
				lock_updates: false,
				applicable: false,
				outdated: false,
				parameter_mismatch: false,
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const preflight = await getAutostartPreflight('ws-1');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces/ws-1/autostart-preflight');
		expect(preflight.applicable).toBe(false);
		expect(preflight.parameter_mismatch).toBe(false);
		expect(preflight.target_version_id ?? null).toBeNull();
		expect(preflight.missing_parameters).toEqual([]);
		expect(preflight.diagnostics).toEqual([]);
	});

	it('keeps the server refusal visible when no version can be resolved', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				workspace_id: 'ws-1',
				automatic_updates: 'always',
				lock_updates: false,
				applicable: true,
				outdated: false,
				parameter_mismatch: false,
				blocked_reason:
					'Workspace has no pinned version and its template has no active version.',
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const preflight = await getAutostartPreflight('ws-1');
		expect(preflight.target_version_id ?? null).toBeNull();
		expect(preflight.blocked_reason).toContain('no active version');
	});
});

describe('user default schedule bulk scope contract', () => {
	const saved = {
		autostart_schedule: 'CRON_TZ=UTC 30 9 * * 1-5',
		ttl_ms: 7_200_000,
		apply_to_existing_workspaces: true,
		excluded_workspace_ids: ['8f14e45f-ceea-4e5a-9f19-2c6b8f8f0e4a'],
	};

	it('reads the stored default schedule document', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(saved));
		vi.stubGlobal('fetch', fetchMock);
		await expect(getUserDefaultSchedule()).resolves.toEqual(saved);
		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/users/me/workspace-schedule');
	});

	it('sends the complete bulk document as exactly one PUT — never a per-workspace loop', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(saved));
		vi.stubGlobal('fetch', fetchMock);

		await updateUserDefaultSchedule('me', {
			autostart_schedule: 'CRON_TZ=UTC 30 9 * * 1-5',
			ttl_ms: 7_200_000,
			apply_to_existing_workspaces: true,
			excluded_workspace_ids: ['8f14e45f-ceea-4e5a-9f19-2c6b8f8f0e4a'],
		});

		expect(fetchMock).toHaveBeenCalledTimes(1);
		const [url, init] = fetchMock.mock.calls[0];
		expect(String(url)).toBe('/api/v1/users/me/workspace-schedule');
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual(saved);
	});

	it('keeps omitted fields out of the merge body and explicit clears inside it', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(saved));
		vi.stubGlobal('fetch', fetchMock);

		// An omitted field is the merge-preserve signal; it must not ride the
		// body as a fabricated default.
		await updateUserDefaultSchedule('me', { autostart_schedule: '0 10 * * *' });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			autostart_schedule: '0 10 * * *',
		});

		// Explicit false and the empty list are intentional clears, so they
		// must survive JSON serialization exactly.
		await updateUserDefaultSchedule('me', {
			apply_to_existing_workspaces: false,
			excluded_workspace_ids: [],
			ttl_ms: null,
		});
		expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({
			apply_to_existing_workspaces: false,
			excluded_workspace_ids: [],
			ttl_ms: null,
		});
	});

	it('walks every bounded cursor page with the owner filter intact', async () => {
		const first = { items: [workspace('alice', 'dev')], next_cursor: 'cursor-2' };
		const second = { items: [workspace('alice', 'lab')], next_cursor: null };
		const fetchMock = vi.fn<Fetch>(async (input) => {
			const url = new URL(String(input), 'http://control.test');
			return jsonResponse(url.searchParams.get('after') === 'cursor-2' ? second : first);
		});
		vi.stubGlobal('fetch', fetchMock);

		const all = await listAllWorkspaces({ owner: 'me' });

		expect(all.map((item) => item.name)).toEqual(['dev', 'lab']);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		for (const call of fetchMock.mock.calls) {
			const url = new URL(String(call[0]), 'http://control.test');
			expect(url.searchParams.get('limit')).toBe('255');
			expect(url.searchParams.get('owner')).toBe('me');
		}
		const secondUrl = new URL(String(fetchMock.mock.calls[1][0]), 'http://control.test');
		expect(secondUrl.searchParams.get('after')).toBe('cursor-2');
	});

	it('rejects an immediately repeated cursor instead of returning partial rows', async () => {
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(
				jsonResponse({ items: [workspace('alice', 'dev')], next_cursor: 'repeat' })
			)
			.mockResolvedValueOnce(
				jsonResponse({ items: [workspace('alice', 'lab')], next_cursor: 'repeat' })
			);
		vi.stubGlobal('fetch', fetchMock);

		await expect(listAllWorkspaces({ owner: 'me' })).rejects.toThrow(
			/repeated a cursor.*incomplete workspace list/i
		);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('detects a multi-page cursor cycle and never resolves accumulated partial data', async () => {
		const pages = {
			first: { items: [workspace('alice', 'dev')], next_cursor: 'cursor-a' },
			a: { items: [workspace('alice', 'lab')], next_cursor: 'cursor-b' },
			b: { items: [workspace('alice', 'partial')], next_cursor: 'cursor-a' },
		};
		const fetchMock = vi.fn<Fetch>(async (input) => {
			const url = new URL(String(input), 'http://control.test');
			const after = url.searchParams.get('after');
			if (after === 'cursor-a') return jsonResponse(pages.a);
			if (after === 'cursor-b') return jsonResponse(pages.b);
			return jsonResponse(pages.first);
		});
		vi.stubGlobal('fetch', fetchMock);

		await expect(listAllWorkspaces({ owner: 'me' })).rejects.toThrow(/repeated a cursor/i);
		expect(fetchMock).toHaveBeenCalledTimes(3);
	});

	it('names malformed exclusion ids so the form reports instead of losing them', () => {
		expect(
			malformedWorkspaceIds(['8f14e45f-ceea-4e5a-9f19-2c6b8f8f0e4a', 'dev', '', 'x'.repeat(36)])
		).toEqual(['dev', '', 'x'.repeat(36)]);
		expect(malformedWorkspaceIds([])).toEqual([]);
	});
});
