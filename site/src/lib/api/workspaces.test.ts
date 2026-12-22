import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	createWorkspace,
	deleteWorkspace,
	findWorkspaceByName,
	listWorkspaces,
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

	it('sends the limit/after/owner/name filters as query parameters', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ items: [], next_cursor: null })
		);
		vi.stubGlobal('fetch', fetchMock);

		await listWorkspaces({ limit: 10, after: 'cursor-1', owner: 'me', name: 'dev' });

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'http://control.test');
		expect(url.pathname).toBe('/api/v1/workspaces');
		expect(url.searchParams.get('limit')).toBe('10');
		expect(url.searchParams.get('after')).toBe('cursor-1');
		expect(url.searchParams.get('owner')).toBe('me');
		expect(url.searchParams.get('name')).toBe('dev');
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
