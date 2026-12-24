import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	composeTemplate,
	decodeComposeArchive,
	listBuilderBases,
	listBuilderModules,
} from './template-builder';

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

describe('template builder API contract', () => {
	it('lists bases through the { bases, total } envelope', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ bases: [{ id: 'docker-local', os: 'linux' }], total: 1 })
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(listBuilderBases()).resolves.toMatchObject({
			total: 1,
			bases: [{ id: 'docker-local' }],
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/builder/bases');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});

	it('lists modules and passes the base filter as a query parameter', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ modules: [], total: 0 }));
		vi.stubGlobal('fetch', fetchMock);

		await listBuilderModules();
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/builder/modules');

		await listBuilderModules('docker local');
		expect(fetchMock.mock.calls[1][0]).toBe(
			'/api/v1/templates/builder/modules?base=docker%20local'
		);
	});

	it('posts compose with the wizard request body', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ base_id: 'docker-local', module_ids: [], archive: '', hash: 'h' }, 200)
		);
		vi.stubGlobal('fetch', fetchMock);

		await composeTemplate({
			base_id: 'docker-local',
			base_variables: { cpus: 4 },
			modules: [{ id: 'git-config', variables: { git_user_name: 'Ada' } }],
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/builder/compose');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			base_id: 'docker-local',
			base_variables: { cpus: 4 },
			modules: [{ id: 'git-config', variables: { git_user_name: 'Ada' } }],
		});
	});

	it('surfaces the builder-disabled 404 as an ApiError for the wizard', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () => jsonResponse({ code: 'NOT_FOUND', message: 'Not found' }, 404))
		);
		await expect(listBuilderBases()).rejects.toMatchObject({ status: 404 });
	});

	it('decodes the base64 archive into uploadable tar bytes', () => {
		const payload = new Uint8Array([0, 1, 2, 250, 255]);
		const archive = btoa(String.fromCharCode(...payload));
		expect(decodeComposeArchive({ archive } as never)).toEqual(payload);
	});
});
