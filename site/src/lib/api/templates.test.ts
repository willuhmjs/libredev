import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	getTemplate,
	getTemplateVersion,
	listTemplateExamples,
	listTemplates,
	listTemplateVersions,
} from './templates';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
	});
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('template list envelope', () => {
	it('fetches { items, total } and forwards the organization filter', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ items: [{ id: 'tpl-id', name: 'docker' }], total: 1 })
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(listTemplates('Main Org')).resolves.toEqual({
			items: [{ id: 'tpl-id', name: 'docker' }],
			total: 1,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates?organization=Main%20Org');
	});

	it('omits the query string without a filter', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ items: [], total: 0 }));
		vi.stubGlobal('fetch', fetchMock);
		await listTemplates();
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates');
	});
});

describe('template and version routes', () => {
	it('reads one template by id', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'tpl-id' }));
		vi.stubGlobal('fetch', fetchMock);
		await expect(getTemplate('tpl id')).resolves.toEqual({ id: 'tpl-id' });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl%20id');
	});

	it('lists every version without a cursor', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				items: [{ id: 'ver-id', name: 'v1', job_status: 'succeeded' }],
				total: 1,
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const body = await listTemplateVersions('tpl-id');
		expect(body.items[0].job_status).toBe('succeeded');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl-id/versions');
	});

	it('reads a version through the canonical flat path', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'ver-id' }));
		vi.stubGlobal('fetch', fetchMock);
		await expect(getTemplateVersion('ver id')).resolves.toEqual({ id: 'ver-id' });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/versions/ver%20id');
	});
});

describe('starter examples', () => {
	it('unwraps the { examples, total } envelope', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				examples: [{ id: 'docker', name: 'docker', tags: ['docker'] }],
				total: 1,
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const body = await listTemplateExamples();
		expect(body.examples).toHaveLength(1);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/examples');
	});
});
