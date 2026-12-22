import { describe, expect, it, vi } from 'vitest';
import { list } from './list';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function pageResponse(body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
	});
}

describe('list pagination', () => {
	it('preserves items and next_cursor and sends after as the cursor parameter', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			pageResponse({ items: [{ id: 'second' }], next_cursor: 'next-page' })
		);

		const result = await list<{ id: string }>(
			'/workspaces',
			{
				limit: 1,
				after: 'current page',
			},
			fetchMock
		);

		expect(result).toEqual({ items: [{ id: 'second' }], next_cursor: 'next-page' });
		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.pathname).toBe('/api/v1/workspaces');
		expect(url.searchParams.get('limit')).toBe('1');
		expect(url.searchParams.get('after')).toBe('current page');
		expect(url.searchParams.has('cursor')).toBe(false);
	});

	it('normalizes a bare array without inventing a cursor', async () => {
		const fetchMock = vi.fn<Fetch>(async () => pageResponse([{ id: 'only' }]));

		await expect(
			list<{ id: string }>('/versions/one/parameters', undefined, fetchMock)
		).resolves.toEqual({
			items: [{ id: 'only' }],
			next_cursor: null,
		});
	});
});
