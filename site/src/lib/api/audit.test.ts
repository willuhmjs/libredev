import { afterEach, describe, expect, it, vi } from 'vitest';
import { getAuditLogs } from './audit';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('audit log API pagination', () => {
	it('requests the next page with after instead of cursor', async () => {
		const fetchMock = vi.fn<Fetch>(
			async () =>
				new Response(JSON.stringify({ items: [], next_cursor: null }), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				})
		);
		vi.stubGlobal('fetch', fetchMock);

		await getAuditLogs({ q: 'action:create', after: 'opaque cursor' });

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.pathname).toBe('/api/v1/audit/logs');
		expect(url.searchParams.get('limit')).toBe('50');
		expect(url.searchParams.get('q')).toBe('action:create');
		expect(url.searchParams.get('after')).toBe('opaque cursor');
		expect(url.searchParams.has('cursor')).toBe(false);
	});
});
