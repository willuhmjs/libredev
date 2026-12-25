import { afterEach, describe, expect, it, vi } from 'vitest';
import { externalAuthKeys, templateExternalAuthQueryOptions } from './external-auth';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('templateExternalAuthQueryOptions', () => {
	it('keys only by the exact build version and never accepts a target owner', () => {
		const active = templateExternalAuthQueryOptions('version-a');
		const pinned = templateExternalAuthQueryOptions('version-b');
		expect(active.queryKey).toEqual(externalAuthKeys.template('version-a'));
		expect(active.queryKey).toEqual(['external-auth', 'template', 'version-a']);
		expect(active.queryKey).not.toEqual(pinned.queryKey);
		expect(JSON.stringify(active.queryKey)).not.toContain('ada');
	});

	it('supports disabled delegated reads and explicit bounded polling intervals', () => {
		expect(templateExternalAuthQueryOptions('version-a', false).enabled).toBe(false);
		expect(templateExternalAuthQueryOptions('', true).enabled).toBe(false);
		expect(templateExternalAuthQueryOptions('version-a', true, 2_000).refetchInterval).toBe(
			2_000
		);
		expect(templateExternalAuthQueryOptions('version-a').refetchInterval).toBe(false);
	});

	it('fetches the exact immutable version status projection', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			new Response(JSON.stringify([]), {
				status: 200,
				headers: { 'Content-Type': 'application/json' },
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const options = templateExternalAuthQueryOptions('version id');
		await expect(options.queryFn({} as never)).resolves.toEqual([]);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/templateversions/version%20id/external-auth'
		);
	});
});
