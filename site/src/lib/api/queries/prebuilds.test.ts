import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	invalidateActiveVersionPresetsMutationOptions,
	prebuildKeys,
} from './prebuilds';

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

describe('invalidateActiveVersionPresetsMutationOptions', () => {
	it('posts one bulk sweep to the template route once the id getter resolves', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				active_version_id: 'version-id',
				invalidated_at: '2026-12-23T12:34:56Z',
				preset_ids: ['preset-a'],
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		let templateId: string | undefined;
		const options = invalidateActiveVersionPresetsMutationOptions(() => templateId);
		const mutationFn = options.mutationFn;
		if (!mutationFn) throw new Error('bulk invalidation options must carry a mutationFn');

		// The page initializes before the template query resolves; the getter
		// must be read at call time, not at options time.
		templateId = 'tpl/odd';
		const sweep = await mutationFn(undefined, {} as never);
		expect(sweep).toEqual({
			active_version_id: 'version-id',
			invalidated_at: '2026-12-23T12:34:56Z',
			preset_ids: ['preset-a'],
		});
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl%2Fodd/prebuilds/invalidate');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');
	});

	it('refuses before any request while the template id is unresolved', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({}));
		vi.stubGlobal('fetch', fetchMock);
		const options = invalidateActiveVersionPresetsMutationOptions(() => undefined);
		const mutationFn = options.mutationFn;
		if (!mutationFn) throw new Error('bulk invalidation options must carry a mutationFn');

		await expect(mutationFn(undefined, {} as never)).rejects.toThrow('Missing template id');
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('keys the mutation inside the prebuild family (single bulk lane)', () => {
		const options = invalidateActiveVersionPresetsMutationOptions(() => 'tpl-id');
		expect(options.mutationKey).toEqual([...prebuildKeys.all, 'invalidate-active']);
	});
});
