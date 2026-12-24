import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	templateKeys,
	templatePresetsQueryOptions,
	templateVersionPresetsQueryOptions,
	templateVersionSourceQueryOptions,
} from './templates';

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

describe('templateVersionPresetsQueryOptions', () => {
	it('keys by template AND version and fetches the nested version route', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{
					id: 'preset-id',
					template_version_id: 'version-2',
					name: 'v2-only',
					description: '',
					icon: '',
					is_default: false,
					default_values: [],
					created_at: '2026-01-01T00:00:00Z',
					updated_at: '2026-01-01T00:00:00Z',
				},
			])
		);
		vi.stubGlobal('fetch', fetchMock);

		const options = templateVersionPresetsQueryOptions('tpl-id', 'version-2');
		expect(options.queryKey).toEqual(['templates', 'presets', 'tpl-id', 'version-2']);
		expect(options.enabled).toBe(true);

		const presets = await options.queryFn({} as never);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl-id/versions/version-2/presets');
		expect(presets[0].name).toBe('v2-only');
	});

	it('is disabled while either id is missing', () => {
		expect(templateVersionPresetsQueryOptions(undefined, 'version-1').enabled).toBe(false);
		expect(templateVersionPresetsQueryOptions('tpl-id', undefined).enabled).toBe(false);
		expect(templateVersionPresetsQueryOptions('', '').enabled).toBe(false);
	});

	it('keeps distinct cache entries per version of one template', () => {
		const active = templateVersionPresetsQueryOptions('tpl-id', 'version-active');
		const pinned = templateVersionPresetsQueryOptions('tpl-id', 'version-old');
		expect(active.queryKey).not.toEqual(pinned.queryKey);
		expect(active.queryKey).toEqual(templateKeys.versionPresets('tpl-id', 'version-active'));
	});

	it('surfaces empty version listings as empty arrays', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([]));
		vi.stubGlobal('fetch', fetchMock);
		const options = templateVersionPresetsQueryOptions('tpl-id', 'empty-version');
		await expect(options.queryFn({} as never)).resolves.toEqual([]);
	});
});

describe('templatePresetsQueryOptions (active-route compatibility)', () => {
	it('still keys by template alone and hits the active-version route', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([]));
		vi.stubGlobal('fetch', fetchMock);

		const options = templatePresetsQueryOptions('tpl-id');
		expect(options.queryKey).toEqual(['templates', 'presets', 'tpl-id']);
		expect(options.queryKey).not.toEqual(templateKeys.versionPresets('tpl-id', 'version-1'));

		await options.queryFn({} as never);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl-id/presets');
	});

	it('honours the explicit enabled override', () => {
		expect(templatePresetsQueryOptions('tpl-id', false).enabled).toBe(false);
		expect(templatePresetsQueryOptions(undefined).enabled).toBe(false);
	});
});

describe('templateVersionSourceQueryOptions', () => {
	it('fetches previous and current source through their exact independent nested routes', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ version_id: 'ver-id', source_file_id: 'file-id', files: [] })
		);
		vi.stubGlobal('fetch', fetchMock);

		const previous = templateVersionSourceQueryOptions('tpl-id', 'previous-id');
		const current = templateVersionSourceQueryOptions('tpl-id', 'current-id');
		expect(previous.queryKey).toEqual(['templates', 'source', 'tpl-id', 'previous-id']);
		expect(current.queryKey).toEqual(['templates', 'source', 'tpl-id', 'current-id']);
		expect(previous.enabled).toBe(true);
		expect(current.enabled).toBe(true);

		await previous.queryFn({} as never);
		await current.queryFn({} as never);
		expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
			'/api/v1/templates/tpl-id/versions/previous-id/source',
			'/api/v1/templates/tpl-id/versions/current-id/source',
		]);
	});

	it('does not request source without both template and version ids or when disabled', () => {
		expect(templateVersionSourceQueryOptions(undefined, 'version-1').enabled).toBe(false);
		expect(templateVersionSourceQueryOptions('tpl-id', undefined).enabled).toBe(false);
		expect(templateVersionSourceQueryOptions('tpl-id', 'version-1', false).enabled).toBe(false);
	});
});
