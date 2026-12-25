import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	deleteTemplateMutationOptions,
	templateKeys,
	templateByIdQueryOptions,
	templateByNameQueryOptions,
	templatePresetsQueryOptions,
	updateTemplateMutationOptions,
	templateVersionPresetsQueryOptions,
	templateVersionSourceQueryOptions,
} from './templates';
import { publishTemplateVersion } from '../templates';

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

/** Wire-shaped row for listings; the resolver only reads id/name/org. */
function templateRow(id: string, organizationId: string, name: string) {
	return {
		id,
		organization_id: organizationId,
		name,
		display_name: '',
		description: '',
		icon: '',
		provisioner: 'echo',
		active_version_id: null,
		created_by: 'user-id',
		deprecated_reason: '',
		allow_renames: true,
	};
}

function listing(...rows: ReturnType<typeof templateRow>[]) {
	return { items: rows, total: rows.length };
}

describe('templateByNameQueryOptions (organization-scoped identity)', () => {
	// Two organizations, same template name — the exact ambiguity name-based
	// routes used to resolve with a first-match heuristic.
	const orgA = listing(
		templateRow('tpl-a', 'org-a', 'coder'),
		templateRow('tpl-a2', 'org-a', 'other')
	);
	const orgB = listing(templateRow('tpl-b', 'org-b', 'coder'));

	function stubOrgScopedList() {
		const fetchMock = vi.fn<Fetch>(async (input) => {
			const url = String(input);
			if (url.includes('organization=org-a')) return jsonResponse(orgA);
			if (url.includes('organization=org-b')) return jsonResponse(orgB);
			if (url.includes('organization=org-empty')) return jsonResponse(listing());
			return jsonResponse({ message: 'organization required' }, 400);
		});
		vi.stubGlobal('fetch', fetchMock);
		return fetchMock;
	}

	it('queries the organization-filtered list and resolves that organization row', async () => {
		const fetchMock = stubOrgScopedList();

		const resolved = await templateByNameQueryOptions('coder', 'org-a').queryFn({} as never);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates?organization=org-a');
		expect(resolved.id).toBe('tpl-a');
		expect(resolved.organization_id).toBe('org-a');
	});

	it('never serves a same-named template from another organization', async () => {
		stubOrgScopedList();

		// The very same (name, org) pair resolves independently per org:
		// org-b's "coder" is org-b's row, never org-a's.
		const fromB = await templateByNameQueryOptions('coder', 'org-b').queryFn({} as never);
		expect(fromB.id).toBe('tpl-b');
		const fromA = await templateByNameQueryOptions('coder', 'org-a').queryFn({} as never);
		expect(fromA.id).toBe('tpl-a');
	});

	it('matches case-insensitively (the uniqueness index is lower(name))', async () => {
		stubOrgScopedList();
		const resolved = await templateByNameQueryOptions('Coder', 'org-a').queryFn({} as never);
		expect(resolved.id).toBe('tpl-a');
	});

	it('rejects with 404 when only another organization carries the name', async () => {
		stubOrgScopedList();
		await expect(templateByNameQueryOptions('coder', 'org-empty').queryFn({} as never)).rejects.toMatchObject(
			{ status: 404, code: 'NOT_FOUND' }
		);
	});

	it('fails closed on a duplicate-name listing instead of picking a row', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(listing(templateRow('tpl-x', 'org-a', 'coder'), templateRow('tpl-y', 'org-a', 'coder')))
			)
		);
		await expect(templateByNameQueryOptions('coder', 'org-a').queryFn({} as never)).rejects.toMatchObject(
			{ status: 409, code: 'AMBIGUOUS_TEMPLATE_NAME' }
		);
	});

	it('honours a pinned template id and refuses a same-named replacement row', async () => {
		stubOrgScopedList();
		const pinned = templateByNameQueryOptions('coder', 'org-a', { expectedTemplateId: 'tpl-a' });
		await expect(pinned.queryFn({} as never)).resolves.toMatchObject({ id: 'tpl-a' });
		// Template deleted and recreated under the same name: the pinned
		// navigation errors rather than silently retargeting.
		const stale = templateByNameQueryOptions('coder', 'org-a', { expectedTemplateId: 'tpl-gone' });
		await expect(stale.queryFn({} as never)).rejects.toMatchObject({
			status: 409,
			code: 'TEMPLATE_IDENTITY_MISMATCH',
		});
	});

	it('needs both a name and an organization before it runs', () => {
		expect(templateByNameQueryOptions('', 'org-a').enabled).toBe(false);
		expect(templateByNameQueryOptions('coder', '').enabled).toBe(false);
		expect(templateByNameQueryOptions('coder', 'org-a').enabled).toBe(true);
		expect(templateByNameQueryOptions('coder', 'org-a', { enabled: false }).enabled).toBe(false);
	});

	it('refuses to query without an organization even if invoked directly', async () => {
		await expect(templateByNameQueryOptions('coder', '').queryFn({} as never)).rejects.toMatchObject(
			{ status: 400, code: 'ORGANIZATION_REQUIRED' }
		);
	});
});

describe('templateByIdQueryOptions (resolved template identity)', () => {
	it('uses the exact resolved ID in both the runtime cache key and GET target', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(templateRow('tpl-a', 'org-a', 'coder'))
		);
		vi.stubGlobal('fetch', fetchMock);

		const options = templateByIdQueryOptions('tpl-a');
		expect(options.queryKey).toEqual(['templates', 'by-id', 'tpl-a']);
		expect(options.queryKey).toEqual(templateKeys.byId('tpl-a'));
		expect(options.queryKey).not.toEqual(templateKeys.byName('coder', 'org-a', 'tpl-a'));
		expect(options.enabled).toBe(true);

		await expect(options.queryFn({} as never)).resolves.toMatchObject({
			id: 'tpl-a',
			organization_id: 'org-a',
		});
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl-a');
		expect(fetchMock.mock.calls[0][1]?.method ?? 'GET').toBe('GET');
	});

	it('disables unresolved or explicitly disabled lookups and isolates different IDs', () => {
		expect(templateByIdQueryOptions(undefined).enabled).toBe(false);
		expect(templateByIdQueryOptions('').enabled).toBe(false);
		expect(templateByIdQueryOptions('tpl-a', false).enabled).toBe(false);
		expect(templateByIdQueryOptions('tpl-a').queryKey).not.toEqual(
			templateByIdQueryOptions('tpl-b').queryKey
		);
	});
});

describe('resolved-ID template mutations', () => {
	it('executes update and delete options against the resolved row ID, never its name', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async (_input, init) =>
			init?.method === 'DELETE'
				? new Response(null, { status: 204 })
				: jsonResponse(templateRow('tpl-a', 'org-a', 'coder'))
		);
		vi.stubGlobal('fetch', fetchMock);

		const update = updateTemplateMutationOptions('tpl-a');
		await update.mutationFn({ display_name: 'Resolved coder' });
		const remove = deleteTemplateMutationOptions('tpl-a');
		await remove.mutationFn({ force: true });

		expect(update.mutationKey).toEqual(['templates', 'update', 'tpl-a']);
		expect(remove.mutationKey).toEqual(['templates', 'delete', 'tpl-a']);
		expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
			'/api/v1/templates/tpl-a',
			'/api/v1/templates/tpl-a?force=true',
		]);
		expect(fetchMock.mock.calls.map((call) => call[1]?.method)).toEqual(['PATCH', 'DELETE']);
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			display_name: 'Resolved coder',
		});
	});

	it('refuses update and delete before any request when the resolved ID is missing', () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({}));
		vi.stubGlobal('fetch', fetchMock);

		expect(() => updateTemplateMutationOptions(undefined).mutationFn({})).toThrow(
			'Missing template id'
		);
		expect(() => deleteTemplateMutationOptions(undefined).mutationFn({})).toThrow(
			'Missing template id'
		);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('creates, waits for, and activates a published version through the resolved ID', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(
				jsonResponse({ id: 'ver-new', name: 'published-v2', job_status: 'pending' })
			)
			.mockResolvedValueOnce(
				jsonResponse({ id: 'ver-new', name: 'published-v2', job_status: 'succeeded' })
			)
			.mockResolvedValueOnce(
				jsonResponse({
					...templateRow('tpl-a', 'org-a', 'coder'),
					active_version_id: 'ver-new',
				})
			);
		vi.stubGlobal('fetch', fetchMock);

		const result = await publishTemplateVersion(
			'tpl-a',
			{ file_id: 'file-active', variable_values: { image: 'debian' } },
			{ sleep: async () => {} }
		);

		expect(result.version.id).toBe('ver-new');
		expect(result.template.active_version_id).toBe('ver-new');
		expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
			'/api/v1/templates/tpl-a/versions',
			'/api/v1/versions/ver-new',
			'/api/v1/templates/tpl-a/versions/active',
		]);
		expect(fetchMock.mock.calls.map((call) => call[1]?.method ?? 'GET')).toEqual([
			'POST',
			'GET',
			'PUT',
		]);
		expect(JSON.parse(String(fetchMock.mock.calls[2][1]?.body))).toEqual({
			version_id: 'ver-new',
		});
	});
});

describe('templateKeys organization isolation', () => {
	it('gives same-named templates in different organizations distinct cache entries', () => {
		expect(templateKeys.byName('coder', 'org-a')).toEqual(['templates', 'by-name', 'org-a', 'coder']);
		expect(templateKeys.byName('coder', 'org-a')).not.toEqual(templateKeys.byName('coder', 'org-b'));
	});

	it('keeps an id-pinned lookup distinct from an unpinned one', () => {
		const pinned = templateKeys.byName('coder', 'org-a', 'tpl-a');
		expect(pinned).toEqual(['templates', 'by-name', 'org-a', 'tpl-a', 'coder']);
		expect(pinned).not.toEqual(templateKeys.byName('coder', 'org-a'));
	});

	it('keys every dependent read and mutation by globally-unique template id', () => {
		// byName was the only organization-ambiguous lookup; once it
		// resolves, dependent keys cannot collide across organizations.
		expect(templateKeys.versions('tpl-a')).toEqual(['templates', 'versions', 'tpl-a']);
		expect(templateKeys.byId('tpl-a')).not.toEqual(templateKeys.byId('tpl-b'));
		expect(updateTemplateMutationOptions('tpl-a').mutationKey).toEqual([
			'templates',
			'update',
			'tpl-a',
		]);
		expect(deleteTemplateMutationOptions('tpl-a').mutationKey).toEqual([
			'templates',
			'delete',
			'tpl-a',
		]);
	});
});
