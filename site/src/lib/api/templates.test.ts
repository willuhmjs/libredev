import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	cancelTemplateDryRun,
	cancelTemplateVersion,
	cleanupTemplateVersions,
	createTemplateDryRun,
	createTemplateVersion,
	deleteTemplate,
	getTemplate,
	getTemplateDryRun,
	getTemplateDryRunMatchedProvisioners,
	getTemplateVersionLogs,
	getTemplateVersion,
	getTemplateVersionResources,
	getTemplateVersionSource,
	getTemplateVersionVariables,
	listTemplateExamples,
	listTemplates,
	listTemplateVersionParameters,
	listTemplateVersions,
	publishTemplateVersion,
	setTemplateVersionArchived,
	updateTemplate,
	waitForTemplateVersion,
	type TemplateVersionRecord,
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

	it('reads rich parameter schemas on the version parameters route', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([{ name: 'size', schema: { type: 'string', default: 'm' } }])
		);
		vi.stubGlobal('fetch', fetchMock);
		const parameters = await listTemplateVersionParameters('tpl id', 'ver id');
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/templates/tpl%20id/versions/ver%20id/parameters'
		);
		expect(parameters[0].schema).toEqual({ type: 'string', default: 'm' });
	});

	it('reads a version through the canonical flat path', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'ver-id' }));
		vi.stubGlobal('fetch', fetchMock);
		await expect(getTemplateVersion('ver id')).resolves.toEqual({ id: 'ver-id' });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/versions/ver%20id');
	});

	it('reads declared resources from the version import projection', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{
					id: 'resource-id',
					name: 'main',
					agents: [{ id: 'agent-id', apps: [{ id: 'app-id', slug: 'code' }] }],
				},
			])
		);
		vi.stubGlobal('fetch', fetchMock);
		const resources = await getTemplateVersionResources('ver id');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/versions/ver%20id/resources');
		expect(resources[0].agents[0].apps[0].slug).toBe('code');
	});
});

describe('classic variables and source editing', () => {
	it('reads manager-only variable and source endpoints through the nested version route', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([]));
		vi.stubGlobal('fetch', fetchMock);
		await getTemplateVersionVariables('tpl id', 'ver id');
		await getTemplateVersionSource('tpl id', 'ver id');
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/templates/tpl%20id/versions/ver%20id/variables'
		);
		expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/templates/tpl%20id/versions/ver%20id/source');
	});

	it('requests previous and current retained source through their exact nested routes', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ version_id: 'ver-id', source_file_id: 'file-id', files: [] })
		);
		vi.stubGlobal('fetch', fetchMock);
		await getTemplateVersionSource('tpl id', 'previous id');
		await getTemplateVersionSource('tpl id', 'current id');
		expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
			'/api/v1/templates/tpl%20id/versions/previous%20id/source',
			'/api/v1/templates/tpl%20id/versions/current%20id/source',
		]);
	});

	it('creates a version with explicit classic values and same-template inheritance', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'ver-new' }));
		vi.stubGlobal('fetch', fetchMock);
		await createTemplateVersion('tpl-id', {
			file_id: 'file-id',
			variable_values: { image: 'debian' },
			inherit_variables_from_version_id: 'ver-old',
		});
		const init = fetchMock.mock.calls[0][1];
		expect(JSON.parse(String(init?.body))).toEqual({
			file_id: 'file-id',
			variable_values: { image: 'debian' },
			inherit_variables_from_version_id: 'ver-old',
		});
	});
});

describe('waitForTemplateVersion', () => {
	function version(jobStatus: string): TemplateVersionRecord {
		return {
			id: 'ver-id',
			template_id: 'tpl-id',
			organization_id: 'org-id',
			name: 'v1',
			message: '',
			readme: '',
			source_file_id: 'file-id',
			import_job_id: 'job-id',
			archived: false,
			job_status: jobStatus,
			workspace_count: 0,
			created_at: '2026-01-01T00:00:00Z',
			updated_at: '2026-01-01T00:00:00Z',
		};
	}

	it('polls until the import succeeds', async () => {
		const fetchVersion = vi
			.fn<(id: string) => Promise<TemplateVersionRecord>>()
			.mockResolvedValueOnce(version('running'))
			.mockResolvedValueOnce(version('succeeded'));
		const sleep = vi.fn<(ms: number) => Promise<void>>().mockResolvedValue(undefined);
		await expect(
			waitForTemplateVersion(version('pending'), { fetchVersion, sleep })
		).resolves.toMatchObject({ job_status: 'succeeded' });
		expect(fetchVersion).toHaveBeenCalledTimes(2);
		expect(sleep).toHaveBeenCalledTimes(2);
	});

	it('rejects failed imports instead of activating them', async () => {
		await expect(
			waitForTemplateVersion(version('failed'), { sleep: async () => {} })
		).rejects.toThrow(/import failed/);
	});

	it('times out an import that never settles', async () => {
		const times = [0, 0, 301];
		await expect(
			waitForTemplateVersion(version('pending'), {
				now: () => times.shift() ?? 301,
				timeoutMs: 300,
				sleep: async () => {},
				fetchVersion: async () => version('running'),
			})
		).rejects.toThrow(/did not settle in time/);
	});
});

describe('publishTemplateVersion', () => {
	it('creates, waits for a successful import, and only then activates', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(jsonResponse({ id: 'ver-new', name: 'v2', job_status: 'pending' }))
			.mockResolvedValueOnce(jsonResponse({ id: 'ver-new', name: 'v2', job_status: 'succeeded' }))
			.mockResolvedValueOnce(jsonResponse({ id: 'tpl-id', active_version_id: 'ver-new' }));
		vi.stubGlobal('fetch', fetchMock);

		const result = await publishTemplateVersion(
			'tpl-id',
			{ file_id: 'file-id', variable_values: { image: 'debian' } },
			{ sleep: async () => {} }
		);
		expect(result.version.job_status).toBe('succeeded');
		expect(result.template.active_version_id).toBe('ver-new');
		expect(fetchMock).toHaveBeenCalledTimes(3);
		expect(fetchMock.mock.calls.map((call) => call[1]?.method ?? 'GET')).toEqual([
			'POST',
			'GET',
			'PUT',
		]);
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

	it('publishes a version straight from an embedded starter (example_id lane)', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(jsonResponse({ id: 'ver-new', job_status: 'pending' }))
			.mockResolvedValueOnce(jsonResponse({ id: 'ver-new', job_status: 'succeeded' }))
			.mockResolvedValueOnce(jsonResponse({ id: 'tpl-id', active_version_id: 'ver-new' }));
		vi.stubGlobal('fetch', fetchMock);

		const result = await publishTemplateVersion(
			'tpl-id',
			{ example_id: 'docker-local', message: 'Published from the starter' },
			{ sleep: async () => {} }
		);
		expect(result.template.active_version_id).toBe('ver-new');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl-id/versions');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			example_id: 'docker-local',
			message: 'Published from the starter',
		});
	});
});

describe('template job control', () => {
	it('reads import logs with a resume cursor', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([]));
		vi.stubGlobal('fetch', fetchMock);
		await getTemplateVersionLogs('ver id', 12);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/versions/ver%20id/logs?follow=false&after=12');
	});

	it('cancels an import through the authorized mutation', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);
		await cancelTemplateVersion('ver-id');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/versions/ver-id/cancel');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');
	});

	it('creates, reads, and cancels a dry-run job', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ id: 'job-id', template_version_id: 'ver-id', status: 'pending' })
		);
		vi.stubGlobal('fetch', fetchMock);
		await createTemplateDryRun('ver-id', {
			workspace_name: 'dry-run',
			variable_values: { image: 'alpine' },
		});
		await getTemplateDryRun('ver-id', 'job-id');
		await cancelTemplateDryRun('ver-id', 'job-id');
		expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
			'/api/v1/versions/ver-id/dry-run',
			'/api/v1/versions/ver-id/dry-run/job-id',
			'/api/v1/versions/ver-id/dry-run/job-id/cancel',
		]);
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			workspace_name: 'dry-run',
			variable_values: { image: 'alpine' },
		});
	});
});

describe('provisioner tag intake', () => {
	const csrf = () => vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });

	it('omits the import tag key entirely when the editor reports inherit', async () => {
		csrf();
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'ver-new' }));
		vi.stubGlobal('fetch', fetchMock);
		await createTemplateVersion('tpl-id', { example_id: 'docker-local' });
		const body = JSON.parse(String(fetchMock.mock.calls[0][1]?.body));
		expect(body).toEqual({ example_id: 'docker-local' });
		expect('provisioner_tags' in body).toBe(false);
	});

	it('posts the exact custom tag map on the import body', async () => {
		csrf();
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'ver-new' }));
		vi.stubGlobal('fetch', fetchMock);
		await createTemplateVersion('tpl-id', {
			example_id: 'docker-local',
			provisioner_tags: { region: 'eu', scope: 'user' },
		});
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			example_id: 'docker-local',
			provisioner_tags: { region: 'eu', scope: 'user' },
		});
	});

	it('keeps an explicit empty import tag map on the wire (organization override)', async () => {
		csrf();
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'ver-new' }));
		vi.stubGlobal('fetch', fetchMock);
		await createTemplateVersion('tpl-id', { example_id: 'docker-local', provisioner_tags: {} });
		const body = JSON.parse(String(fetchMock.mock.calls[0][1]?.body));
		expect(body).toEqual({ example_id: 'docker-local', provisioner_tags: {} });
		expect(body.provisioner_tags).toEqual({});
	});

	it('keeps the omitted and explicit empty states apart on the dry-run body', async () => {
		csrf();
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ id: 'job-id', template_version_id: 'ver-id', status: 'pending' })
		);
		vi.stubGlobal('fetch', fetchMock);
		await createTemplateDryRun('ver-id', { workspace_name: 'a' });
		await createTemplateDryRun('ver-id', {
			workspace_name: 'b',
			provisioner_tags: { tier: 'gold' },
		});
		await createTemplateDryRun('ver-id', { workspace_name: 'c', provisioner_tags: {} });
		const bodies = fetchMock.mock.calls.map((call) => JSON.parse(String(call[1]?.body)));
		expect('provisioner_tags' in bodies[0]).toBe(false);
		expect(bodies[1]).toEqual({
			workspace_name: 'b',
			provisioner_tags: { tier: 'gold' },
		});
		expect(bodies[2]).toEqual({ workspace_name: 'c', provisioner_tags: {} });
	});

	it('decodes the server-pinned tags on the created job view', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				id: 'job-id',
				template_version_id: 'ver-id',
				initiator_id: 'user-id',
				status: 'pending',
				tags: { scope: 'user', owner: 'user-id', tier: 'gold' },
				created_at: '2026-01-01T00:00:00Z',
				started_at: null,
				completed_at: null,
				canceled_at: null,
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const job = await getTemplateDryRun('ver-id', 'job-id');
		expect(job.tags).toEqual({ scope: 'user', owner: 'user-id', tier: 'gold' });
	});

	it('reads the matched-provisioner diagnostics for the persisted tags', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ count: 2, available: 1, most_recently_seen: '2026-01-01T00:00:00Z' })
		);
		vi.stubGlobal('fetch', fetchMock);
		const matched = await getTemplateDryRunMatchedProvisioners('ver id', 'job id');
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/versions/ver%20id/dry-run/job%20id/matched-provisioners'
		);
		expect(matched).toEqual({
			count: 2,
			available: 1,
			most_recently_seen: '2026-01-01T00:00:00Z',
		});
	});
});

describe('template lifecycle routes', () => {
	it('patches template metadata with PATCH only carrying the merge keys', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'tpl-id', name: 'docker' }));
		vi.stubGlobal('fetch', fetchMock);

		await updateTemplate('tpl id', {
			display_name: 'Docker CE',
			deprecation_message: '',
			allow_renames: true,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl%20id');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PATCH');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			display_name: 'Docker CE',
			deprecation_message: '',
			allow_renames: true,
		});
	});

	it('deletes with and without the force query', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);

		await deleteTemplate('tpl-id');
		await deleteTemplate('tpl-id', { force: true });
		expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
			'/api/v1/templates/tpl-id',
			'/api/v1/templates/tpl-id?force=true',
		]);
		expect(fetchMock.mock.calls.map((call) => call[1]?.method)).toEqual(['DELETE', 'DELETE']);
	});

	it('patches the archive flag on a version', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ id: 'ver-id', archived: true, workspace_count: 2 })
		);
		vi.stubGlobal('fetch', fetchMock);

		const updated = await setTemplateVersionArchived('tpl-id', 'ver id', true);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl-id/versions/ver%20id');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PATCH');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ archived: true });
		expect(updated.archived).toBe(true);
		expect(updated.workspace_count).toBe(2);
	});

	it('posts the bulk cleanup with an explicit failed_only flag', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ archived_version_ids: ['ver-1', 'ver-2'] })
		);
		vi.stubGlobal('fetch', fetchMock);

		const result = await cleanupTemplateVersions('tpl-id', { failedOnly: true });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl-id/versions/cleanup');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			failed_only: true,
		});
		expect(result.archived_version_ids).toEqual(['ver-1', 'ver-2']);
	});

	it('defaults the cleanup body to the full sweep', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ archived_version_ids: [] }));
		vi.stubGlobal('fetch', fetchMock);

		const result = await cleanupTemplateVersions('tpl id');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templates/tpl%20id/versions/cleanup');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			failed_only: false,
		});
		expect(result.archived_version_ids).toEqual([]);
	});
});
