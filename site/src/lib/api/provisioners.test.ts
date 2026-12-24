import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cancelProvisionerJob, getProvisionerJob, listProvisionerJobs } from './provisioners';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const JOB_ID = '018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55';

function jobBody(status: string): Response {
	return new Response(
		JSON.stringify({
			id: JOB_ID,
			organization_id: '018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00',
			initiator_id: '018f6d7f-0000-7f2e-8a71-8f4d0e7b0000',
			kind: 'workspace_build',
			status,
			error: null,
			error_code: null,
			created_at: '2026-01-01T00:00:00Z',
			started_at: null,
			completed_at: null,
			canceled_at: null,
			file_id: '00000000-0000-0000-0000-000000000000',
			tags: {},
			queue_position: 0,
			queue_size: 0,
			input: {},
			available_worker_ids: [],
			logs_overflowed: false,
		}),
		{ status: 200, headers: { 'Content-Type': 'application/json' } }
	);
}

function pageBody(): Response {
	return new Response(JSON.stringify({ items: [], next_cursor: null }), {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
	});
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('provisioner job routes', () => {
	it('sends only the set filters and pins the page path', async () => {
		const fetchMock = vi.fn<Fetch>(async () => pageBody());
		vi.stubGlobal('fetch', fetchMock);

		const page = await listProvisionerJobs({ kind: 'workspace_build', status: 'pending' });
		expect(page.items).toEqual([]);

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.pathname).toBe('/api/v1/provisioner-jobs');
		expect(url.searchParams.get('kind')).toBe('workspace_build');
		expect(url.searchParams.get('status')).toBe('pending');
		expect(url.searchParams.has('organization_id')).toBe(false);
		expect(url.searchParams.has('after')).toBe(false);
		expect(url.searchParams.has('limit')).toBe(false);
	});

	it('joins multi-value filters into one comma-separated param each', async () => {
		const fetchMock = vi.fn<Fetch>(async () => pageBody());
		vi.stubGlobal('fetch', fetchMock);

		await listProvisionerJobs({
			kind: ['workspace_build', 'template_version_dry_run'],
			status: ['pending', 'failed'],
			ids: [JOB_ID, '018f6d7f-0000-7f2e-8a71-8f4d0e7b0000'],
			tags: { region: 'eu', tier: 'gold' },
			initiator: '018f6d7f-0000-7f2e-8a71-8f4d0e7b0000'
		});

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.searchParams.get('kind')).toBe('workspace_build,template_version_dry_run');
		expect(url.searchParams.get('status')).toBe('pending,failed');
		expect(url.searchParams.get('ids')).toBe(
			'018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55,018f6d7f-0000-7f2e-8a71-8f4d0e7b0000'
		);
		expect(url.searchParams.get('tags')).toBe('region=eu,tier=gold');
		expect(url.searchParams.get('initiator')).toBe('018f6d7f-0000-7f2e-8a71-8f4d0e7b0000');
	});

	it('drops empty arrays, empty tag maps, and blank scalars entirely', async () => {
		const fetchMock = vi.fn<Fetch>(async () => pageBody());
		vi.stubGlobal('fetch', fetchMock);

		await listProvisionerJobs({
			kind: [],
			status: '',
			ids: [],
			tags: {},
			initiator: '',
			organizationId: ''
		});

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.search).toBe('');
	});

	it('passes cursor pagination and organization filters through', async () => {
		const fetchMock = vi.fn<Fetch>(async () => pageBody());
		vi.stubGlobal('fetch', fetchMock);

		await listProvisionerJobs({
			organizationId: 'org 1',
			limit: 25,
			after: '42',
		});

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.searchParams.get('organization_id')).toBe('org 1');
		expect(url.searchParams.get('limit')).toBe('25');
		expect(url.searchParams.get('after')).toBe('42');
	});

	it('accepts a plain array page envelope from the server', async () => {
		const fetchMock = vi.fn<Fetch>(
			async () =>
				new Response(JSON.stringify([]), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				})
		);
		vi.stubGlobal('fetch', fetchMock);
		const page = await listProvisionerJobs();
		expect(page).toEqual({ items: [], next_cursor: null });
	});

	it('fetches one job by id under the provisioner-jobs path', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jobBody('running'));
		vi.stubGlobal('fetch', fetchMock);

		const job = await getProvisionerJob(JOB_ID);
		expect(job.status).toBe('running');

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.pathname).toBe(`/api/v1/provisioner-jobs/${JOB_ID}`);
	});

	it('posts cancel under the job id and decodes the updated job', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jobBody('canceling'));
		vi.stubGlobal('fetch', fetchMock);

		const job = await cancelProvisionerJob(JOB_ID);
		expect(job.status).toBe('canceling');

		const call = fetchMock.mock.calls[0];
		const url = new URL(String(call[0]), 'https://libredev.test');
		expect(url.pathname).toBe(`/api/v1/provisioner-jobs/${JOB_ID}/cancel`);
		expect((call[1] as RequestInit).method).toBe('POST');
	});

	it('surfaces a terminal cancel conflict as an ApiError with the envelope', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(
			async () =>
				new Response(
					JSON.stringify({ message: 'The job has already completed.', code: 'CONFLICT' }),
					{ status: 409, headers: { 'Content-Type': 'application/json' } }
				)
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(cancelProvisionerJob(JOB_ID)).rejects.toMatchObject({
			status: 409,
			code: 'CONFLICT',
			message: 'The job has already completed.',
		});
	});

	it('builds the mounted scoped-key paths and never a log path', () => {
		// Scoped-key CRUD is now a mounted Core surface (create returns the
		// one-time daemon token; delete is revocation). Job logs stay
		// unmounted. Pin the executable surface (comments excluded — the
		// header deliberately names the unmounted path): only mounted paths
		// may appear.
		const source = readFileSync(new URL('./provisioners.ts', import.meta.url), 'utf8');
		const code = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
		expect(code).toContain("'/provisioner-jobs'");
		expect(code).toContain('`/provisioner-jobs/${encodeURIComponent(id)}`');
		expect(code).toContain("'/provisioners/keys'");
		expect(code).toContain('`/provisioners/keys/${encodeURIComponent(id)}`');
		expect(code).toContain('/provisioners/keys?organization_id=');
		expect(code).not.toContain('/logs');
	});
});
