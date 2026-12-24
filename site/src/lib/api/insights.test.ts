import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	getDaus,
	getTemplateInsights,
	getUsageInsights,
	getUserActivityInsights,
	getUserLatencyInsights,
	getUserStatusCounts,
} from './insights';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
	});
}

afterEach(() => vi.unstubAllGlobals());

const window = {
	startTime: '2026-01-01T00:00:00Z',
	endTime: '2026-01-08T00:00:00Z',
	templateIds: ['template-id'],
};

describe('insights client contracts', () => {
	it('requests template report and interval sections with the template scope', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ interval_reports: [] }));
		vi.stubGlobal('fetch', fetchMock);
		await getTemplateInsights(window);
		const params = new URLSearchParams({
			start_time: window.startTime,
			end_time: window.endTime,
			template_ids: 'template-id',
			interval: 'day',
			sections: 'report,interval_reports',
		});
		expect(fetchMock.mock.calls[0][0]).toBe(`/api/v1/insights/templates?${params}`);
	});

	it('requests latency for the same template and window', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ report: { users: [] } }));
		vi.stubGlobal('fetch', fetchMock);
		await getUserLatencyInsights(window);
		const params = new URLSearchParams({
			start_time: window.startTime,
			end_time: window.endTime,
			template_ids: 'template-id',
		});
		expect(fetchMock.mock.calls[0][0]).toBe(`/api/v1/insights/user-latency?${params}`);
	});

	it('forwards DAU timezone and organization scope', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ entries: [] }));
		vi.stubGlobal('fetch', fetchMock);
		await getDaus({
			startTime: window.startTime,
			endTime: window.endTime,
			tzOffset: -5,
			organizationId: 'org-id',
		});
		const params = new URLSearchParams({
			start_time: window.startTime,
			end_time: window.endTime,
			organization_id: 'org-id',
			tz_offset: '-5',
		});
		expect(fetchMock.mock.calls[0][0]).toBe(`/api/v1/insights/daus?${params}`);
	});

	it('forwards user-status timezone', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ status_counts: {} }));
		vi.stubGlobal('fetch', fetchMock);
		await getUserStatusCounts({
			startTime: window.startTime,
			endTime: window.endTime,
			timezone: 'UTC',
		});
		const params = new URLSearchParams({
			start_time: window.startTime,
			end_time: window.endTime,
			timezone: 'UTC',
		});
		expect(fetchMock.mock.calls[0][0]).toBe(`/api/v1/insights/user-status-counts?${params}`);
	});

	it('requests user activity with the same template and window', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ report: { users: [] } })
		);
		vi.stubGlobal('fetch', fetchMock);
		await getUserActivityInsights(window);
		const params = new URLSearchParams({
			start_time: window.startTime,
			end_time: window.endTime,
			template_ids: 'template-id',
		});
		expect(fetchMock.mock.calls[0][0]).toBe(`/api/v1/insights/user-activity?${params}`);
	});

	it('passes NULL end-user attribution through unchanged (0054)', async () => {
		// The fetch layer must not rename or substitute null user_id,
		// username, or avatar_url — the "unknown end user" state has to
		// survive to the DTO exactly as recorded.
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				report: {
					start_time: window.startTime,
					end_time: window.endTime,
					template_ids: [],
					users: [
						{ template_ids: [], user_id: 'user-id', username: 'ada', avatar_url: '', seconds: 60 },
						{ template_ids: [], user_id: null, username: null, avatar_url: null, seconds: 4242 },
					],
				},
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const parsed = await getUserActivityInsights(window);
		expect(parsed.report.users[0].user_id).toBe('user-id');
		expect(parsed.report.users[1].user_id).toBeNull();
		expect(parsed.report.users[1].username).toBeNull();
		expect(parsed.report.users[1].avatar_url).toBeNull();
		expect(parsed.report.users[1].seconds).toBe(4242);
	});

	it('adapts the usage window to offset and whole-day width', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({}));
		vi.stubGlobal('fetch', fetchMock);
		await getUsageInsights({
			startTime: window.startTime,
			endTime: window.endTime,
			organizationId: 'org-id',
		});
		const params = new URLSearchParams({
			offset: window.startTime,
			width_days: '7',
			organization_id: 'org-id',
		});
		expect(fetchMock.mock.calls[0][0]).toBe(`/api/v1/insights/usage?${params}`);
	});
});
