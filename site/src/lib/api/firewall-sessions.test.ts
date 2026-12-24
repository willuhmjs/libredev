import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './client';
import { fetchNetworkSessionLogs, getNetworkSession } from './firewall-sessions';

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

function stubFetch(response: Response) {
	const fetchMock = vi.fn<Fetch>(async () => response);
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

describe('firewall session client', () => {
	it('reads a session by id through the organization-scoped route', async () => {
		const detail = {
			id: 'session-1',
			agent_id: 'agent-1',
			workspace_id: 'workspace-1',
			organization_id: 'org-1',
			owner_id: 'owner-1',
			confined_process_name: 'sandbox',
			last_sequence_number: 4,
			started_at: '2026-12-20T00:00:00Z',
			updated_at: null,
			agent_name: 'agent-one',
			workspace_name: 'workspace-one',
			workspace_owner: 'ada',
			can_read_workspace: true,
		};
		const fetchMock = stubFetch(jsonResponse(detail));
		await expect(getNetworkSession('org-1', 'session-1')).resolves.toEqual(detail);
		expect(fetchMock.mock.calls[0]?.[0]).toBe(
			'/api/v1/organizations/org-1/network/sessions/session-1'
		);
	});

	it('encodes ascending after/before bounds, limit, and decision filters', async () => {
		const page = { decisions: [], next_sequence_number: 8 };
		const fetchMock = stubFetch(jsonResponse(page));
		await expect(
			fetchNetworkSessionLogs('org-1', 'session-1', {
				after: 2,
				before: 9,
				limit: 50,
				decision: 'deny',
			})
		).resolves.toEqual(page);
		expect(fetchMock.mock.calls[0]?.[0]).toBe(
			'/api/v1/organizations/org-1/network/sessions/session-1/logs?after=2&before=9&limit=50&decision=deny'
		);
	});

	it('preserves unknown-session and permission errors for the drill-down states', async () => {
		stubFetch(jsonResponse({ message: 'not found', code: 'NOT_FOUND' }, 404));
		const missing = await getNetworkSession('org-1', 'missing').catch((error: unknown) => error);
		expect(missing).toBeInstanceOf(ApiError);
		expect((missing as ApiError).status).toBe(404);

		stubFetch(jsonResponse({ message: 'forbidden', code: 'FORBIDDEN' }, 403));
		const forbidden = await fetchNetworkSessionLogs('org-1', 'session-1').catch(
			(error: unknown) => error
		);
		expect(forbidden).toBeInstanceOf(ApiError);
		expect((forbidden as ApiError).status).toBe(403);
	});
});
