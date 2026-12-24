import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './client';
import {
	fetchAgentDecisions,
	fetchOrganizationDecisions,
	getFirewallPolicy,
	getFirewallPolicyVersions,
	listNetworkSessions,
} from './firewall';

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

describe('getFirewallPolicy', () => {
	it('requests the canonical policy path and returns the live version', async () => {
		const policy = {
			organization_id: 'org-1',
			enabled: true,
			default_action: 'deny',
			version: 2,
			rules: [
				{
					id: 'rule-1',
					priority: 100,
					action: 'allow',
					direction: 'outbound',
					protocol: 'any',
					network: '10.0.0.0/8',
					port_min: null,
					port_max: null,
				},
			],
			updated_at: '2026-12-20T00:00:00Z',
		};
		const fetchMock = stubFetch(jsonResponse(policy));
		await expect(getFirewallPolicy('org-1')).resolves.toEqual(policy);
		expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/organizations/org-1/firewall/policy');
	});

	it('surfaces the agent_firewall/read denial as an ApiError for degradation', async () => {
		stubFetch(jsonResponse({ message: 'nope', code: 'FORBIDDEN' }, 403));
		await expect(getFirewallPolicy('org-1')).rejects.toMatchObject({
			name: 'ApiError',
			status: 403,
		});
	});
});

describe('decision pages', () => {
	it('requests the organization trail and returns the cursor page', async () => {
		const body = { decisions: [], next_sequence_number: 0 };
		const fetchMock = stubFetch(jsonResponse(body));
		await expect(fetchOrganizationDecisions('org-1')).resolves.toEqual(body);
		expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/organizations/org-1/network/decisions');
	});

	it('encodes after, limit, decision, and agent filters in order', async () => {
		const fetchMock = stubFetch(jsonResponse({ decisions: [], next_sequence_number: 9 }));
		const page = await fetchOrganizationDecisions('org-1', {
			after: 9,
			limit: 200,
			decision: 'deny',
			agentId: 'agent-9',
		});
		expect(page.next_sequence_number).toBe(9);
		expect(fetchMock.mock.calls[0]?.[0]).toBe(
			'/api/v1/organizations/org-1/network/decisions?after=9&limit=200&decision=deny&agent_id=agent-9'
		);
	});

	it('drives the per-agent timeline twin with the same query shape', async () => {
		const fetchMock = stubFetch(jsonResponse({ decisions: [], next_sequence_number: 0 }));
		await fetchAgentDecisions('agent-1', { after: 3, limit: 50 });
		expect(fetchMock.mock.calls[0]?.[0]).toBe(
			'/api/v1/agents/agent-1/network-decisions?after=3&limit=50'
		);
	});

	it('propagates the non-member 403 on the trail (no empty-list oracle)', async () => {
		stubFetch(jsonResponse({ message: 'forbidden', code: 'FORBIDDEN' }, 403));
		const error = await fetchOrganizationDecisions('org-1').catch((error: unknown) => error);
		expect(error).toBeInstanceOf(ApiError);
		expect((error as ApiError).status).toBe(403);
	});
});

describe('session and version reads', () => {
	it('lists sessions with the owner/auditor RBAC path', async () => {
		const fetchMock = stubFetch(jsonResponse([]));
		await expect(listNetworkSessions('org-1', { agentId: 'a-1', limit: 25 })).resolves.toEqual([]);
		expect(fetchMock.mock.calls[0]?.[0]).toBe(
			'/api/v1/organizations/org-1/network/sessions?agent_id=a-1&limit=25'
		);
	});

	it('reads publish history newest-first', async () => {
		const versions = [
			{
				version: 2,
				enabled: true,
				default_action: 'deny',
				created_by: 'user-1',
				created_at: '2026-12-21T00:00:00Z',
			},
		];
		const fetchMock = stubFetch(jsonResponse(versions));
		await expect(getFirewallPolicyVersions('org-1')).resolves.toEqual(versions);
		expect(fetchMock.mock.calls[0]?.[0]).toBe(
			'/api/v1/organizations/org-1/firewall/policy/versions?limit=20'
		);
	});
});
