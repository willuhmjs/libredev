import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './client';
import {
	externalAgentCredentialsPath,
	getExternalAgentCredentials,
	type ExternalAgentCredentials,
} from './external-agents';
import { externalAgentCredentialsQueryOptions } from './queries/external-agents';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const TOKEN = 'ldv_ag_Credential-T3st_S3cret';

function jsonResponse(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('externalAgentCredentialsPath', () => {
	it('escapes both path segments', () => {
		expect(externalAgentCredentialsPath('ws id/..', 'metal box')).toBe(
			`/workspaces/${encodeURIComponent('ws id/..')}/external-agent/${encodeURIComponent('metal box')}/credentials`
		);
		expect(externalAgentCredentialsPath('w1', 'metal')).toBe(
			'/workspaces/w1/external-agent/metal/credentials'
		);
	});
});

describe('getExternalAgentCredentials', () => {
	it('issues a plain GET and returns the credential pair', async () => {
		const body: ExternalAgentCredentials = {
			command: `curl -fsSL "https://x.test/api/v1/init-script/linux/amd64" | LIBREDEV_AGENT_TOKEN="${TOKEN}" sh`,
			agent_token: TOKEN,
		};
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(200, body));
		vi.stubGlobal('fetch', fetchMock);
		const credentials = await getExternalAgentCredentials('workspace-1', 'metal');
		expect(credentials.agent_token).toBe(TOKEN);
		expect(credentials.command).toContain('LIBREDEV_AGENT_TOKEN');
		const [url, init] = fetchMock.mock.calls[0];
		expect(String(url)).toBe('/api/v1/workspaces/workspace-1/external-agent/metal/credentials');
		expect(String(url)).not.toContain(TOKEN);
		expect(init?.method ?? 'GET').toBe('GET');
		// GET never demands the double-submit proof; credentials ride the cookie.
		expect((init?.headers as Headers).get('X-CSRF-Token')).toBeNull();
		expect(init?.credentials).toBe('include');
	});

	it('decodes token-free identity credentials without requiring agent_token', async () => {
		const body: ExternalAgentCredentials = {
			command: `curl -fsSL "https://x.test/api/v1/init-script/linux/amd64" | LIBREDEV_AGENT_AUTH="aws-instance-identity" LIBREDEV_AGENT_NAME="metal" sh`,
			identity_provider: 'aws-instance-identity',
		};
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(200, body));
		vi.stubGlobal('fetch', fetchMock);
		const credentials = await getExternalAgentCredentials('workspace-1', 'metal');
		expect(credentials.identity_provider).toBe('aws-instance-identity');
		expect(credentials.agent_token).toBeUndefined();
		expect(credentials.command).not.toContain('LIBREDEV_AGENT_TOKEN');
	});

	it('rejects every refusal with the fixed 404 (no cause disclosure)', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(404, {
				message: 'Resource not found or you do not have access to this resource',
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		await expect(getExternalAgentCredentials('workspace-1', 'metal')).rejects.toMatchObject({
			status: 404,
		});
		await getExternalAgentCredentials('workspace-1', 'metal').catch((error: unknown) => {
			expect(error).toBeInstanceOf(ApiError);
		});
	});

	it('surfaces non-404 failures as retryable transport/server errors', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(503, { message: 'down' }));
		vi.stubGlobal('fetch', fetchMock);
		await expect(getExternalAgentCredentials('w', 'a')).rejects.toMatchObject({ status: 503 });
	});
});

describe('externalAgentCredentialsQueryOptions', () => {
	it('stays disabled until workspace, agent, and intent are all set', () => {
		expect(externalAgentCredentialsQueryOptions(undefined, 'metal', true).enabled).toBe(false);
		expect(externalAgentCredentialsQueryOptions('w1', undefined, true).enabled).toBe(false);
		expect(externalAgentCredentialsQueryOptions('w1', 'metal', false).enabled).toBe(false);
		expect(externalAgentCredentialsQueryOptions('w1', 'metal', true).enabled).toBe(true);
	});

	it('keys by workspace+agent and never retries the terminal 404', () => {
		const options = externalAgentCredentialsQueryOptions('w1', 'metal', true);
		expect(options.queryKey).toEqual(['external-agent', 'credentials', 'w1', 'metal']);
		expect(options.retry).toBe(0);
		expect(options.staleTime).toBe(0);
	});
});
