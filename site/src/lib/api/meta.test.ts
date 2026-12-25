import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	deploymentBrowserOnly,
	deploymentOwnerWorkspaceExecDisabled,
	getDeploymentConfig,
	getDeploymentSshConfig,
	getDeploymentStats,
	listRegions,
	type DeploymentConfig,
} from './meta';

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

describe('operational meta API', () => {
	it('reads the regions envelope for the navbar', async () => {
		const region = {
			id: '1',
			name: 'primary',
			display_name: 'embedded',
			icon_url: '',
			healthy: true,
			path_app_url: 'https://control.example/',
			wildcard_hostname: '*.apps.example',
			subdomain_app_url: 'https://apps.example/',
			token_handler_allowlist: ['vscode://coder.coder-remote/open'],
			code: 'embedded',
			health: {
				status: 'ok',
				warnings: [],
				connected_peers: 1,
				expected_peers: 1,
			},
		};
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ regions: [region] }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(listRegions()).resolves.toEqual([region]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/regions');
	});

	it('reads separate safe config values and option metadata', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				read_only: true,
				config: {
					'mesh.enable': true,
					'postgres.url': null,
					token_handler_allowlist: ['vscode://coder.coder-remote/open'],
				},
				options: [
					{
						name: 'token_handler_allowlist',
						type: 'array',
						value: ['vscode://coder.coder-remote/open'],
						description: 'Custom token handlers.',
						redacted: false,
					},
					{
						name: 'mesh.enable',
						type: 'boolean',
						value: true,
						description: 'Whether the mesh coordinator runs.',
						redacted: false,
					},
					{
						name: 'postgres.url',
						type: 'string',
						value: null,
						description: 'PostgreSQL connection string; never returned.',
						redacted: true,
					},
				],
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const config = await getDeploymentConfig();
		expect(config.config['mesh.enable']).toBe(true);
		expect(config.config['postgres.url']).toBeNull();
		expect(config.config.token_handler_allowlist).toEqual(['vscode://coder.coder-remote/open']);
		expect(config.options.find((option) => option.name === 'postgres.url')).toMatchObject({
			redacted: true,
			value: null,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/deployment/config');
	});

	it('reads degraded deployment stats and server-driven SSH settings', async () => {
		const statsBody = {
			aggregated_from: '2026-12-23T10:00:00Z',
			collected_at: '2026-12-23T10:15:00Z',
			next_update_at: '2026-12-23T10:15:00Z',
			workspaces: {
				pending: 0,
				building: 0,
				running: 1,
				failed: 0,
				stopped: 0,
				status_counts: { running: 1 },
				connection_latency_ms: { p50: null, p95: null },
				rx_bytes: null,
				tx_bytes: 12,
				traffic_partial: true,
			},
			session_count: {
				apps: {},
				ssh: 1,
				reconnecting_pty: 0,
				workspace_app: 0,
				port_forwarding: 0,
				tunnel: 0,
				total: 1,
			},
			degraded: true,
			warnings: ['TRAFFIC_PARTIAL'],
		};
		const fetchMock = vi.fn<Fetch>(async (input) => {
			if (input === '/api/v1/deployment/stats') return jsonResponse(statsBody);
			if (input === '/api/v1/deployment/ssh') {
				return jsonResponse({
					hostname_prefix: 'libredev-',
					hostname_suffix: 'workspaces.example',
					ssh_config_options: { ConnectTimeout: '5', ForwardAgent: 'no' },
				});
			}
			throw new Error(`unexpected URL ${String(input)}`);
		});
		vi.stubGlobal('fetch', fetchMock);

		const stats = await getDeploymentStats();
		expect(stats.workspaces.rx_bytes).toBeNull();
		expect(stats.workspaces.traffic_partial).toBe(true);
		expect(stats.degraded).toBe(true);
		await expect(getDeploymentSshConfig()).resolves.toMatchObject({
			hostname_suffix: 'workspaces.example',
			ssh_config_options: { ConnectTimeout: '5', ForwardAgent: 'no' },
		});
		expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
			'/api/v1/deployment/stats',
			'/api/v1/deployment/ssh',
		]);
	});
});

describe('connection-policy config readers', () => {
	const config = (values: DeploymentConfig['config']): DeploymentConfig => ({
		read_only: false,
		config: values,
		options: [],
	});

	it('reads both projected booleans', () => {
		expect(deploymentBrowserOnly(config({ browser_only: true }))).toBe(true);
		expect(deploymentOwnerWorkspaceExecDisabled(config({ disable_owner_role_workspace_execution: true }))).toBe(
			true
		);
	});

	it('treats false, non-boolean, and absence as unrestricted', () => {
		for (const values of [
			{ browser_only: false, disable_owner_role_workspace_execution: false },
			{ browser_only: 'yes', disable_owner_role_workspace_execution: 1 },
			{},
		]) {
			expect(deploymentBrowserOnly(config(values))).toBe(false);
			expect(deploymentOwnerWorkspaceExecDisabled(config(values))).toBe(false);
		}
	});

	it('treats an undefined config (older server, failed read) as unrestricted', () => {
		expect(deploymentBrowserOnly(undefined)).toBe(false);
		expect(deploymentOwnerWorkspaceExecDisabled(undefined)).toBe(false);
	});
});
