import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '$lib/api/client';
import type { ExternalAgentDescriptor } from '$lib/external-agent';
import ExternalAgentInstall from './external-agent-install.svelte';

const mock = vi.hoisted(() => ({
	data: null as null | {
		command: string;
		agent_token?: string;
		identity_provider?:
			'aws-instance-identity' | 'azure-instance-identity' | 'google-instance-identity';
	},
	error: null as null | unknown,
	isPending: false,
}));

vi.mock('$lib/query.svelte', () => ({
	reactiveQuery: () => ({
		data: mock.data,
		error: mock.error,
		isPending: mock.isPending,
		refetch: () => Promise.resolve(),
	}),
}));

function descriptor(): ExternalAgentDescriptor {
	return {
		name: 'metal',
		operatingSystem: 'linux',
		architecture: 'amd64',
		compat: false,
	};
}

function renderPanel() {
	return render(ExternalAgentInstall, {
		props: { workspaceId: 'ws-1', agents: [descriptor()], initiallyRequested: true },
	});
}

beforeEach(() => {
	mock.data = {
		command: `curl -fsSL "https://ldv.example.test/api/v1/init-script/linux/amd64" | LIBREDEV_AGENT_AUTH="aws-instance-identity" LIBREDEV_AGENT_NAME="metal" sh`,
		identity_provider: 'aws-instance-identity',
	};
	mock.error = null;
	mock.isPending = false;
});

describe('ExternalAgentInstall identity flow', () => {
	it('renders the declared provider and a token-free command without a reveal control', () => {
		const { body } = renderPanel();
		expect(body).toContain('data-testid="external-agent-identity-provider"');
		expect(body).toContain('aws-instance-identity');
		expect(body).toContain('LIBREDEV_AGENT_AUTH="aws-instance-identity"');
		expect(body).toContain('LIBREDEV_AGENT_NAME="metal"');
		expect(body).toContain('Token-free command');
		expect(body).not.toContain('LIBREDEV_AGENT_TOKEN');
		expect(body).not.toContain('ldv_ag_');
		expect(body).not.toContain('data-testid="external-agent-reveal"');
	});

	it('preserves every supported provider without embedding a token', () => {
		for (const provider of [
			'aws-instance-identity',
			'azure-instance-identity',
			'google-instance-identity',
		] as const) {
			mock.data = {
				command: `curl -fsSL "https://ldv.example.test/api/v1/init-script/linux/amd64" | LIBREDEV_AGENT_AUTH="${provider}" LIBREDEV_AGENT_NAME="metal" sh`,
				identity_provider: provider,
			};
			const { body } = renderPanel();
			expect(body).toContain(`LIBREDEV_AGENT_AUTH="${provider}"`);
			expect(body).toContain(`value="${provider}"`);
			expect(body).not.toContain('LIBREDEV_AGENT_TOKEN');
		}
	});

	it('keeps an explicit loading state', () => {
		mock.data = null;
		mock.isPending = true;
		const { body } = renderPanel();
		expect(body).toContain('data-testid="external-agent-loading"');
		expect(body).toContain('Loading install command');
	});

	it('shows authorized configuration errors with retry', () => {
		mock.data = null;
		mock.error = new ApiError(400, { message: 'identity_provider is missing' });
		const { body } = renderPanel();
		expect(body).toContain('data-testid="external-agent-error"');
		expect(body).toContain('identity_provider is missing');
		expect(body).toContain('Retry');
	});

	it('explains an incomplete identity response instead of showing an empty command', () => {
		mock.data = { command: '' };
		const { body } = renderPanel();
		expect(body).toContain('data-testid="external-agent-configuration-error"');
		expect(body).toContain('incomplete identity configuration');
	});
});
