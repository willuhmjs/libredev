import { render } from 'svelte/server';
import { describe, expect, it, vi } from 'vitest';
import type { ExternalAgentDescriptor } from '$lib/external-agent';
import ExternalAgentInstall from './external-agent-install.svelte';

// The panel fetches lazily: SSR renders always start un-requested, so the
// token-bearing branches cannot render before the user explicitly asks.
// reactiveQuery is stubbed to hand back a *loaded* credential anyway — if
// any token leaked into the initial render, the assertions would catch it.
const TOKEN = 'ldv_ag_Ssr-T0ken_Zx9KpQ';

vi.mock('$lib/query.svelte', () => ({
	reactiveQuery: () => ({
		data: {
			command: `curl -fsSL "https://ldv.example.test/api/v1/init-script/linux/amd64" | LIBREDEV_AGENT_TOKEN="${TOKEN}" sh`,
			agent_token: TOKEN,
		},
		error: null,
		isPending: false,
		refetch: () => Promise.resolve(),
	}),
}));

function descriptor(overrides: Partial<ExternalAgentDescriptor> = {}): ExternalAgentDescriptor {
	return {
		name: 'metal',
		operatingSystem: 'linux',
		architecture: 'amd64',
		compat: false,
		...overrides,
	};
}

describe('ExternalAgentInstall', () => {
	it('renders an honest empty state without a credential request', () => {
		const { body } = render(ExternalAgentInstall, {
			props: { workspaceId: 'ws-1', agents: [] },
		});
		expect(body).toContain('No external agents on the latest build');
		expect(body).not.toContain('Load install command');
	});

	it('starts behind an explicit load and never renders the token unprompted', () => {
		const { body } = render(ExternalAgentInstall, {
			props: { workspaceId: 'ws-1', agents: [descriptor()] },
		});
		expect(body).toContain('data-testid="external-agent-install"');
		expect(body).toContain('Load install command');
		expect(body).toContain('connect access');
		// The stubbed query already "holds" a credential; the lazy gate
		// must keep it (and any command embedding it) off the screen.
		expect(body).not.toContain(TOKEN);
		expect(body).not.toContain('LIBREDEV_AGENT_TOKEN');
	});

	it('renders the agent picker and the served platform matrix', () => {
		const { body } = render(ExternalAgentInstall, {
			props: {
				workspaceId: 'ws-1',
				agents: [
					descriptor(),
					descriptor({ name: 'vm', operatingSystem: 'windows', compat: true }),
				],
			},
		});
		expect(body).toContain('data-testid="external-agent-select"');
		expect(body).toContain('metal');
		expect(body).toContain('vm');
		expect(body).toContain('coder-compatible resource');
		expect(body).toContain('data-testid="external-agent-os"');
		expect(body).toContain('data-testid="external-agent-arch"');
		for (const os of ['linux', 'windows', 'macos', 'freebsd', 'openbsd']) {
			expect(body).toContain(`value="${os}"`);
		}
		for (const arch of ['amd64', 'armv7', 'arm64']) {
			expect(body).toContain(`value="${arch}"`);
		}
	});

	it('seeds platform selects from the selected agent declaration', () => {
		const { body } = render(ExternalAgentInstall, {
			props: {
				workspaceId: 'ws-1',
				agents: [descriptor({ operatingSystem: 'windows', architecture: 'arm64' })],
			},
		});
		// SSR marks the bound option selected for the declared platform.
		expect(body).toContain('value="windows" selected=""');
		expect(body).toContain('value="arm64" selected=""');
	});
});
