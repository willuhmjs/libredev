import { describe, expect, it, vi } from 'vitest';
import {
	formatWorkspaceSegment,
	getAppHref,
	parseWorkspaceSegment,
	terminalHref,
	vscodeDesktopHref,
	workspaceHref,
} from './urls';
import type { App, Workspace } from './api/types.gen';

const ws: Pick<Workspace, 'name' | 'owner_name'> = { name: 'dev', owner_name: 'alice' };

function app(overrides: Partial<App>): App {
	return {
		id: 'app-id',
		slug: 'code',
		display_name: 'code-server',
		url: null,
		external: false,
		command: null,
		icon: '',
		subdomain: false,
		subdomain_name: null,
		sharing_level: 'owner',
		healthcheck: null,
		health: 'disabled',
		group: null,
		hidden: false,
		open_in: 'tab',
		tooltip: '',
		statuses: [],
		...overrides,
	};
}

describe('workspace segment grammar (F6)', () => {
	it('parses a bare workspace segment', () => {
		expect(parseWorkspaceSegment('dev')).toEqual({ name: 'dev' });
	});

	it('splits the agent suffix', () => {
		expect(parseWorkspaceSegment('dev.main')).toEqual({ name: 'dev', agent: 'main' });
	});

	it('round-trips through format', () => {
		expect(formatWorkspaceSegment({ name: 'dev', agent: 'main' })).toBe('dev.main');
		expect(formatWorkspaceSegment({ name: 'dev' })).toBe('dev');
	});

	it('builds canonical hrefs', () => {
		expect(workspaceHref({ owner: 'alice', workspace: 'dev' })).toBe('/@alice/dev');
		expect(workspaceHref({ owner: 'alice', workspace: 'dev', agent: 'main' })).toBe(
			'/@alice/dev.main'
		);
		expect(terminalHref({ owner: 'alice', workspace: 'dev', agent: 'main' })).toBe(
			'/@alice/dev.main/terminal'
		);
		expect(terminalHref({ owner: 'alice', workspace: 'dev' }, { app: 'code' })).toBe(
			'/@alice/dev/terminal?app=code'
		);
	});
});

describe('vscodeDesktopHref', () => {
	it('uses the workspace SSH host for a single agent', () => {
		expect(vscodeDesktopHref({ owner: 'alice', workspace: 'dev' })).toBe(
			'vscode-remote://ssh-remote+libredev-dev/home/coder/workspace'
		);
	});

	it('qualifies the SSH host when an agent is selected', () => {
		expect(vscodeDesktopHref({ owner: 'alice', workspace: 'dev', agent: 'main' })).toBe(
			'vscode-remote://ssh-remote+libredev-main.dev.alice/home/coder/workspace'
		);
	});
});

describe('getAppHref link rules (spec 09)', () => {
	it('keeps the trailing slash on a path-app fallback', async () => {
		const href = await getAppHref(app({ url: 'http://127.0.0.1:8080' }), ws, 'main');
		expect(href).toBe('/@alice/dev.main/apps/code/');
	});

	it('uses only the server-precomputed subdomain label', async () => {
		const href = await getAppHref(
			app({ subdomain: true, subdomain_name: 'code--main--dev--alice' }),
			ws,
			'main',
			{ wildcardHostname: 'apps.example.com' }
		);
		expect(href).toBe('https://code--main--dev--alice.apps.example.com/');

		await expect(
			getAppHref(app({ subdomain: true }), ws, 'main', {
				wildcardHostname: 'apps.example.com',
			})
		).rejects.toThrow('subdomain_name');
	});

	it('opens command apps in the terminal even when they also have a URL', async () => {
		const href = await getAppHref(
			app({ command: 'htop', url: 'https://unused.example.com', external: true }),
			ws,
			'main'
		);
		expect(href).toBe('/@alice/dev.main/terminal?app=code');
	});

	it.each(['8080', '8080s'])('rejects numeric path-port fallback for %s', async (slug) => {
		await expect(
			getAppHref(app({ slug, url: 'http://127.0.0.1:8080' }), ws, 'main')
		).rejects.toThrow('numeric');
	});

	it('mints a session token only for an allowlisted custom handler and matching deployment', async () => {
		const mintToken = vi.fn(async () => 'ldv_ot_deadbeef');
		const url =
			'vscode://example.com/open?token=$SESSION_TOKEN&url=https%3A%2F%2Flibredev.example.com';
		const href = await getAppHref(app({ external: true, url }), ws, 'main', {
			mintToken,
			deploymentUrl: 'https://libredev.example.com',
			tokenHandlerAllowlist: ['vscode://example.com/open'],
		});

		expect(href).toBe(
			'vscode://example.com/open?token=ldv_ot_deadbeef&url=https%3A%2F%2Flibredev.example.com'
		);
		expect(mintToken).toHaveBeenCalledTimes(1);
	});

	it('never substitutes a token into an HTTP(S) URL', async () => {
		const mintToken = vi.fn(async () => 'ldv_ot_deadbeef');
		const url =
			'https://app.example.com/open?token=$SESSION_TOKEN&url=https%3A%2F%2Flibredev.example.com';

		await expect(
			getAppHref(app({ external: true, url }), ws, 'main', {
				mintToken,
				deploymentUrl: 'https://libredev.example.com',
				tokenHandlerAllowlist: ['https://app.example.com/open'],
			})
		).resolves.toBe(url);
		expect(mintToken).not.toHaveBeenCalled();
	});

	it('leaves tokens untouched for disallowed handlers, mismatched deployments, and legacy placeholders', async () => {
		const mintToken = vi.fn(async () => 'ldv_ot_deadbeef');
		const options = {
			mintToken,
			deploymentUrl: 'https://libredev.example.com',
			tokenHandlerAllowlist: ['vscode://example.com/open'],
		};
		const wrongDeployment =
			'vscode://example.com/open?token=$SESSION_TOKEN&url=https%3A%2F%2Fother.example.com';
		const disallowedHandler =
			'vscode://other.example.com/open?token=$SESSION_TOKEN&url=https%3A%2F%2Flibredev.example.com';
		const legacy = 'vscode://example.com/open?token=%TOKEN%&url=https%3A%2F%2Flibredev.example.com';

		for (const url of [wrongDeployment, disallowedHandler, legacy]) {
			await expect(getAppHref(app({ external: true, url }), ws, 'main', options)).resolves.toBe(
				url
			);
		}
		expect(mintToken).not.toHaveBeenCalled();
	});
});
