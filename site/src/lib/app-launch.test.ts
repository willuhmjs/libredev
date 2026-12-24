import { describe, expect, it, vi } from 'vitest';
import type { App } from './api/types.gen';
import {
	agentIsLive,
	appHealthDotClass,
	appHealthView,
	appTileTitle,
	buildAppLinkOptions,
	groupAppTiles,
	resolveAppEmbedSrc,
} from './app-launch';

function app(overrides: Partial<App>): App {
	return {
		id: 'app-id',
		slug: 'code',
		display_name: 'code-server',
		url: 'http://127.0.0.1:19999',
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
		open_in: 'slim_window',
		tooltip: '',
		statuses: [],
		...overrides,
	};
}

describe('appHealthView (spec 16 health vocabulary)', () => {
	it('treats a live agent with no healthcheck as available', () => {
		expect(appHealthView(app({ health: 'disabled' }), true)).toBe('available');
	});

	it('tracks declared health for probed apps', () => {
		expect(appHealthView(app({ health: 'healthy' }), true)).toBe('available');
		expect(appHealthView(app({ health: 'healthy' }), false)).toBe('available');
		expect(appHealthView(app({ health: 'initializing' }), true)).toBe('initializing');
		expect(appHealthView(app({ health: 'unhealthy' }), true)).toBe('unhealthy');
	});

	it('falls back to unhealthy once the agent is gone', () => {
		// Nothing behind the tile can answer while the agent is offline.
		expect(appHealthView(app({ health: 'initializing' }), false)).toBe('unhealthy');
		expect(appHealthView(app({ health: 'disabled' }), false)).toBe('unhealthy');
	});
});

describe('appTileTitle', () => {
	it('shows only the tooltip while a healthless app is healthy', () => {
		expect(appTileTitle(app({ tooltip: 'Open IDE', health: 'disabled' }), true)).toBe('Open IDE');
	});

	it('appends the health line for declared health', () => {
		expect(appTileTitle(app({ tooltip: 'Open IDE', health: 'unhealthy' }), true)).toBe(
			'Open IDE — Unhealthy'
		);
		expect(appTileTitle(app({ tooltip: '', health: 'initializing' }), true)).toBe('Starting up');
	});

	it('maps health views onto the dashboard status tones', () => {
		expect(appHealthDotClass('available')).toBe('ld-status--running');
		expect(appHealthDotClass('initializing')).toBe('ld-status--starting');
		expect(appHealthDotClass('unhealthy')).toBe('ld-status--failed');
		expect(appHealthDotClass('disabled')).toBe('text-content-muted');
	});
});

describe('groupAppTiles', () => {
	it('keeps ungrouped tiles in one anonymous run', () => {
		const apps = [app({ id: '1' }), app({ id: '2' })];
		expect(groupAppTiles(apps)).toEqual([{ group: undefined, apps }]);
	});

	it('splits declared groups and keeps declaration order', () => {
		const apps = [
			app({ id: '1', group: 'editors' }),
			app({ id: '2', group: 'editors' }),
			app({ id: '3', group: 'tools' }),
			// A non-adjacent repeat stays a separate run.
			app({ id: '4', group: 'editors' }),
			app({ id: '5' }),
		];
		expect(groupAppTiles(apps).map((run) => [run.group, run.apps.map((a) => a.id)])).toEqual([
			['editors', ['1', '2']],
			['tools', ['3']],
			['editors', ['4']],
			[undefined, ['5']],
		]);
	});

	it('treats empty-string groups as ungrouped', () => {
		const runs = groupAppTiles([app({ group: '' as string | null })]);
		expect(runs[0].group).toBeUndefined();
	});
});

describe('agentIsLive', () => {
	it('mirrors the server predicate: connected and not disconnected', () => {
		expect(agentIsLive({ first_connected_at: '2026-01-01T00:00:00Z', disconnected_at: null })).toBe(
			true
		);
		expect(agentIsLive({ first_connected_at: '2026-01-01T00:00:00Z', disconnected_at: 'x' })).toBe(
			false
		);
		expect(agentIsLive({ first_connected_at: null, disconnected_at: null })).toBe(false);
	});
});

describe('buildAppLinkOptions', () => {
	it('wires deployment handlers and the app-launch host mint callback', async () => {
		const mintHostToken = vi.fn(async (host: string) => `token-for-${host}`);
		const options = buildAppLinkOptions(
			app({ external: true, subdomain: true, subdomain_name: 'code--dev--alice' }),
			{
				wildcardHostname: '*.apps.example.com',
				tokenHandlerAllowlist: ['vscode://coder.coder-remote/open'],
			},
			mintHostToken
		);

		expect(options.wildcardHostname).toBe('apps.example.com');
		expect(options.tokenHandlerAllowlist).toEqual(['vscode://coder.coder-remote/open']);
		expect(options.deploymentUrl).toBe('https://code--dev--alice.apps.example.com/');
		await expect(options.mintToken?.()).resolves.toBe(
			'token-for-code--dev--alice.apps.example.com'
		);
		expect(mintHostToken).toHaveBeenCalledWith('code--dev--alice.apps.example.com');
	});

	it('defaults to an empty allow-list and never mints for other app shapes', async () => {
		const mintHostToken = vi.fn(async () => 'unused');
		const options = buildAppLinkOptions(app({}), {}, mintHostToken);
		expect(options).toEqual({ tokenHandlerAllowlist: [] });
		expect(options.mintToken).toBeUndefined();
		expect(mintHostToken).not.toHaveBeenCalled();
	});
});

describe('resolveAppEmbedSrc (slim-window entry)', () => {
	const options = {
		agentLive: true,
		owner: 'alice',
		workspace: 'dev',
		agent: 'main',
		origin: 'https://libredev.example.com',
	};

	it('routes subdomain apps through the click-time auth-redirect hop', () => {
		const resolution = resolveAppEmbedSrc(
			app({ subdomain: true, subdomain_name: 'code--dev--alice' }),
			{ wildcardHostname: '*.apps.example.com' },
			options
		);
		expect(resolution).toEqual({
			state: 'ready',
			src:
				'/api/v1/apps/auth-redirect?host=code--dev--alice.apps.example.com' +
				'&redirect_uri=https%3A%2F%2Fcode--dev--alice.apps.example.com%2F&mode=query',
		});
	});

	it('reports offline before availability when the agent is not connected', () => {
		expect(
			resolveAppEmbedSrc(
				app({}),
				{ pathAppUrl: 'https://libredev.example.com' },
				{ ...options, agentLive: false }
			)
		).toEqual({ state: 'offline' });
	});

	it('refuses subdomain apps without a wildcard zone or server label', () => {
		const noZone = resolveAppEmbedSrc(
			app({ subdomain: true, subdomain_name: 'code--dev--alice' }),
			{},
			options
		);
		expect(noZone.state).toBe('unavailable');
		const noLabel = resolveAppEmbedSrc(
			app({ subdomain: true }),
			{ wildcardHostname: 'apps.example.com' },
			options
		);
		expect(noLabel.state).toBe('unavailable');
	});

	it('embeds path apps through the proxied path identity', () => {
		const resolution = resolveAppEmbedSrc(
			app({ url: 'http://127.0.0.1:8080' }),
			{ pathAppUrl: 'https://proxy.example.com/' },
			options
		);
		expect(resolution).toEqual({
			state: 'ready',
			src:
				'/api/v1/apps/auth-redirect?host=https%3A%2F%2Fproxy.example.com%2F%40alice%2Fdev.main%2Fapps%2Fcode' +
				'&redirect_uri=https%3A%2F%2Fproxy.example.com%2F%40alice%2Fdev.main%2Fapps%2Fcode%2F&mode=query',
		});
	});

	it('refuses path apps when path proxying is disabled', () => {
		const resolution = resolveAppEmbedSrc(app({}), {}, options);
		expect(resolution).toMatchObject({ state: 'unavailable' });
	});

	it('never embeds command apps', () => {
		const resolution = resolveAppEmbedSrc(
			app({ command: 'htop' }),
			{ pathAppUrl: 'https://libredev.example.com' },
			options
		);
		expect(resolution.state).toBe('unavailable');
	});
});
