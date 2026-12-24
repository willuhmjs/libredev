import { describe, expect, it } from 'vitest';
import { ApiError } from './api/client';
import type { App } from './api/types.gen';
import {
	appManagementErrorMessage,
	buildAppRegistration,
	buildAppUpdate,
	canManageWorkspaceApps,
	draftForApp,
	emptyCreateAppDraft,
	validateAppSlug,
} from './workspace-app-management';

function app(overrides: Partial<App> = {}): App {
	return {
		id: 'app-1',
		slug: 'hub',
		display_name: 'Hub',
		icon: '/hub.svg',
		command: null,
		url: 'http://127.0.0.1:8080',
		external: false,
		subdomain: true,
		subdomain_name: 'hub--dev--alice',
		sharing_level: 'owner',
		healthcheck: { url: '/healthz', interval_ms: 60_000, threshold: 1 },
		health: 'healthy',
		group: 'tools',
		hidden: false,
		open_in: 'slim_window',
		tooltip: 'Hub tooltip',
		statuses: [],
		...overrides,
	};
}

describe('workspace app registration drafts', () => {
	it('builds every registration field and keeps update-only fields out', () => {
		const draft = emptyCreateAppDraft();
		Object.assign(draft, {
			slug: 'hub',
			displayName: 'Hub',
			icon: '/hub.svg',
			command: 'hub serve',
			url: 'http://127.0.0.1:8080',
			external: true,
			subdomain: true,
			tooltip: 'Workspace hub',
			hidden: true,
			openIn: 'tab',
			headers: '{"Authorization":"write-only"}',
		});
		draft.healthcheck = { enabled: true, url: '/healthz', intervalMs: '30000', threshold: '3' };

		expect(buildAppRegistration(draft)).toEqual({
			slug: 'hub',
			display_name: 'Hub',
			icon: '/hub.svg',
			command: 'hub serve',
			url: 'http://127.0.0.1:8080',
			external: true,
			subdomain: true,
			healthcheck: { url: '/healthz', interval_ms: 30_000, threshold: 3 },
			headers: { Authorization: 'write-only' },
			tooltip: 'Workspace hub',
			hidden: true,
			open_in: 'tab',
		});
		expect(buildAppRegistration(draft)).not.toHaveProperty('share_level');
		expect(buildAppRegistration(draft)).not.toHaveProperty('group');
		expect(buildAppRegistration(draft)).not.toHaveProperty('enabled');
	});

	it.each(['', 'Bad', '-hub', 'hub-', 'a_b', 'a'.repeat(13)])('rejects invalid slug %j', (slug) => {
		expect(validateAppSlug(slug)).not.toBeNull();
	});

	it.each(['a', 'hub', 'hub-2'])('accepts valid slug %s', (slug) => {
		expect(validateAppSlug(slug)).toBeNull();
	});

	it('validates healthchecks and header JSON before writing', () => {
		const draft = emptyCreateAppDraft();
		draft.slug = 'hub';
		draft.healthcheck = { enabled: true, url: '', intervalMs: '60000', threshold: '1' };
		expect(() => buildAppRegistration(draft)).toThrow('Healthcheck URL is required');

		draft.healthcheck.url = '/healthz';
		draft.healthcheck.intervalMs = '1.5';
		expect(() => buildAppRegistration(draft)).toThrow('positive whole number');

		draft.healthcheck.intervalMs = '60000';
		draft.healthcheck.threshold = '0';
		expect(() => buildAppRegistration(draft)).toThrow('positive whole number');

		draft.healthcheck.threshold = '1';
		draft.headers = '[not, an, object]';
		expect(() => buildAppRegistration(draft)).toThrow('valid JSON');
		draft.headers = '[]';
		expect(() => buildAppRegistration(draft)).toThrow('JSON object');
	});
});

describe('workspace app edit drafts', () => {
	it('omits unchanged fields', () => {
		expect(buildAppUpdate(app(), draftForApp(app()))).toEqual({});
	});

	it('builds sharing, healthcheck, display, grouping, visibility, open-mode, and enablement updates', () => {
		const draft = draftForApp(app());
		draft.displayName = 'Hub renamed';
		draft.icon = '/new.svg';
		draft.shareLevel = 'organization';
		draft.healthcheck = { enabled: true, url: '/ready', intervalMs: '15000', threshold: '2' };
		draft.openIn = 'window';
		draft.hidden = true;
		draft.tooltip = 'Updated';
		draft.group = 'development';
		draft.enablement = 'disabled';

		expect(buildAppUpdate(app(), draft)).toEqual({
			display_name: 'Hub renamed',
			icon: '/new.svg',
			share_level: 'organization',
			healthcheck: { url: '/ready', interval_ms: 15_000, threshold: 2 },
			open_in: 'window',
			hidden: true,
			tooltip: 'Updated',
			group: 'development',
			enabled: false,
		});
	});

	it('uses explicit null to clear a group and an empty healthcheck URL to clear a probe', () => {
		const draft = draftForApp(app());
		draft.group = '';
		draft.healthcheck.enabled = false;

		expect(buildAppUpdate(app(), draft)).toEqual({
			group: null,
			healthcheck: { url: '' },
		});
	});

	it('supports both explicit enablement actions without guessing from health', () => {
		const enabled = draftForApp(app({ health: 'disabled', healthcheck: null }));
		enabled.enablement = 'enabled';
		expect(buildAppUpdate(app({ health: 'disabled', healthcheck: null }), enabled)).toEqual({
			enabled: true,
		});

		const disabled = draftForApp(app());
		disabled.enablement = 'disabled';
		expect(buildAppUpdate(app(), disabled)).toEqual({ enabled: false });
	});

	it('never writes generated unknown enum fallbacks', () => {
		const sharing = draftForApp(app());
		sharing.shareLevel = 'unknown';
		expect(() => buildAppUpdate(app(), sharing)).toThrow('Sharing level');

		const openIn = draftForApp(app());
		openIn.openIn = 'unknown';
		expect(() => buildAppUpdate(app(), openIn)).toThrow('Open mode');
	});
});

describe('workspace app permission and error presentation', () => {
	it('treats only an explicit Update denial as read-only', () => {
		expect(canManageWorkspaceApps(false)).toBe(false);
		expect(canManageWorkspaceApps(true)).toBe(true);
		expect(canManageWorkspaceApps(undefined)).toBe(true);
	});

	it('includes API field validation details in the inline error', () => {
		const error = new ApiError(400, {
			message: 'Invalid app',
			validations: [{ field: 'share_level', detail: 'exceeds template cap' }],
		});
		expect(appManagementErrorMessage(error, 'fallback')).toBe(
			'Invalid app (share_level: exceeds template cap)'
		);
		expect(appManagementErrorMessage(new Error('local validation'), 'fallback')).toBe(
			'local validation'
		);
	});
});
