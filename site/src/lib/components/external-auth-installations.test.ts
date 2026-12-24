import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
	enabled: false,
	query: {
		data: undefined as unknown,
		error: null as unknown,
		isPending: false,
		isError: false
	}
}));

vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: (options: unknown) => options,
	createQuery: (factory: () => { queryKey: readonly unknown[]; enabled: boolean }) => {
		const options = factory();
		mocks.enabled = options.enabled;
		return mocks.query;
	}
}));

import ExternalAuthInstallations from './external-auth-installations.svelte';

const INSTALL_URL = 'https://github.com/apps/libredev/installations/new';

function provider(overrides: Record<string, unknown> = {}) {
	return {
		id: 'github',
		type: 'github',
		display_name: 'GitHub',
		display_icon: '',
		allow_refresh: true,
		allow_validate: true,
		supports_revocation: true,
		code_challenge_methods_supported: ['S256'],
		app_installable: true,
		app_install_url: INSTALL_URL,
		...overrides
	};
}

function statusData(overrides: Record<string, unknown> = {}) {
	return {
		authenticated: true,
		display_name: 'GitHub',
		user: null,
		expires_at: null,
		has_refresh_token: false,
		validate_error: '',
		app_installable: true,
		app_install_url: INSTALL_URL,
		installations: [],
		installations_truncated: false,
		installations_error: '',
		...overrides
	};
}

function loaded(data: unknown): void {
	mocks.query.data = data;
	mocks.query.error = null;
	mocks.query.isPending = false;
	mocks.query.isError = false;
}

function pending(): void {
	mocks.query.data = undefined;
	mocks.query.error = null;
	mocks.query.isPending = true;
	mocks.query.isError = false;
}

function failed(error: unknown): void {
	mocks.query.data = undefined;
	mocks.query.error = error;
	mocks.query.isPending = false;
	mocks.query.isError = true;
}

beforeEach(() => {
	mocks.enabled = false;
	pending();
});

describe('ExternalAuthInstallations', () => {
	it('stays silent and unfetched for providers without an installation model', () => {
		const { body } = render(ExternalAuthInstallations, {
			props: { providerId: 'gitea', provider: provider({ app_installable: false }), authenticated: true }
		});
		expect(body).not.toContain('external-auth-installations');
		expect(mocks.enabled).toBe(false);
	});

	it('shows the install link and connect hint before linking, without fetching', () => {
		const { body } = render(ExternalAuthInstallations, {
			props: { providerId: 'github', provider: provider(), authenticated: false }
		});
		expect(body).toContain('external-auth-installations');
		expect(body).toContain(`href="${INSTALL_URL}"`);
		expect(body).toContain('Connect this Git provider');
		expect(mocks.enabled).toBe(false);
	});

	it('renders an accessible loading state while discovery runs', () => {
		pending();
		const { body } = render(ExternalAuthInstallations, {
			props: { providerId: 'github', provider: provider(), authenticated: true }
		});
		expect(mocks.enabled).toBe(true);
		expect(body).toContain('Checking app installations');
		expect(body).toContain('role="status"');
	});

	it('surfaces bounded discovery failures without leaking anything else', () => {
		loaded(statusData({ installations_error: 'The Git provider returned HTTP 503. Try again.' }));
		const { body } = render(ExternalAuthInstallations, {
			props: { providerId: 'github', provider: provider(), authenticated: true }
		});
		expect(body).toContain('HTTP 503');
		expect(body).toContain('role="alert"');
		// The empty list still explains the private-repo consequence.
		expect(body).toContain('Private-repository warning');
	});

	it('renders the installation list, per-account configuration, and truncation', () => {
		loaded(
			statusData({
				installations: [
					{ id: '1', slug: 'acme', display_name: 'Acme Corp', configured: true },
					{ id: '2', slug: 'retired', display_name: 'retired', configured: false }
				],
				installations_truncated: true
			})
		);
		const { body } = render(ExternalAuthInstallations, {
			props: { providerId: 'github', provider: provider(), authenticated: true }
		});
		expect(body).toContain('Acme Corp');
		expect(body).toContain('app configured');
		expect(body).toContain('needs configuration');
		expect(body).toContain('Only the first 2 installations are listed');
		expect(body).not.toContain('Private-repository warning');
	});

	it('warns about private repositories when no configured installation is visible', () => {
		loaded(statusData({ installations: [] }));
		const { body } = render(ExternalAuthInstallations, {
			props: { providerId: 'github', provider: provider(), authenticated: true }
		});
		expect(body).toContain('No app installations are visible');
		expect(body).toContain('Private-repository warning');
	});

	it('renders the standalone status view from the fetched payload alone', () => {
		loaded(statusData({ app_install_url: 'https://github.com/settings/installations' }));
		const { body } = render(ExternalAuthInstallations, { props: { providerId: 'github' } });
		expect(mocks.enabled).toBe(true);
		expect(body).toContain('https://github.com/settings/installations');
	});

	it('never renders an unsafe install link', () => {
		const { body } = render(ExternalAuthInstallations, {
			props: {
				providerId: 'github',
				provider: provider({ app_install_url: 'javascript:alert(1)' }),
				authenticated: false
			}
		});
		expect(body).not.toContain('javascript:');
		expect(body).not.toContain('Install or configure the app');
	});
});
