import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
	enabled: false,
	query: {
		data: undefined as unknown,
		error: null as unknown,
		isPending: false,
		isError: false
	},
	page: { params: {} as Record<string, string> }
}));

vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: (options: unknown) => options,
	createQuery: (factory: () => { queryKey: readonly unknown[]; enabled: boolean }) => {
		const options = factory();
		mocks.enabled = options.enabled;
		return mocks.query;
	}
}));

vi.mock('$app/paths', () => ({ resolve: (path: string) => path }));
vi.mock('$app/stores', () => ({
	page: {
		// Store-shaped mock: the page reads `$page.params`, which subscribes.
		subscribe: (run: (value: { params: Record<string, string> }) => void) => {
			run({ params: mocks.page.params });
			return () => {};
		}
	}
}));

import ProviderPage from './+page.svelte';

function statusData(overrides: Record<string, unknown> = {}) {
	return {
		authenticated: true,
		display_name: 'GitHub',
		user: null,
		expires_at: null,
		has_refresh_token: false,
		validate_error: '',
		app_installable: true,
		app_install_url: 'https://github.com/settings/installations',
		installations: [],
		installations_truncated: false,
		installations_error: '',
		...overrides
	};
}

beforeEach(() => {
	mocks.enabled = false;
	mocks.page.params = { provider: 'github' };
	mocks.query.data = undefined;
	mocks.query.error = null;
	mocks.query.isPending = true;
	mocks.query.isError = false;
});

describe('external-auth provider landing page', () => {
	it('keeps the settings handoff and shows a loading state for installations', () => {
		const { body } = render(ProviderPage);
		expect(body).toContain('Git connections — github');
		expect(body).toContain('Open Git connections');
		expect(body).toContain('/@me/settings/external-auth');
		expect(body).toContain('external-auth-installations');
		expect(mocks.enabled).toBe(true);
		expect(body).toContain('Checking app installations');
	});

	it('renders the install link and private-repository warning from the status payload', () => {
		mocks.query.data = statusData();
		mocks.query.isPending = false;
		const { body } = render(ProviderPage);
		expect(body).toContain('https://github.com/settings/installations');
		expect(body).toContain('Install or configure the app');
		expect(body).toContain('No app installations are visible');
		expect(body).toContain('Private-repository warning');
	});

	it('degrades to an honest error state for unauthenticated visits', () => {
		mocks.query.error = Object.assign(new Error('External Git authentication is not configured.'), {
			name: 'ApiError'
		});
		mocks.query.isPending = false;
		mocks.query.isError = true;
		const { body } = render(ProviderPage);
		expect(body).toContain('role="alert"');
		expect(body).not.toContain('Checking app installations');
	});

	it('explains a provider-less deep link instead of fetching', () => {
		mocks.page.params = {};
		const { body } = render(ProviderPage);
		expect(body).toContain('No provider was named');
		expect(body).not.toContain('external-auth-installations');
	});
});
