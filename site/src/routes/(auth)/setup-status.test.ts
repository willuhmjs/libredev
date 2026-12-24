import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
	setup: {
		data: undefined as unknown,
		error: null as unknown,
		isPending: true,
		refetch: vi.fn(),
	},
}));

vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: (options: unknown) => options,
	createQuery: (factory: () => { queryKey: readonly unknown[] }) => {
		const options = factory();
		if (options.queryKey.includes('setup-status')) return mocks.setup;
		return {
			data: {
				password: true,
				oidc: false,
				github: false,
				mfa: false,
				device_flow: false,
			},
			error: null,
			isPending: false,
			isSuccess: true,
		};
	},
}));

vi.mock('$app/navigation', () => ({
	goto: vi.fn(),
	invalidateAll: vi.fn(),
}));
vi.mock('$app/paths', () => ({ resolve: (path: string) => path }));
vi.mock('$app/stores', () => ({ page: { url: new URL('http://localhost/login') } }));

import CreateUserPage from './create-user/+page.svelte';
import LoginPage from './login/+page.svelte';

function pending(): void {
	mocks.setup.data = undefined;
	mocks.setup.error = null;
	mocks.setup.isPending = true;
}

function loaded(data: {
	has_first_user: boolean;
	password_enabled: boolean;
	setup_token_required: boolean;
}): void {
	mocks.setup.data = data;
	mocks.setup.error = null;
	mocks.setup.isPending = false;
}

function failed(): void {
	mocks.setup.data = undefined;
	mocks.setup.error = new Error('status request failed');
	mocks.setup.isPending = false;
}

beforeEach(() => {
	pending();
	mocks.setup.refetch = vi.fn();
});

describe('login setup status', () => {
	it('does not advertise admin creation while loading or when status is unavailable', () => {
		const loading = render(LoginPage).body;
		expect(loading).toContain('Checking initial setup');
		expect(loading).not.toContain('Create the admin account');

		failed();
		const error = render(LoginPage).body;
		expect(error).toContain('Initial setup status unavailable');
		expect(error).not.toContain('Create the admin account');
		expect(error).not.toContain('no admin');
	});

	it('shows the setup link only for a loaded pending setup', () => {
		loaded({ has_first_user: false, password_enabled: true, setup_token_required: true });
		const pendingSetup = render(LoginPage).body;
		expect(pendingSetup).toContain('Create the admin account');

		loaded({ has_first_user: true, password_enabled: true, setup_token_required: false });
		const complete = render(LoginPage).body;
		expect(complete).not.toContain('Create the admin account');
		expect(complete).toContain('Initial setup is complete');

		loaded({ has_first_user: false, password_enabled: false, setup_token_required: false });
		const disabled = render(LoginPage).body;
		expect(disabled).not.toContain('Create the admin account');
		expect(disabled).toContain('Password-based initial setup is disabled');
	});
});

describe('create-user setup status', () => {
	it('keeps loading and error states honest instead of claiming no admin exists', () => {
		const loading = render(CreateUserPage).body;
		expect(loading).toContain('Checking initial setup');
		expect(loading).not.toContain('This deployment has no admin yet');
		expect(loading).not.toContain('Create admin account');

		failed();
		const error = render(CreateUserPage).body;
		expect(error).toContain('Initial setup status unavailable');
		expect(error).toContain('could not determine whether an admin exists');
		expect(error).not.toContain('Create admin account');
	});

	it('renders loaded complete, disabled, and token-aware states', () => {
		loaded({ has_first_user: true, password_enabled: true, setup_token_required: false });
		const complete = render(CreateUserPage).body;
		expect(complete).toContain('Initial setup is already complete');
		expect(complete).not.toContain('Create admin account');

		loaded({ has_first_user: false, password_enabled: false, setup_token_required: false });
		const disabled = render(CreateUserPage).body;
		expect(disabled).toContain('Password-based initial setup is disabled');
		expect(disabled).not.toContain('Create admin account');

		loaded({ has_first_user: false, password_enabled: true, setup_token_required: true });
		const tokenRequired = render(CreateUserPage).body;
		expect(tokenRequired).toContain('A setup token is required');
		expect(tokenRequired).toContain('Setup token');
		expect(tokenRequired).toContain('Create admin account');

		loaded({ has_first_user: false, password_enabled: true, setup_token_required: false });
		const tokenNotRequired = render(CreateUserPage).body;
		expect(tokenNotRequired).toContain('No setup token is required');
		expect(tokenNotRequired).not.toContain('name="setup_token"');
	});
});
