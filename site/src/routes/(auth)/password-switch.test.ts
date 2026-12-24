import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * Deployment password switch (`disable_password_auth`) across the auth
 * routes. The server reports the posture via `GET /auth/methods`
 * (`password: false`) and refuses login/OTP redemption with a 403; these
 * tests pin the client half of the contract: with the switch set, the login
 * form and BOTH password-recovery pages (request and redemption) show an
 * honest disabled state instead of a form whose submit is guaranteed to
 * fail — and with the flag unset (the default) every form renders normally.
 */

const mocks = vi.hoisted(() => ({
	methods: {
		data: undefined as unknown,
		error: null as unknown,
		isPending: true,
		isSuccess: false,
	},
}));

vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: (options: unknown) => options,
	createQuery: (factory: () => { queryKey: readonly unknown[] }) => {
		const options = factory();
		if (options.queryKey.includes('methods')) return mocks.methods;
		// Setup status and anything else the pages probe: benign defaults.
		return {
			data: { has_first_user: true, password_enabled: true, setup_token_required: false },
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
vi.mock('$app/stores', () => ({
	page: { url: new URL('http://localhost/reset-password/change?email=owner@example.com') },
}));

import LoginPage from './login/+page.svelte';
import ResetChangePage from './reset-password/change/+page.svelte';
import ResetPasswordPage from './reset-password/+page.svelte';

function methods(password: boolean): void {
	mocks.methods.data = {
		password,
		oidc: false,
		github: false,
		mfa: false,
		device_flow: false,
	};
	mocks.methods.error = null;
	mocks.methods.isPending = false;
	mocks.methods.isSuccess = true;
}

beforeEach(() => {
	mocks.methods.data = undefined;
	mocks.methods.error = null;
	mocks.methods.isPending = true;
	mocks.methods.isSuccess = false;
});

describe('login page password switch', () => {
	it('renders the usable password form while the switch is unset', () => {
		methods(true);
		const body = render(LoginPage).body;
		expect(body).toContain('Sign in');
		expect(body).not.toContain('Password sign-in is disabled');
	});

	it('disables password sign-in and says why when the deployment does', () => {
		methods(false);
		const body = render(LoginPage).body;
		expect(body).toContain('Password sign-in is disabled');
	});
});

describe('password recovery pages under the switch', () => {
	it('keeps both recovery forms while password authentication is enabled', () => {
		methods(true);
		expect(render(ResetPasswordPage).body).toContain('name="email"');
		const change = render(ResetChangePage).body;
		expect(change).toContain('One-time passcode');
		expect(change).not.toContain('Contact an administrator for account recovery');
	});

	it('shows the honest disabled posture on request AND redemption', () => {
		methods(false);

		const request = render(ResetPasswordPage).body;
		expect(request).toContain('Password authentication is disabled');
		expect(request).toContain('Contact an administrator for account recovery');
		expect(request).not.toContain('name="email"');

		// Redemption is the half a forgotten link lands on; the server
		// refuses it with a 403, so the page must never offer the form.
		const change = render(ResetChangePage).body;
		expect(change).toContain('Password authentication is disabled');
		expect(change).toContain('Contact an administrator for account recovery');
		expect(change).not.toContain('One-time passcode');
	});
});
