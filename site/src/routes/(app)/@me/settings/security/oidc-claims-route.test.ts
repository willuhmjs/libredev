import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '$lib/api/client';

const mocks = vi.hoisted(() => ({
	claims: {
		data: undefined as Record<string, unknown> | undefined,
		error: null as unknown,
		isPending: true,
		isError: false,
		refetch: vi.fn(),
	},
	methods: {
		data: { oidc: true, github: true, mfa: false } as
			{ oidc: boolean; github: boolean; mfa: boolean } | undefined,
	},
}));

vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: (options: unknown) => options,
	createQuery: (factory: () => { queryKey: readonly unknown[] }) => {
		const options = factory();
		if (options.queryKey.includes('oidc-claims')) return mocks.claims;
		if (options.queryKey.includes('methods')) {
			return {
				data: mocks.methods.data,
				error: null,
				isPending: false,
				isError: false,
			};
		}
		if (options.queryKey.includes('status')) {
			return {
				data: { totp_enabled: false, totp_staged: false, recovery_codes_remaining: 0 },
				error: null,
				isPending: false,
				isError: false,
			};
		}
		if (options.queryKey.includes('passkeys')) {
			return { data: [], error: null, isPending: false, isError: false };
		}
		return { data: undefined, error: null, isPending: false, isError: false };
	},
	useQueryClient: () => ({ invalidateQueries: vi.fn() }),
}));

vi.mock('$app/navigation', () => ({ goto: vi.fn(), invalidateAll: vi.fn() }));
vi.mock('$app/paths', () => ({ resolve: (path: string) => path }));

import SecurityPage from './+page.svelte';

function loaded(data: Record<string, unknown>): void {
	mocks.claims.data = data;
	mocks.claims.error = null;
	mocks.claims.isPending = false;
	mocks.claims.isError = false;
}

function failed(error: unknown): void {
	mocks.claims.data = undefined;
	mocks.claims.error = error;
	mocks.claims.isPending = false;
	mocks.claims.isError = true;
}

function pending(): void {
	mocks.claims.data = undefined;
	mocks.claims.error = null;
	mocks.claims.isPending = true;
	mocks.claims.isError = false;
}

function renderPage(): string {
	return render(SecurityPage).body;
}

beforeEach(() => {
	pending();
	mocks.methods.data = { oidc: true, github: true, mfa: false };
	mocks.claims.refetch = vi.fn();
});

describe('account-security OIDC claims troubleshooting', () => {
	it('renders readable merged claims and accessible read-only mapping help', () => {
		loaded({ sub: 'subject-1', groups: ['engineering', 'ops'], profile: { name: 'Ada' } });
		const body = renderPage();

		expect(body).toContain('OIDC claims troubleshooting');
		expect(body).toContain('group, role, and organization mapping');
		expect(body).toContain('not editable configuration');
		expect(body).toContain('aria-label="Merged OIDC claims"');
		expect(body).toContain('aria-describedby="oidc-claims-help"');
		expect(body).toContain('engineering');
		expect(body).toContain('profile');
		expect(body).toContain('read-only');
	});

	it('distinguishes loading from an observed empty claims object', () => {
		pending();
		const loading = renderPage();
		expect(loading).toContain('Loading OIDC claims…');
		expect(loading).not.toContain('No OIDC claims stored');

		loaded({});
		const empty = renderPage();
		expect(empty).toContain('No OIDC claims stored');
		expect(empty).toContain('empty claims object');
		expect(empty).toContain('{}');
		expect(empty).not.toContain('Loading OIDC claims…');
	});

	it('explains the non-OIDC 400 separately from other failures', () => {
		failed(new ApiError(400, { message: 'No linked OIDC identity.' }));
		const body = renderPage();

		expect(body).toContain('No linked OIDC identity');
		expect(body).toContain('Link single sign-on');
		expect(body).not.toContain('Could not load OIDC claims');
	});

	it('explains forbidden access without confusing it with a missing link', () => {
		failed(new ApiError(403, { message: 'Forbidden' }));
		const body = renderPage();

		expect(body).toContain('Claims access is forbidden');
		expect(body).toContain('permission');
		expect(body).not.toContain('No linked OIDC identity');
	});

	it('shows a generic retryable state for other errors without echoing the error body', () => {
		failed(new ApiError(500, { message: 'CANARY_ERROR_BODY' }));
		const body = renderPage();

		expect(body).toContain('Could not load OIDC claims');
		expect(body).toContain('HTTP 500');
		expect(body).toContain('Try again');
		expect(body).not.toContain('CANARY_ERROR_BODY');
	});

	it('never renders sensitive keys or values from a mocked claims response', () => {
		loaded({
			sub: 'visible-subject',
			access_token: 'CANARY_ACCESS',
			refresh_token: 'CANARY_REFRESH',
			client_secret: 'CANARY_CLIENT',
			oauth_access_token: 'CANARY_COLUMN_ACCESS',
			oauth_refresh_token: 'CANARY_COLUMN_REFRESH',
			credentials: { password: 'CANARY_PASSWORD' },
			nested: { id_token: 'CANARY_ID', safe: 'visible-nested-value' },
			list: [{ api_key: 'CANARY_API', role: 'admin' }],
		});
		const body = renderPage();

		expect(body).toContain('visible-subject');
		expect(body).toContain('visible-nested-value');
		expect(body).toContain('admin');
		expect(body).not.toContain('CANARY_');
		for (const key of [
			'access_token',
			'refresh_token',
			'client_secret',
			'oauth_access_token',
			'oauth_refresh_token',
			'credentials',
			'id_token',
			'api_key',
		]) {
			expect(body).not.toContain(key);
		}
	});

	it('keeps the existing GitHub conversion action on the same page', () => {
		loaded({ sub: 'subject-1' });
		const body = renderPage();

		expect(body).toContain('Link GitHub');
		expect(body).toContain('name="github-current"');
		expect(body).toContain('Continue to GitHub');
		expect(body).toContain('OIDC claims troubleshooting');
	});
});
