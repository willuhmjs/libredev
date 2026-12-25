import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '$lib/api/client';

const mocks = vi.hoisted(() => ({
	claims: {
		data: undefined as Record<string, unknown> | undefined,
		error: null as unknown,
		isPending: true,
		isError: false,
	},
}));

vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: (options: unknown) => options,
	createQuery: (factory: () => unknown) => {
		factory();
		return mocks.claims;
	},
}));

import OidcClaimsCard from './oidc-claims-card.svelte';

function renderCard(): string {
	return render(OidcClaimsCard, {
		props: { userId: 'user-1', username: 'alice' },
	}).body;
}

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

beforeEach(() => {
	mocks.claims.data = undefined;
	mocks.claims.error = null;
	mocks.claims.isPending = true;
	mocks.claims.isError = false;
});

describe('administrator OIDC claims card', () => {
	it('announces loading without presenting an empty response', () => {
		const body = renderCard();
		expect(body).toContain('Loading OIDC claims…');
		expect(body).toContain('role="status"');
		expect(body).not.toContain('No OIDC claims stored');
	});

	it('renders accessible read-only claims and removes nested credentials', () => {
		loaded({
			sub: 'subject-1',
			access_token: 'CANARY_ACCESS',
			refresh_token: 'CANARY_REFRESH',
			nested: {
				safe: 'visible-nested-value',
				client_secret: 'CANARY_CLIENT',
				list: [{ api_key: 'CANARY_API', role: 'admin' }],
			},
			oauth_refresh_token: 'CANARY_COLUMN_REFRESH',
		});
		const body = renderCard();

		expect(body).toContain('OIDC claims for @alice');
		expect(body).toContain('read-only');
		expect(body).toContain('aria-label="Merged OIDC claims for @alice"');
		expect(body).toContain('aria-describedby="admin-oidc-claims-help-user-1"');
		expect(body).toContain('visible-nested-value');
		expect(body).toContain('admin');
		expect(body).not.toContain('CANARY_');
		expect(body).not.toContain('<form');
	});

	it('distinguishes an observed empty claims object from loading', () => {
		loaded({});
		const body = renderCard();
		expect(body).toContain('No OIDC claims stored');
		expect(body).toContain('empty claims object');
		expect(body).toContain('{}');
		expect(body).not.toContain('Loading OIDC claims…');
	});

	it('explains the non-OIDC 400 without suggesting a mutation', () => {
		failed(new ApiError(400, { message: 'No linked OIDC identity.' }));
		const body = renderCard();
		expect(body).toContain('No linked OIDC identity');
		expect(body).toContain('no claims');
		expect(body).not.toContain('Could not load OIDC claims');
		expect(body).not.toContain('<form');
	});

	it('explains forbidden access separately from a missing identity', () => {
		failed(new ApiError(403, { message: 'Forbidden' }));
		const body = renderCard();
		expect(body).toContain('Claims access is forbidden');
		expect(body).toContain('deployment-read permission');
		expect(body).not.toContain('No linked OIDC identity');
	});

	it('shows a generic error without echoing the response body', () => {
		failed(new ApiError(500, { message: 'CANARY_ERROR_BODY' }));
		const body = renderCard();
		expect(body).toContain('Could not load OIDC claims');
		expect(body).toContain('HTTP 500');
		expect(body).toContain('Try again later');
		expect(body).not.toContain('<button');
		expect(body).not.toContain('CANARY_ERROR_BODY');
	});
});
