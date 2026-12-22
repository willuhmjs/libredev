import { describe, expect, it } from 'vitest';
import { ApiError } from './api/client';
import { guardRedirect, loginRedirectTarget, resolveOwner } from './guard';

describe('auth guard (spec 12)', () => {
	it('lets authenticated traffic through', () => {
		expect(guardRedirect({ user: { id: 'u1' }, pathname: '/workspaces' })).toBeNull();
	});

	it('redirects anonymous app routes to /login with a return path', () => {
		expect(guardRedirect({ user: null, pathname: '/@alice/dev', search: '?x=1' })).toBe(
			'/login?redirect_uri=%2F%40alice%2Fdev%3Fx%3D1'
		);
	});

	it('redirects only a confirmed HTTP 401 when bootstrap supplied an error', () => {
		const input = { user: null, pathname: '/workspaces' };
		expect(
			guardRedirect({
				...input,
				error: new ApiError(401, { message: 'Unauthenticated' }),
			})
		).toBe('/login?redirect_uri=%2Fworkspaces');
		expect(guardRedirect({ ...input, error: new ApiError(0, { message: 'Offline' }) })).toBeNull();
		expect(
			guardRedirect({ ...input, error: new ApiError(503, { message: 'Unavailable' }) })
		).toBeNull();
	});

	it('resolves me and @me from the bootstrap username', () => {
		expect(resolveOwner('me', { username: 'alice' })).toBe('alice');
		expect(resolveOwner('@me', { username: 'alice' })).toBe('alice');
		expect(resolveOwner('me', null)).toBe('');
		expect(resolveOwner('bob', { username: 'alice' })).toBe('bob');
	});

	it('defaults the login target to /workspaces', () => {
		expect(loginRedirectTarget(new URLSearchParams())).toBe('/workspaces');
	});

	it('honors an absolute-path redirect_uri only', () => {
		expect(loginRedirectTarget(new URLSearchParams({ redirect_uri: '/@me/settings' }))).toBe(
			'/@me/settings'
		);
		expect(loginRedirectTarget(new URLSearchParams({ redirect_uri: '//evil.example' }))).toBe(
			'/workspaces'
		);
	});

	it('refuses API endpoints as return targets (OIDC wrap-loop)', () => {
		const nested =
			'/api/v1/auth/oidc/login?redirect=%2Fapi%2Fv1%2Fauth%2Foidc%2Flogin%3Fredirect%3D%252F';
		expect(loginRedirectTarget(new URLSearchParams({ redirect_uri: nested }))).toBe(
			'/workspaces'
		);
		expect(loginRedirectTarget(new URLSearchParams({ redirect_uri: '/api/v1' }))).toBe(
			'/workspaces'
		);
	});
});
