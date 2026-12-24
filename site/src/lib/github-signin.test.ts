import { describe, expect, it } from 'vitest';
import { githubSignInHref, showGithubSignIn } from './github-signin';
import type { AuthMethodsWithGithub } from './github-signin';

function methods(overrides: Partial<AuthMethodsWithGithub> = {}): AuthMethodsWithGithub {
	return {
		password: true,
		oidc: false,
		mfa: false,
		device_flow: false,
		...overrides,
	};
}

describe('GitHub sign-in visibility (GitHub sign-in lane)', () => {
	it('offers GitHub only when /auth/methods advertises it', () => {
		expect(showGithubSignIn(methods({ github: true }))).toBe(true);
		expect(showGithubSignIn(methods({ github: false }))).toBe(false);
	});

	it('reads a missing field as not offered', () => {
		// Deployments predating the lane, and the pre-regeneration generated
		// type, both lack the field entirely.
		expect(showGithubSignIn(methods())).toBe(false);
		expect(showGithubSignIn(methods({ github: true }))).toBe(true);
	});

	it('reads absent or failed method lookups as not offered', () => {
		expect(showGithubSignIn(null)).toBe(false);
		expect(showGithubSignIn(undefined)).toBe(false);
	});

	it('independent of OIDC advertisement', () => {
		// GitHub sign-in is a distinct lane: neither implies the other.
		expect(showGithubSignIn(methods({ oidc: true }))).toBe(false);
		expect(showGithubSignIn(methods({ oidc: true, github: true }))).toBe(true);
	});
});

describe('GitHub sign-in href (GitHub sign-in lane)', () => {
	it('points at the server entry point with an encoded redirect', () => {
		expect(githubSignInHref('/workspaces')).toBe(
			'/api/v1/auth/github/login?redirect=%2Fworkspaces'
		);
	});

	it('encodes characters that could break out of the query', () => {
		const href = githubSignInHref('/x?y=1&z=/');
		expect(href).toBe('/api/v1/auth/github/login?redirect=%2Fx%3Fy%3D1%26z%3D%2F');
	});

	it('is a server route under the API base, not a SvelteKit page', () => {
		expect(githubSignInHref('/').startsWith('/api/v1/')).toBe(true);
	});
});
