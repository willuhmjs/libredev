/**
 * Pure decisions for the GitHub sign-in entry point (GitHub sign-in lane).
 * Kept free of Svelte and DOM imports so the visibility rule and the href
 * builder are testable in the plain node test environment.
 *
 * The generated `AuthMethods` type predates the `github` field (the OpenAPI
 * snapshot regenerates in its own lane), so this module widens the type
 * locally. The server always serializes `github` on `/auth/methods`; a
 * missing field still reads as "not offered".
 */

import { API_BASE } from './api/client';
import type { AuthMethods } from './api/types.gen';

/** `/auth/methods` response as delivered once this lane's server lands. */
export type AuthMethodsWithGithub = AuthMethods & { github?: boolean };

/** GitHub sign-in is offered only when the control plane advertises it. */
export function showGithubSignIn(methods: AuthMethodsWithGithub | null | undefined): boolean {
	return methods?.github === true;
}

/**
 * The GitHub entry point is a top-level browser navigation (the server answers
 * with a redirect to github.com), so it is an `<a href>`, never a fetch call.
 * The server sanitizes `redirect` to a same-site path.
 */
export function githubSignInHref(redirectPath: string): string {
	return `${API_BASE}/auth/github/login?redirect=${encodeURIComponent(redirectPath)}`;
}
