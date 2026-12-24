import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * Route contract tests for `(app)/workspaceproxies`. The page is a Svelte
 * source and the suite runs in the node environment, so these tests pin the
 * executable contract: which mounted endpoints it drives, that the one-time
 * token (from create or rotation) is kept only in component state (never
 * cached or re-fetched), that PATCH is sent as a changed-fields-only diff,
 * that rotation is an explicit confirmed verb, that delete is framed as
 * revocation, and that the registration plane is never called from the
 * browser. Behavioural coverage of the endpoints lives in
 * `src/lib/api/workspace-proxies.test.ts`.
 */

function source(...segments: string[]): string {
	return readFileSync(new URL(`./${segments.join('/')}`, import.meta.url), 'utf8');
}

/** Strip comments so only executable code can pin the contract. */
function executable(text: string): string {
	return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
}

describe('workspace proxies route', () => {
	const page = source('+page.svelte');
	const code = executable(page);

	it('drives the mounted management surface through the API layer', () => {
		expect(code).toContain('listWorkspaceProxies');
		expect(code).toContain('createWorkspaceProxy');
		expect(code).toContain('updateWorkspaceProxy');
		expect(code).toContain('rotateWorkspaceProxyToken');
		expect(code).toContain('deleteWorkspaceProxy');
	});

	it('never touches the credential plane from the browser', () => {
		expect(page).not.toContain('/me/register');
		expect(page).not.toContain('/me/heartbeat');
		expect(page).not.toContain('/me/deregister');
	});

	it('shows the minted token exactly once from component state', () => {
		expect(code).toContain('createdToken = created.token');
		// The token must never enter the query cache or any persistent store.
		expect(code).not.toMatch(/setQueryData\([^)]*token/i);
		expect(code).not.toContain('localStorage');
		expect(code).not.toContain('sessionStorage');
		expect(page).toContain('shown once');
	});

	it('sends the PATCH as a changed-fields-only diff', () => {
		// The body builder compares against the stored row and omits
		// unchanged fields, so the audit trail sees facts, not touches.
		expect(code).toContain('!== target.display_name');
		expect(code).toContain('!== target.heartbeat_ttl_seconds');
		// An edit with nothing changed is refused client-side before the
		// server's 400 for empty change-sets can even fire.
		expect(code).toContain('Nothing to save');
	});

	it('makes rotation an explicit confirmed verb with a one-time result', () => {
		expect(code).toContain('rotateWorkspaceProxyToken(target.id)');
		// The rotated token rides the same one-time component state as the
		// created token (and the confirm copy names the consequence).
		expect(code).toContain('createdToken = rotated.token');
		expect(page).toContain('stops working the moment the rotation commits');
		expect(page).toContain('old token is revoked');
	});

	it('hands the operator the exact edge start command', () => {
		expect(page).toContain('libredev edge run');
		expect(page).toContain('--advertise-host');
		expect(page).toContain('--token-stdin');
	});

	it('frames delete as revocation and statuses render honestly', () => {
		expect(page).toContain('token is revoked immediately');
		expect(page).toContain('Unhealthy (heartbeats lapsed)');
		expect(page).toContain('Deregistered');
		expect(page).toContain('Offline (never registered)');
	});
});
