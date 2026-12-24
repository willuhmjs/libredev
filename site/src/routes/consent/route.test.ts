import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');
const executable = page.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');

describe('dedicated OAuth2 consent route', () => {
	it('loads the validated consent data instead of rendering a raw JSON response', () => {
		expect(executable).toContain('loadOAuth2Consent(currentSearch)');
		expect(page).toContain('data-testid="oauth2-consent"');
		expect(page).toContain('Authorize {payload.consent.client_name}');
		expect(page).toContain('payload.consent.requested_scopes');
	});

	it('wires both human decisions through the CSRF-protected decision helper', () => {
		expect(executable).toContain("decide('approve')");
		expect(executable).toContain("decide('deny')");
		expect(executable).toContain('submitOAuth2Decision(search, decision)');
		expect(executable).toContain('window.location.assign(destination)');
	});

	it('provides loading, failure, retry, and login-return affordances', () => {
		expect(page).toContain('role="status"');
		expect(page).toContain('role="alert"');
		expect(page).toContain('Try again');
		expect(page).toContain('Sign in again');
		expect(executable).toContain('oauth2LoginHref(search)');
	});
});
