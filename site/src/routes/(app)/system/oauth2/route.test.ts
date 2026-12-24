import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * Route contract tests for `(app)/system/oauth2`. The page is a Svelte
 * source and the suite runs in the node environment, so these tests pin its
 * executable contract: which endpoints it drives, that both default-off
 * switches render as switches (not dead text), and that writes stay gated on
 * the deployment update grant. Behavioural coverage of the endpoints
 * themselves lives in the Rust acceptance suites.
 */

function source(...segments: string[]): string {
	return readFileSync(new URL(`./${segments.join('/')}`, import.meta.url), 'utf8');
}

/** Strip comments so only executable code can pin the contract. */
function executable(text: string): string {
	return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
}

describe('system oauth2 route', () => {
	const page = source('+page.svelte');
	const code = executable(page);

	it('drives the mounted settings endpoints through the api layer', () => {
		expect(code).toContain('oauth2SettingsQueryOptions');
		expect(code).toContain('updateOAuth2ProviderSettings');
		expect(code).toContain('oauth2Keys.settings');
	});

	it('renders both switches with accessible names', () => {
		expect(page).toContain('aria-checked={current.enable}');
		expect(page).toContain('aria-checked={current.allow_dynamic_registration}');
		expect(page).toContain('aria-label="Enable OAuth2 provider"');
		expect(page).toContain('aria-label="Allow dynamic client registration"');
		expect(page).toContain('role="switch"');
	});

	it('gates writes on the deployment update permission', () => {
		expect(code).toContain("{ action: 'update', resource: 'deployment' }");
		expect(code).toContain('disabled={!allowed');
	});

	it('never lets registration stay on with the provider off', () => {
		// The DCR switch is disabled while the provider itself is off, so
		// the UI cannot express the inverted state the server also refuses
		// to persist half of.
		expect(code).toContain('!current.enable');
	});

	it('keeps the default-off posture in its copy', () => {
		expect(page).toMatch(/Both start off/i);
		expect(page).toMatch(/existing clients keep exchanging tokens/i);
	});
});
