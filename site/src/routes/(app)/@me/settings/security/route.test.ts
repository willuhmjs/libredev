import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');
const api = readFileSync(new URL('../../../../../lib/api/authn.ts', import.meta.url), 'utf8');
const mfaApi = readFileSync(new URL('../../../../../lib/api/mfa.ts', import.meta.url), 'utf8');

describe('account security OIDC linking UI', () => {
	it('starts conversion from the security settings with current-password proof', () => {
		expect(page).toContain('beginOidcConversion');
		expect(page).toContain('onsubmit={startOidcConversion}');
		expect(page).toContain('bind:value={oidcPassword}');
		expect(page).toContain('autocomplete="current-password"');
		expect(page).toContain('methods.data?.oidc');
	});

	it('uses a full same-origin IdP handoff and explains the bounded flow', () => {
		expect(page).toContain('window.location.assign(response.login_url)');
		expect(page).toContain('five minutes');
		expect(page).toContain('email matching this account');
		expect(api).toContain("'/users/me/oidc/convert'");
		expect(api).toContain('noCsrf: !hasCsrfProof()');
	});

	it('surfaces initiation failures instead of hiding them', () => {
		expect(page).toContain('oidcError');
		expect(page).toContain('role="alert">{oidcError}');
		expect(page).toContain("apiMessage(err, 'Could not start single sign-on linking.')");
	});
});

describe('account security GitHub linking UI', () => {
	it('offers GitHub conversion beside OIDC with current-password proof', () => {
		expect(page).toContain('beginGithubConversion');
		expect(page).toContain('onsubmit={startGithubConversion}');
		expect(page).toContain('bind:value={githubPassword}');
		expect(page).toContain('name="github-current"');
		expect(page).toContain('showGithubSignIn(methods.data)');
		expect(page).toContain('methods.data?.oidc');
	});

	it('uses the browser handoff and explains the bounded verified-email flow', () => {
		expect(page).toContain('window.location.assign(response.login_url)');
		expect(page).toContain('verifies the primary email matching this account');
		expect(page).toContain('five minutes');
		expect(page).toContain('githubError');
		expect(api).toContain('/github/convert');
		expect(api).toContain('Bearer-only CLI clients must not attempt this browser flow');
	});
});

describe('account security passkey step-up contract', () => {
	it('removes a passkey through the same step-up retry as enrollment and TOTP disable', () => {
		// All three factor-lifecycle actions replay once after the central
		// re-authentication modal answers the server's 428 challenge.
		expect(page).toContain('await withStepUpRetry(() => deletePasskey(id))');
		expect(page).toContain('await withStepUpRetry(() => disableTotp())');
		expect(page).toContain('withStepUpRetry(() => enrollTotp())');
		expect(page).toContain('await withStepUpRetry(async () => {');
		expect(page).toContain('beginPasskeyRegistration()');
	});

	it('keeps the deletion denial honest (the refused attempt leaves the key in place)', () => {
		expect(page).toContain('Could not remove the passkey.');
		// A rejected proof surfaces through the shared error path, and the
		// list only refreshes after the awaited delete succeeded.
		expect(page).toContain('await withStepUpRetry(() => deletePasskey(id));\n\t\t\trefreshSecurity();');
	});

	it('keeps the MFA API module on the delivered routes and documents the gate', () => {
		expect(mfaApi).toContain("api<MfaStatus>('/auth/mfa/status')");
		expect(mfaApi).toContain("api<Passkey[]>('/auth/webauthn/passkeys')");
		expect(mfaApi).toContain('`/auth/webauthn/passkeys/${encodeURIComponent(id)}`');
		expect(mfaApi).toContain('method: \'DELETE\'');
		expect(mfaApi).toContain('step-up challenge');
	});
});
