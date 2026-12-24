import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(...segments: string[]): string {
	return readFileSync(new URL(`./${segments.join('/')}`, import.meta.url), 'utf8');
}

/** Pin the executable UI contract without requiring a browser test runner. */
describe('user Applications settings route', () => {
	const page = source('+page.svelte');

	it('lists the caller grants through the queries module', () => {
		expect(page).toContain('oauth2GrantsQueryOptions()');
		expect(page).toContain('createQuery');
		expect(page).toContain('grants.data');
	});

	it('provides loading, error, and empty states', () => {
		expect(page).toContain('pending={grants.isPending}');
		expect(page).toContain('error={grants.error}');
		expect(page).toContain('empty={(grants.data?.length ?? 0) === 0}');
		expect(page).toContain('errorTitle="Authorized applications unavailable"');
		expect(page).toContain('emptyTitle="No authorized applications"');
	});

	it('revokes per application behind a confirmation dialog', () => {
		expect(page).toContain('revokeOAuth2GrantMutationOptions()');
		expect(page).toContain('bind:open={revokeOpen}');
		expect(page).toContain('Disconnect this application?');
		expect(page).toContain('mutateAsync(target.client_id)');
		expect(page).toContain('loading={revokeApp.isPending}');
	});

	it('keeps the all-apps purge a separate explicit confirmation', () => {
		expect(page).toContain('revokeAllOAuth2GrantsMutationOptions()');
		expect(page).toContain('bind:open={revokeAllOpen}');
		expect(page).toContain('Disconnect every application?');
		expect(page).toContain('Personal API tokens are not affected.');
	});

	it('surfaces mutation failures instead of closing dialogs silently', () => {
		expect(page).toContain('role="alert">{actionError}');
		expect(page).toContain('catch (err)');
		expect(page).toContain('err instanceof ApiError');
	});

	it('invalidates grants and the token listing after revocation', () => {
		expect(page).toContain("['oauth2-apps']");
		expect(page).toContain("['tokens']");
		expect(page).toContain('invalidateQueries');
		expect(page).toContain('toast.success');
	});
});
