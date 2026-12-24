import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(...segments: string[]): string {
	return readFileSync(new URL(`./${segments.join('/')}`, import.meta.url), 'utf8');
}

/** Pin the executable UI contract without requiring a browser test runner. */
describe('organization OAuth2 applications route', () => {
	const page = source('+page.svelte');

	it('scopes every query and mutation to the selected organization', () => {
		expect(page).toContain('useOrganizationContext');
		expect(page).toContain('context.organizationId');
		expect(page).toContain('oauth2ClientsQueryOptions(organizationId)');
		expect(page).toContain('createOAuth2ClientMutationOptions(organizationId)');
		expect(page).toContain('updateOAuth2ClientMutationOptions(organizationId)');
		expect(page).toContain('deleteOAuth2ClientMutationOptions(organizationId)');
		expect(page).toContain('rotateOAuth2SecretMutationOptions(organizationId)');
	});

	it('provides loading, error, and empty states for the client list', () => {
		expect(page).toContain('pending={clients.isPending}');
		expect(page).toContain('error={clients.error}');
		expect(page).toContain('empty={(clients.data?.length ?? 0) === 0}');
		expect(page).toContain('errorTitle="Applications unavailable"');
		expect(page).toContain('emptyTitle="No applications yet"');
	});

	it('wires create, edit, delete, rotate, and retire behind dialogs', () => {
		expect(page).toContain('bind:open={createOpen}');
		expect(page).toContain('bind:open={editOpen}');
		expect(page).toContain('bind:open={deleteOpen}');
		expect(page).toContain('bind:open={rotateOpen}');
		expect(page).toContain('bind:open={retireSecretOpen}');
		expect(page).toContain('Register an application');
		expect(page).toContain('Delete this application?');
		expect(page).toContain('Issue a replacement secret?');
		expect(page).toContain('Retire this credential?');
		expect(page).toContain('client_type: form.clientType');
		expect(page).toContain('grant_types: editing.grant_types');
	});

	it('drives the credential inventory (metadata listing, per-credential retirement)', () => {
		expect(page).toContain('oauth2ClientSecretsQueryOptions(organizationId');
		expect(page).toContain('retireOAuth2ClientSecretMutationOptions(organizationId)');
		expect(page).toContain('toggleSecrets(client)');
		expect(page).toContain('secret.display_secret');
		expect(page).toContain('formatTime(secret.last_used_at)');
		expect(page).toContain('openRetireSecret(client, secret)');
	});

	it('communicates additive rotation (grace window) and lineage-scoped retirement', () => {
		// Rotation mints a replacement; nothing is auto-retired.
		expect(page).toContain('Rotation is additive');
		expect(page).toContain('keeps verifying');
		// Retirement is scoped to the one credential's grants.
		expect(page).toContain('exactly the grants this credential issued');
	});

	it('validates redirect URIs before submitting', () => {
		expect(page).toContain('formProblem(form)');
		expect(page).toContain('must be https (or http loopback)');
		expect(page).toContain('must not carry a fragment');
	});

	it('shows a new or rotated secret exactly once with a copy affordance', () => {
		expect(page).toContain('revealedSecret');
		expect(page).toContain('It is shown once and cannot be retrieved later');
		expect(page).toContain('navigator.clipboard.writeText');
	});

	it('warns that deletion revokes every grant the client issued', () => {
		expect(page).toContain('revokes every grant');
	});

	it('surfaces mutation failures instead of closing dialogs silently', () => {
		expect(page).toContain('role="alert">{formError}');
		expect(page).toContain('loading={createClient.isPending}');
		expect(page).toContain('loading={patchClient.isPending}');
		expect(page).toContain('loading={removeClient.isPending}');
		expect(page).toContain('loading={rotateClient.isPending}');
	});
});
