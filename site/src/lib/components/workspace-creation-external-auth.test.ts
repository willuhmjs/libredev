import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const component = readFileSync(
	new URL('./workspace-creation-external-auth.svelte', import.meta.url),
	'utf8'
);

describe('workspace creation external-auth panel source contract', () => {
	it('renders accessible loading, error, empty, row, and authorization-link states', () => {
		expect(component).toContain('aria-labelledby="workspace-external-auth-title"');
		expect(component).toContain('aria-describedby="workspace-external-auth-description"');
		expect(component).toContain('aria-busy={refreshing}');
		expect(component).toContain('data-testid="workspace-external-auth-loading"');
		expect(component).toContain('data-testid="workspace-external-auth-error"');
		expect(component).toContain('data-testid="workspace-external-auth-empty"');
		expect(component).toContain('data-testid="workspace-external-auth-requirement"');
		expect(component).toContain('role="alert"');
		expect(component).toContain('role="status"');
		expect(component).toContain('aria-live="polite"');
		expect(component).toContain('href={authorizeRedirectUrl(requirement.id, returnPath)}');
		expect(component).toContain('aria-label={authorizationText(requirement)}');
		expect(component).toContain('requirement.configured && requirement.authenticated');
	});

	it('refetches after callbacks and stops bounded polling with a manual retry', () => {
		expect(component).toContain('parseCallbackParams($page.url.searchParams)');
		expect(component).toContain('void requirements.refetch()');
		expect(component).toContain('advanceWorkspaceExternalAuthPoll');
		expect(component).toContain('WORKSPACE_EXTERNAL_AUTH_MAX_POLLS');
		expect(component).toContain('WORKSPACE_EXTERNAL_AUTH_POLL_INTERVAL_MS');
		expect(component).toContain('data-testid="workspace-external-auth-poll-timeout"');
		expect(component).toContain('Check again');
	});

	it('resets readiness by version/owner and keeps delegated status self-only', () => {
		expect(component).toContain(
			'workspaceExternalAuthContext(versionId, ownerUsername, delegating)'
		);
		expect(component).toContain('readyKey = \'\'');
		expect(component).toContain('resolvedKey = \'\'');
		expect(component).toContain('Boolean(versionId) && !delegating');
		expect(component).toContain('data-testid="workspace-external-auth-delegated"');
		expect(component).toContain("The target owner must connect every required provider");
		expect(component).toContain('automatic confirmation remains unavailable');
		expect(component).not.toContain('templateExternalAuth(ownerUsername');
		expect(component).not.toContain('externalAuthKeys.template(ownerUsername');
	});
});
