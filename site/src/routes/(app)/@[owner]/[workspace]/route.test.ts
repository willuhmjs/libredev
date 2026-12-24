import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(...segments: string[]): string {
	return readFileSync(new URL(segments.join('/'), import.meta.url), 'utf8');
}

const page = source('+page.svelte');
const panel = source('../../../../lib/components/external-agent-install.svelte');
const appLayout = source('../../+layout.svelte');

describe('workspace page agent-connection watch wiring (agent-connection-watch lane)', () => {
	it('follows the agent-events stream alongside the build/status stream', () => {
		expect(appLayout).toContain('followWorkspaceAgentEvents');
		// One shared follow resolution: both streams follow exactly the
		// workspace whose by-name query already resolved in the cache.
		expect(appLayout).toContain('followWorkspace(target, queryClient)');
		expect(appLayout).toContain('followWorkspaceAgentEvents(target, queryClient)');
		expect(appLayout).toContain('followAll(followTarget())');
	});
});

describe('workspace page external-agent install wiring', () => {
	it('mounts the install panel only for builds flagged with external agents', () => {
		expect(page).toContain('<ExternalAgentInstall');
		expect(page).toContain('{#if latestBuild?.has_external_agent}');
		expect(page).toContain('workspaceId={ws.id}');
		expect(page).toContain('agents={externalAgents}');
	});

	it('derives the agent list from the latest build projection', () => {
		expect(page).toContain("import { externalAgentsFromResources } from '$lib/external-agent';");
		expect(page).toContain('externalAgentsFromResources(latestBuild?.resources)');
	});
});

describe('external-agent install panel security surface', () => {
	it('keeps the token out of URLs: URLs are built only from os/arch', () => {
		// The panel's URL helpers take (os, arch) only; the token must flow
		// exclusively through installCommand's environment assignment.
		expect(panel).toContain('initScriptUrl(os, arch)');
		expect(panel).not.toMatch(/initScript(?:Binary)?Url\([^)]*token/i);
	});

	it('masks the token on screen by default and copies the real command', () => {
		expect(panel).toContain('maskedInstallCommand(command, token)');
		expect(panel).toContain('data-testid="external-agent-reveal"');
		expect(panel).toContain("void copy('install', command)");
		expect(panel).toContain("{copiedKey === 'install' ? 'Copied' : 'Copy'}");
	});

	it('answers the fixed 404 with the combined existence-hiding hint', () => {
		expect(panel).toContain('credentialsFailureHint(credentials.error, token)');
		expect(panel).toContain('data-testid="external-agent-error"');
		// Non-404 failures stay retryable; the 404 does not invite hammering.
		expect(panel).toContain('credentials.error.status !== 404');
	});

	it('renders distinct copy targets for install, script, and binary commands', () => {
		expect(panel).toContain('data-testid="external-agent-command"');
		expect(panel).toContain('data-testid="external-agent-script-command"');
		expect(panel).toContain('data-testid="external-agent-binary-command"');
		// Script and binary commands are the token-free helpers.
		expect(panel).toContain('initScriptFetchCommand({ os, arch })');
		expect(panel).toContain('binaryDownloadCommand({ os, arch })');
	});

	it('gates the credential load on an explicit user request', () => {
		expect(panel).toContain('data-testid="external-agent-load"');
		expect(panel).toContain('data-testid="external-agent-loading"');
		expect(panel).toContain('requested');
	});
});

describe('workspace page autostart parameter-mismatch warning (autostart-parameter-preflight lane)', () => {
	it('follows the server preflight only for the always policy', () => {
		expect(page).toContain('autostartPreflightQueryOptions');
		// The server evaluates nothing outside the implemented always path,
		// so the request is only issued when an answer can exist.
		expect(page).toContain("workspace.data?.automatic_updates === 'always'");
	});

	it('warns that autostarts keep failing and names the missing parameters', () => {
		// A prediction of a failing scheduled start is an alert, distinct
		// from the informational behind-the-template status banner.
		expect(page).toContain('{#if autostartWillFail}');
		expect(page).toContain('role="alert"');
		expect(page).toContain('Automatic starts will fail until you update this workspace');
		expect(page).toContain('{missingParameterList}');
		expect(page).toContain('keep failing with this validation error');
	});

	it('routes the warning to the existing manual-update action and its gates', () => {
		// The fix is the same guided manual update the outdated banner offers,
		// with the honest reasons when it cannot run right now.
		expect(page).toContain('void updateAndStart()');
		expect(page).toContain('{#if !updateAuthorized}');
		expect(page).toContain('{:else if canUpdateNow}');
		expect(page).toContain('Stop the workspace to update it');
	});

	it('surfaces an unresolvable autostart version through the server reason', () => {
		expect(page).toContain('{:else if autostartBlocked}');
		expect(page).toContain('preflightData?.blocked_reason');
	});
});
