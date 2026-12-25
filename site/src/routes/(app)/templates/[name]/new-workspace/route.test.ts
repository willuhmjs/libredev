import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { templateKeys } from '$lib/api/queries/templates';
import {
	buildEmbedButtonUrl,
	buildEmbedMarkdown,
	testEmbedButtonUrl,
	type EmbedButtonUrlOptions,
} from '../embed/embed';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');
const embedPage = readFileSync(new URL('../embed/+page.svelte', import.meta.url), 'utf8');
const embedView = readFileSync(new URL('../embed/embed-view.svelte', import.meta.url), 'utf8');

function options(extra: Partial<EmbedButtonUrlOptions> = {}): EmbedButtonUrlOptions {
	return {
		origin: 'https://libredev.example',
		workspacePath: '/templates/team/new-workspace',
		organizationId: 'org-a',
		templateId: 'tpl-a',
		mode: 'manual',
		descriptors: [
			{ name: 'region', default: 'us-east-1', sensitive: false, ephemeral: false },
		],
		values: { region: 'eu-west-1' },
		...extra,
	};
}

describe('template embed destination contracts', () => {
	it('maps the actual gate-93 URL and Markdown destination into mode/param consumption', () => {
		const url = new URL(buildEmbedButtonUrl(options({ mode: 'auto' })));
		expect(url.pathname).toBe('/templates/team/new-workspace');
		expect(url.searchParams.get('organization')).toBe('org-a');
		expect(url.searchParams.get('template')).toBe('tpl-a');
		expect(url.searchParams.get('mode')).toBe('auto');
		expect(url.searchParams.get('param.region')).toBe('eu-west-1');
		expect(buildEmbedMarkdown('https://libredev.example', url.toString())).toContain(
			url.toString()
		);

		// The destination owns the receiving side of this contract. These
		// assertions deliberately stay beside the page source so a future
		// gate-93/gate-76 change cannot silently drop the handoff.
		expect(page).toContain('parseDestinationSearch');
		expect(page).toContain("searchParams.getAll('mode')");
		expect(page).toContain("key.startsWith('param.')");
		expect(page).toContain('parameterValues = filtered.values');
		expect(page).toContain('creationParameterOverrides(descriptors, usePreset, parameterValues)');
	});

	it('keeps the forced-manual Test link out of the automatic mutation path', () => {
		const testUrl = new URL(testEmbedButtonUrl(options({ mode: 'auto' })));
		expect(testUrl.searchParams.get('mode')).toBe('manual');
		expect(embedView).toContain('testEmbedButtonUrl({ ...urlOptions, mode })');
		expect(embedPage).not.toContain('createWorkspaceMutationOptions');
		expect(embedPage).not.toContain('createWorkspaceForUserMutationOptions');
		expect(page).toContain("requestedDestination.mode === 'auto'");

		// All mutation calls live in the explicit create function below the
		// effects. No evaluator/initialization effect can call it directly.
		const createFunction = page.indexOf('async function createWorkspace');
		expect(createFunction).toBeGreaterThan(0);
		expect(page.slice(0, createFunction)).not.toContain('mutateAsync');
		expect(page.slice(0, createFunction)).not.toContain('createWorkspace(');
		expect(page).toContain('async function confirmAutomaticCreate');
		expect(page).toContain('await createWorkspace()');
	});

	it('requires an explicit confirmation before automatic creation', () => {
		expect(page).toContain('data-testid="automatic-create-confirmation"');
		expect(page).toContain('Confirm and create');
		expect(page).toContain('onclick={confirmAutomaticCreate}');
		expect(page).toContain('if (!automaticReady || automaticCreationStarted) return;');
		expect(page).toContain('No workspace has been created yet.');
		expect(page).toContain('Review and edit instead');
	});

	it('reports malformed and ambiguous mode/parameter input without reflecting values', () => {
		expect(page).toContain('modeValues.length > 1');
		expect(page).toContain('supplied.length !== 1');
		expect(page).toContain('A parameter name was missing');
		expect(page).toContain('The parameter was supplied more than once');
		expect(page).toContain('data-testid="workspace-destination-diagnostics"');
		expect(page).toContain('data-testid="workspace-evaluation-errors"');
		expect(page).toContain('data-testid="workspace-parameter-diagnostics"');
		expect(page).toContain('parameterWarnings');
		expect(page).toContain('role="alert"');
		expect(page).not.toContain('console.');
	});

	it('resets destination values across organization/template identity changes', () => {
		expect(page).toContain('useTemplateIdentity');
		expect(page).toContain('identity.byName()');
		expect(page).toContain('identity.organizationId');
		expect(page).toContain('template.data.id');
		expect(page).toContain('destinationIdentityInitialized');
		expect(page).toContain('parameterValues = {}');
		expect(templateKeys.byName('team', 'org-a', 'tpl-a')).not.toEqual(
			templateKeys.byName('team', 'org-b', 'tpl-b')
		);
		expect(templateKeys.byName('team', 'org-a', 'tpl-a')).not.toEqual(
			templateKeys.byName('team', 'org-a', 'tpl-b')
		);
	});

	it('filters credentials at both link production and destination consumption', () => {
		const buttonUrl = buildEmbedButtonUrl(
			options({
				origin: 'https://user:pass@libredev.example/?token=ambient-token',
				descriptors: [
					{ name: 'region', default: '', sensitive: false, ephemeral: false },
					{ name: 'api_token', default: '', sensitive: true, ephemeral: false },
					{ name: 'password', default: '', sensitive: false, ephemeral: false },
					{ name: 'one_time_code', default: '', sensitive: false, ephemeral: true },
				],
				values: {
					region: 'eu-west-1',
					api_token: 'super-secret',
					password: 'password-secret',
					one_time_code: 'one-time-secret',
				},
			})
		);
		const markdown = buildEmbedMarkdown(
			'https://user:pass@libredev.example/?token=ambient-token',
			`${buttonUrl}&token=markdown-secret`
		);
		for (const secret of [
			'super-secret',
			'password-secret',
			'one-time-secret',
			'ambient-token',
			'markdown-secret',
			'user:pass',
		]) {
			expect(buttonUrl).not.toContain(secret);
			expect(markdown).not.toContain(secret);
		}
		expect(page).toContain('descriptor.sensitive || descriptor.ephemeral');
		expect(page).toContain('isCredentialParameterName(name)');
		expect(page).not.toContain('console.');
	});

	it('preserves strict identity, direct-route form behavior, and accessible states', () => {
		expect(page).toContain('identity.resolving');
		expect(page).toContain('identity.missing');
		expect(page).toContain('No organization selected');
		expect(page).toContain('WorkspaceCreationParameters');
		expect(page).toContain('createWorkspaceMutationOptions()');
		expect(page).not.toContain('templateByNameQueryOptions(');
		expect(page).not.toContain('href={$page.url.search}');
	});

	it('gates automatic consent on resolved requirements for the actual build version', () => {
		expect(page).toContain('WorkspaceCreationExternalAuth');
		expect(page).toContain('versionId={buildVersionId}');
		expect(page).toContain('externalAuthResolved &&');
		expect(page).toContain('externalAuthReady &&');
		expect(page).toContain('? !externalAuthResolved || !externalAuthReady');
		expect(page).toContain('disabled={!automaticReady}');
		expect(page).toContain('if (!automaticReady || automaticCreationStarted) return;');
		expect(page).toContain('No workspace has been created yet.');
		expect(page).toContain('Review and edit instead');
	});

	it('resets external-auth state across version, owner, and destination identity changes', () => {
		expect(page).toContain('{#key externalAuthContextKey}');
		expect(page).toContain(
			'workspaceExternalAuthContext(buildVersionId, targetOwner ?? \'\', delegating)'
		);
		expect(page).toContain('externalAuthReadyKey = \'\'');
		expect(page).toContain('externalAuthResolvedKey = \'\'');
		expect(page).toContain('ownerUsername={targetOwner ?? \'\'}');
	});

	it('keeps delegated manual creation server-checked without enabling automatic creation', () => {
		expect(page).toContain('delegating || (externalAuthResolved && externalAuthReady)');
		expect(page).toContain(': !externalAuthCreationReady)');
		expect(page).toContain('automaticRequest && !automaticIdentityMatches');
		expect(page).toContain('await creationForUser.mutateAsync({ user: targetOwner, input })');
		expect(page).not.toContain('templateExternalAuth(targetOwner');
	});
});
