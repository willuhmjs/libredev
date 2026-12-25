import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

describe('ordinary workspace creation external-auth contract', () => {
	it('keys the shared panel by the actual build version and current owner', () => {
		expect(page).toContain('WorkspaceCreationExternalAuth');
		expect(page).toContain('versionId={buildVersionId}');
		expect(page).toContain('ownerUsername={targetOwner ?? \'\'}');
		expect(page).toContain('{#key externalAuthContextKey}');
		expect(page).toContain(
			'workspaceExternalAuthContext(buildVersionId, targetOwner ?? \'\', delegating)'
		);
		expect(page).toContain('bind:readyKey={externalAuthReadyKey}');
		expect(page).toContain('bind:resolvedKey={externalAuthResolvedKey}');
	});

	it('fails self-service submit closed while preserving explicit delegated server checks', () => {
		expect(page).toContain('externalAuthCreationReady &&');
		expect(page).toContain('delegating || (externalAuthResolved && externalAuthReady)');
		expect(page).toContain('if (!externalAuthCreationReady)');
		expect(page).toContain('disabled={!canSubmit}');
		expect(page).toContain('await creation.mutateAsync(input)');
		expect(page).toContain('await creationForUser.mutateAsync({ user: targetOwner, input })');
	});

	it('keeps creation behind the existing explicit form submission', () => {
		expect(page).toContain(
			'<form class="flex max-w-2xl flex-col gap-5" onsubmit={submit} novalidate>'
		);
		expect(page).toContain('async function submit(event: FormSubmitEvent)');
		expect(page).toContain('type="submit"');
		expect(page.slice(0, page.indexOf('async function submit'))).not.toContain('mutateAsync');
	});
});
