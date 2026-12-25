import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');
const view = readFileSync(new URL('./embed-view.svelte', import.meta.url), 'utf8');
const helpers = readFileSync(new URL('./embed.ts', import.meta.url), 'utf8');
const layout = readFileSync(new URL('../+layout.svelte', import.meta.url), 'utf8');

describe('template embed route contracts', () => {
	it('adds an identity-preserving Embed tab to the shared template navigation', () => {
		expect(layout).toContain("label: 'Embed'");
		expect(layout).toContain("'/(app)/templates/[name]/embed'");
		expect(layout).toContain('href={identity.withIdentity(tab.path)}');
	});

	it('uses strict organization identity and the existing live parameter evaluator', () => {
		expect(page).toContain('useTemplateIdentity');
		expect(page).toContain('identity.byName()');
		expect(page).toContain('createEvaluationTransport');
		expect(page).toContain('createParameterEvaluator');
		expect(page).toContain('onValidation');
		expect(page).toContain('bind:values={parameterValues}');
		expect(page).not.toContain('templateByNameQueryOptions(');
	});

	it('keeps test navigation manual and does not introduce a create mutation', () => {
		expect(view).toContain('testEmbedButtonUrl');
		expect(view).toContain('value="manual"');
		expect(view).toContain('value="auto"');
		expect(view).toContain('bind:group={mode}');
		expect(view).toContain('Test in manual mode');
		expect(view).toContain('Testing never');
		expect(page).not.toContain('createWorkspaceMutationOptions');
		expect(page).not.toContain('createWorkspaceForUserMutationOptions');
		expect(helpers).toContain("mode: 'manual'");
	});

	it('keeps accessible states and a manual Markdown fallback in the view', () => {
		for (const source of [page, view]) {
			expect(source).toMatch(/role="status"|role="alert"/);
		}
		expect(view).toContain('aria-live="polite"');
		expect(view).toContain('readonly');
		expect(view).toContain('manual copy fallback');
		expect(view).toContain('credential-like');
	});
});
