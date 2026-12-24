import { readFileSync } from 'node:fs';
import * as ts from 'typescript';
import { describe, expect, it } from 'vitest';

interface FormState {
	tokenName: string;
	selectedScopes: string[];
	lifetimeMs?: number;
	allowList: { ids: string[]; invalid: string[] };
}

interface TokenRequestBody {
	name: string;
	scopes: string[];
	lifetime_ms?: number;
	allowed_resources?: string[];
}

const simplePage = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');
const advancedPage = readFileSync(new URL('./new/+page.svelte', import.meta.url), 'utf8');
const scopePicker = readFileSync(
	new URL('../../../../../lib/components/scope-picker.svelte', import.meta.url),
	'utf8'
);

/** Extract the object passed to the page's token-creation mutation. */
function mutationInput(page: string): string {
	const script = page.match(/<script lang="ts">([\s\S]*?)<\/script>/)?.[1];
	if (!script) throw new Error('Token page script not found');

	const sourceFile = ts.createSourceFile(
		'token-page.ts',
		script,
		ts.ScriptTarget.Latest,
		true,
		ts.ScriptKind.TS
	);
	let input: ts.ObjectLiteralExpression | undefined;

	function visit(node: ts.Node): void {
		if (
			ts.isCallExpression(node) &&
			ts.isPropertyAccessExpression(node.expression) &&
			node.expression.name.text === 'mutateAsync' &&
			node.arguments.length === 1 &&
			ts.isObjectLiteralExpression(node.arguments[0])
		) {
			input = node.arguments[0];
		}
		ts.forEachChild(node, visit);
	}
	visit(sourceFile);

	if (!input) throw new Error('Token creation request body not found');
	return input.getText(sourceFile);
}

/** Evaluate the UI's own request object with a pinned form state. */
function submittedBody(page: string, state: FormState): TokenRequestBody {
	const evaluate = Function(
		'tokenName',
		'selectedScopes',
		'lifetimeMs',
		'allowList',
		`return (${mutationInput(page)});`
	) as (
		tokenName: string,
		selectedScopes: string[],
		lifetimeMs: number | undefined,
		allowList: FormState['allowList']
	) => TokenRequestBody;

	return evaluate(state.tokenName, state.selectedScopes, state.lifetimeMs, state.allowList);
}

function state(overrides: Partial<FormState> = {}): FormState {
	return {
		tokenName: '  ci-pipeline  ',
		selectedScopes: ['read'],
		allowList: { ids: [], invalid: [] },
		...overrides,
	};
}

describe('API token creation scope UI', () => {
	it('submits the simple form with the exact read-only default body and matching help', () => {
		expect(submittedBody(simplePage, state())).toEqual({
			name: 'ci-pipeline',
			scopes: ['read'],
		});
		expect(simplePage).toContain('Simple creation explicitly grants read-only access');
		expect(simplePage).toContain('explicit <code>read</code> scope');
	});

	it('defaults the advanced picker to read and submits that exact scope', () => {
		expect(advancedPage).toContain("let selectedScopes = $state<string[]>(['read']);");
		// The selection comes from the public catalog read, not a hardcoded list.
		expect(advancedPage).toContain('scopeCatalogQueryOptions');
		expect(advancedPage).toContain('entries={catalog.data}');
		expect(submittedBody(advancedPage, state())).toEqual({
			name: 'ci-pipeline',
			scopes: ['read'],
		});
	});

	it('warns accessibly and submits libredev:all only when full access is selected', () => {
		expect(advancedPage).toContain('{#if fullAccessSelected}');
		expect(advancedPage).toContain('id="token-scope-warning"');
		expect(advancedPage).toContain('role="alert"');
		expect(advancedPage).toContain('Warning: full libredev:all access selected.');
		expect(submittedBody(advancedPage, state({ selectedScopes: ['libredev:all'] }))).toEqual({
			name: 'ci-pipeline',
			scopes: ['libredev:all'],
		});
	});

	it('renders the catalog as an accessible grouped checkbox multi-select', () => {
		// The page delegates to the shared picker component.
		expect(advancedPage).toContain(
			"import ScopePicker from '$lib/components/scope-picker.svelte';"
		);
		expect(advancedPage).toContain('<ScopePicker');
		// The picker is checkbox-based, grouped, and each option carries its
		// server description via aria-describedby; free-text entry is gone.
		expect(scopePicker).toContain('type="checkbox"');
		expect(scopePicker).toContain('aria-describedby=');
		expect(scopePicker).toContain('<fieldset');
		expect(scopePicker).toContain('groupScopeCatalog');
		expect(advancedPage).not.toContain('bind:value={scope}');
	});

	it('pins lifetime and resource allow-list fields without narrowing the selected actions', () => {
		const resourceId = '11111111-1111-4111-8111-111111111111';
		expect(
			submittedBody(
				advancedPage,
				state({
					lifetimeMs: 172_800_000,
					allowList: { ids: [resourceId], invalid: [] },
				})
			)
		).toEqual({
			name: 'ci-pipeline',
			scopes: ['read'],
			lifetime_ms: 172_800_000,
			allowed_resources: [resourceId],
		});
		expect(advancedPage).toContain('do not narrow');
		expect(advancedPage).toContain('its actions.');
	});
});
