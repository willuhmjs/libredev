import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const shim = readFileSync(new URL('./tokens.css', import.meta.url), 'utf8');
const canonical = readFileSync(new URL('../tokens/tokens.css', import.meta.url), 'utf8');
const appCss = readFileSync(new URL('../../app.css', import.meta.url), 'utf8');
const layout = readFileSync(new URL('../../routes/+layout.svelte', import.meta.url), 'utf8');
const terminal = readFileSync(new URL('../terminal/Terminal.svelte', import.meta.url), 'utf8');
const exceptionBlock = /\/\* legacy-exceptions:start \*\/[\s\S]*?\/\* legacy-exceptions:end \*\//g;

function declarations(source: string): Map<string, string[]> {
	const result = new Map<string, string[]>();
	const withoutComments = source.replace(/\/\*[\s\S]*?\*\//g, '');
	for (const match of withoutComments.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
		const values = result.get(match[1]) ?? [];
		values.push(match[2].trim());
		result.set(match[1], values);
	}
	return result;
}

function references(source: string): string[] {
	const withoutComments = source.replace(/\/\*[\s\S]*?\*\//g, '');
	return Array.from(
		withoutComments.matchAll(/var\(\s*(--[a-z0-9-]+)|cssValue\(\s*['"](--[a-z0-9-]+)['"]\s*\)/gi),
		(match) => match[1] ?? match[2]
	);
}

const canonicalDeclarations = declarations(canonical);
const shimDeclarations = declarations(shim);
const appDeclarations = declarations(appCss);

function resolveCanonicalDeclaration(name: string): string | undefined {
	const seen = new Set<string>();
	let current = name;
	while (!seen.has(current)) {
		seen.add(current);
		const value = canonicalDeclarations.get(current)?.[0];
		if (value === undefined) return undefined;
		const reference = value.match(/^var\(\s*(--[a-z0-9-]+)\s*\)$/i);
		if (!reference) return value;
		current = reference[1];
	}
	return undefined;
}

describe('legacy token shim', () => {
	it('keeps every non-alias declaration inside the documented exception block', () => {
		const exceptions = shim.match(exceptionBlock) ?? [];
		expect(exceptions).toHaveLength(1);

		const outsideExceptions = shim.replace(exceptionBlock, '');
		const nonAliases = Array.from(declarations(outsideExceptions)).flatMap(([name, values]) =>
			values
				.filter((value) => !/^var\(\s*--[a-z0-9-]+\s*\)$/i.test(value))
				.map((value) => `${name}: ${value}`)
		);
		expect(nonAliases).toEqual([]);
	});

	it.each([
		['shim', shim],
		['app utility bindings', appCss],
		['terminal component', terminal],
	])('references only defined variables without self-references in %s', (_label, source) => {
		const definedNames = new Set([...canonicalDeclarations.keys(), ...shimDeclarations.keys()]);
		const undefinedNames = references(source).filter((name) => !definedNames.has(name));
		expect(undefinedNames).toEqual([]);

		const selfReferences = Array.from(declarations(source)).flatMap(([name, values]) =>
			values
				.filter((value) => new RegExp(`^var\\(\\s*${name}\\s*\\)$`, 'i').test(value))
				.map((value) => `${name}: ${value}`)
		);
		expect(selfReferences).toEqual([]);
	});

	it('leaves color theme selection and font faces to the canonical sheet', () => {
		expect(shim).not.toMatch(/@media\s*\(prefers-color-scheme\s*:/i);
		expect(shim).not.toMatch(/\[data-theme/i);
		expect(shim).not.toMatch(/@font-face\b/i);
	});
});

describe('semantic action token consumers', () => {
	it('keeps the raw canonical brand color at #10b981', () => {
		expect(resolveCanonicalDeclaration('--color-brand')).toBe('#10b981');
	});

	it('maps shim aliases to the canonical action variables', () => {
		const expected = {
			'--ld-action': 'var(--color-action)',
			'--ld-action-hover': 'var(--color-action-hover)',
			'--ld-action-contrast': 'var(--color-action-contrast)',
			'--ld-status-running': 'var(--color-action)',
		};
		for (const [name, value] of Object.entries(expected)) {
			expect(shimDeclarations.get(name), name).toEqual([value]);
		}
	});

	it('omits legacy decorative accent aliases with no consumers', () => {
		const removed = [
			'--ld-accent',
			'--ld-accent-hover',
			'--ld-accent-contrast',
			'--ld-accent-50',
			'--ld-accent-100',
			'--ld-accent-200',
			'--ld-accent-300',
			'--ld-accent-400',
			'--ld-accent-600',
			'--ld-accent-700',
			'--ld-accent-800',
			'--ld-accent-900',
			'--ld-accent-950',
		];
		for (const name of removed) {
			expect(shimDeclarations.has(name), name).toBe(false);
		}
		expect(shimDeclarations.get('--ld-accent-500')).toEqual(['var(--color-brand-500)']);
	});

	it('keeps every shipped utility binding on its canonical or alias-only source', () => {
		expect(appCss).toMatch(/@theme\s+inline\s+reference\s*\{/);
		const expected = {
			'--color-canvas': 'var(--ld-bg)',
			'--color-surface': 'var(--ld-surface)',
			'--color-surface-raised': 'var(--ld-surface-raised)',
			'--color-content': 'var(--color-ink)',
			'--color-content-muted': 'var(--color-ink-muted)',
			'--color-content-faint': 'var(--color-ink-muted)',
			'--color-line': 'var(--color-border)',
			'--color-accent': 'var(--color-brand)',
			'--color-action': 'var(--ld-action)',
			'--color-action-hover': 'var(--ld-action-hover)',
			'--color-action-contrast': 'var(--ld-action-contrast)',
			'--color-action-subtle': 'var(--color-surface-sunken)',
			'--font-sans': 'var(--font-ui)',
			'--font-code': 'var(--font-mono)',
		};
		const actual = Object.fromEntries(appDeclarations);
		const expectedDeclarations = Object.fromEntries(
			Object.entries(expected).map(([name, value]) => [name, [value]])
		);
		expect(actual).toEqual(expectedDeclarations);
	});

	it('omits the old semantic accent utility bindings', () => {
		const oldBindings = [
			'--color-accent-hover',
			'--color-accent-contrast',
			'--color-accent-subtle',
		];
		expect(oldBindings.filter((name) => appDeclarations.has(name))).toEqual([]);
	});

	it('imports canonical tokens before the shim and app utilities', () => {
		const styleImports = Array.from(
			layout.matchAll(/^\s*import\s+['"]([^'"]+\.css)['"]/gm),
			(match) => match[1]
		);
		expect(styleImports).toEqual([
			'$lib/tokens/tokens.css',
			'$lib/styles/tokens.css',
			'../app.css',
		]);
	});

	it('uses only canonical terminal and font variables in the terminal component', () => {
		const actual = [...new Set(references(terminal))].sort();
		const expected = [
			'--font-mono',
			'--color-terminal-bg',
			'--color-terminal-fg',
			'--color-cursor',
			'--color-terminal-selection',
			'--color-terminal-black',
			'--color-terminal-red',
			'--color-terminal-green',
			'--color-terminal-yellow',
			'--color-terminal-blue',
			'--color-terminal-magenta',
			'--color-terminal-cyan',
			'--color-terminal-white',
			'--color-terminal-bright-black',
			'--color-terminal-bright-red',
			'--color-terminal-bright-green',
			'--color-terminal-bright-yellow',
			'--color-terminal-bright-blue',
			'--color-terminal-bright-magenta',
			'--color-terminal-bright-cyan',
			'--color-terminal-bright-white',
		].sort();
		expect(actual).toEqual(expected);
	});
});
