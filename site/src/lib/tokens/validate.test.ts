import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import tailwindPreset from './tailwind.preset';
import {
	validateTokenSources,
	type ContrastResult,
	type ThemeName,
	type TokenThemes,
	type ValidationReport,
} from './validate';

const css = readFileSync(new URL('./tokens.css', import.meta.url), 'utf8');
const appCss = readFileSync(new URL('../../app.css', import.meta.url), 'utf8');

const sourceRoot = fileURLToPath(new URL('../..', import.meta.url));
const scannedExtensions = /\.(svelte|css|html|ts|js)$/;

/**
 * Files grandfathered for raw color literals. Shrink-only: remove an entry once its
 * route migrates to tokens. lib/styles/tokens.css confines literals to its
 * legacy-exceptions block, which src/lib/styles/tokens.test.ts enforces.
 */
const hexAllowlist: readonly string[] = ['lib/styles/tokens.css'];

function sourceFiles(dir: string): string[] {
	return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
		const path = join(dir, entry.name);
		return entry.isDirectory() ? sourceFiles(path) : [path];
	});
}

/** True when text contains a raw hex color outside CSS or HTML comments. */
function containsRawHex(text: string): boolean {
	const withoutComments = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/<!--[\s\S]*?-->/g, '');
	return /#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})\b/.test(withoutComments);
}

/** Site source files outside the token definitions that contain a raw hex color. */
function rawHexFiles(): string[] {
	const offenders: string[] = [];
	for (const file of sourceFiles(sourceRoot)) {
		const relativePath = relative(sourceRoot, file).split('\\').join('/');
		if (!scannedExtensions.test(relativePath)) continue;
		if (relativePath.startsWith('lib/tokens/') || relativePath.endsWith('.test.ts')) continue;
		if (containsRawHex(readFileSync(file, 'utf8'))) {
			offenders.push(relativePath);
		}
	}
	return offenders.sort();
}

const errorCodes = {
	missingLightBlock: 'missing-light-token-block',
	missingDarkBlock: 'missing-dark-token-block',
	tokenResolution: 'token-resolution',
	missingDarkOverride: 'missing-dark-override',
	fixedTokenDrift: 'fixed-token-drift',
	presetUndefinedToken: 'preset-undefined-token',
	presetMissingToken: 'preset-missing-token',
	presetBinding: 'preset-binding-mismatch',
	appThemeMissing: 'app-theme-missing',
	appThemeBinding: 'app-theme-binding-mismatch',
	appThemeLegacyBinding: 'app-theme-legacy-binding',
	contrastMeasurement: 'contrast-measurement',
	contrastFailure: 'contrast-below-required',
} as const;

const themes = ['light', 'dark'] as const;
const requiredExports = [
	'--color-brand',
	'--color-brand-50',
	'--color-brand-100',
	'--color-brand-200',
	'--color-brand-300',
	'--color-brand-400',
	'--color-brand-500',
	'--color-brand-600',
	'--color-brand-700',
	'--color-brand-800',
	'--color-brand-900',
	'--color-brand-950',
	'--color-cursor',
	'--color-canvas',
	'--color-surface',
	'--color-surface-raised',
	'--color-surface-sunken',
	'--color-ink',
	'--color-ink-muted',
	'--color-border',
	'--color-border-strong',
	'--color-action',
	'--color-action-hover',
	'--color-action-contrast',
	'--color-success',
	'--color-success-subtle',
	'--color-warning',
	'--color-danger',
	'--color-info',
	'--color-focus-ring',
	'--font-ui',
	'--font-mono',
	'--font-wordmark',
	'--tracking-wordmark',
	'--space-0',
	'--space-1',
	'--space-2',
	'--space-3',
	'--space-4',
	'--space-5',
	'--space-6',
	'--space-8',
	'--space-10',
	'--space-12',
	'--space-16',
	'--radius-xs',
	'--radius-sm',
	'--radius-md',
	'--radius-lg',
	'--radius-xl',
	'--radius-full',
	'--shadow-sm',
	'--shadow-md',
	'--shadow-lg',
	'--duration-fast',
	'--duration-base',
	'--duration-slow',
	'--ease-out',
	'--ease-in-out',
	'--color-terminal-bg',
	'--color-terminal-fg',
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
] as const;

const darkOverrides = [
	'--color-canvas',
	'--color-surface',
	'--color-surface-raised',
	'--color-surface-sunken',
	'--color-ink',
	'--color-ink-muted',
	'--color-border',
	'--color-border-strong',
	'--color-action',
	'--color-action-hover',
	'--color-action-contrast',
	'--color-success',
	'--color-success-subtle',
	'--color-warning',
	'--color-danger',
	'--color-info',
	'--color-focus-ring',
] as const;

const presetBindings = [
	{
		label: 'accent',
		path: ['theme', 'extend', 'colors', 'accent'],
		expected: 'var(--color-brand)',
	},
	{
		label: 'action.DEFAULT',
		path: ['theme', 'extend', 'colors', 'action', 'DEFAULT'],
		expected: 'var(--color-action)',
	},
	{
		label: 'action.hover',
		path: ['theme', 'extend', 'colors', 'action', 'hover'],
		expected: 'var(--color-action-hover)',
	},
	{
		label: 'action.contrast',
		path: ['theme', 'extend', 'colors', 'action', 'contrast'],
		expected: 'var(--color-action-contrast)',
	},
] as const;

const appThemeBindings = [
	['--color-canvas', 'var(--ld-bg)'],
	['--color-surface', 'var(--ld-surface)'],
	['--color-surface-raised', 'var(--ld-surface-raised)'],
	['--color-content', 'var(--color-ink)'],
	['--color-content-muted', 'var(--color-ink-muted)'],
	['--color-content-faint', 'var(--color-ink-muted)'],
	['--color-line', 'var(--color-border)'],
	['--color-accent', 'var(--color-brand)'],
	['--color-action', 'var(--ld-action)'],
	['--color-action-hover', 'var(--ld-action-hover)'],
	['--color-action-contrast', 'var(--ld-action-contrast)'],
	['--color-action-subtle', 'var(--color-surface-sunken)'],
	['--font-sans', 'var(--font-ui)'],
	['--font-code', 'var(--font-mono)'],
] as const;

const fixedTokens = ['brand', 'cursor'] as const;
const fixedTokenCases = themes.flatMap((theme) => fixedTokens.map((token) => ({ theme, token })));
const presetBindingSwaps = presetBindings.flatMap((first, index) =>
	presetBindings.slice(index + 1).map((second) => ({
		label: `${first.label} and ${second.label}`,
		first,
		second,
	}))
);

const actionTokenNames = [
	{ label: 'action.DEFAULT', canonical: '--color-action', legacy: '--color-accent' },
	{ label: 'action.hover', canonical: '--color-action-hover', legacy: '--color-accent-hover' },
	{
		label: 'action.contrast',
		canonical: '--color-action-contrast',
		legacy: '--color-accent-contrast',
	},
] as const;

interface InventoryEntry {
	theme: ThemeName;
	foreground: string;
	background: string;
	required: number;
	backgroundValue?: string;
}

interface DecorativeCase extends InventoryEntry {
	ratio: number;
	pass: boolean;
}

const surfaceBackgrounds = ['canvas', 'surface', 'surface-raised'] as const;
const textColors = ['ink', 'ink-muted', 'action', 'success', 'warning', 'danger', 'info'] as const;
const terminalTextColors = [
	'black',
	'red',
	'green',
	'yellow',
	'blue',
	'magenta',
	'cyan',
	'white',
	'bright-black',
	'bright-red',
	'bright-green',
	'bright-yellow',
	'bright-blue',
	'bright-magenta',
	'bright-cyan',
	'bright-white',
] as const;

const semanticContrastPairs: InventoryEntry[] = themes.flatMap((theme) => [
	...surfaceBackgrounds.flatMap((background) => [
		...textColors.map((foreground) => ({ theme, foreground, background, required: 4.5 })),
		{ theme, foreground: 'focus-ring', background, required: 3 },
		{ theme, foreground: 'border-strong', background, required: 3 },
	]),
	{ theme, foreground: 'action-contrast', background: 'action', required: 4.5 },
	{ theme, foreground: 'action-contrast', background: 'action-hover', required: 4.5 },
	{ theme, foreground: 'success', background: 'success-subtle', required: 3 },
	{ theme, foreground: 'terminal-fg', background: 'terminal-bg', required: 4.5 },
	...terminalTextColors.map((color) => ({
		theme,
		foreground: `terminal-${color}`,
		background: 'terminal-bg',
		required: 4.5,
	})),
	{ theme, foreground: 'cursor', background: 'terminal-bg', required: 3 },
]);

const decorativeBrandCases: DecorativeCase[] = [
	{
		theme: 'light',
		foreground: 'brand',
		background: 'white',
		backgroundValue: '#ffffff',
		required: 4.5,
		ratio: 2.537,
		pass: false,
	},
	{
		theme: 'light',
		foreground: 'brand',
		background: 'black',
		backgroundValue: '#000000',
		required: 4.5,
		ratio: 8.279,
		pass: true,
	},
];

function declarations(block: string | undefined): Record<string, string> {
	const result: Record<string, string> = {};
	if (!block) return result;
	for (const match of block.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
		result[match[1]] = match[2].trim();
	}
	return result;
}

function parseTokenThemes(source: string): TokenThemes {
	const light = source.match(/:root\s*\{([\s\S]*?)\}/);
	const dark = source.match(
		/@media\s*\(prefers-color-scheme\s*:\s*dark\)\s*\{\s*:root\s*\{([\s\S]*?)\}\s*\}/
	);
	return { light: declarations(light?.[1]), dark: declarations(dark?.[1]) };
}

const parsedThemes = parseTokenThemes(css);

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function copyPreset(): unknown {
	return structuredClone(tailwindPreset);
}

function getPath(value: unknown, path: readonly string[]): unknown {
	let current = value;
	for (const segment of path) {
		if (!isRecord(current) || !Object.hasOwn(current, segment)) return undefined;
		current = current[segment];
	}
	return current;
}

function setPath(value: unknown, path: readonly string[], next: unknown): void {
	let current = value;
	for (const segment of path.slice(0, -1)) {
		if (!isRecord(current) || !Object.hasOwn(current, segment)) {
			throw new Error(`missing fixture path: ${path.join('.')}`);
		}
		current = current[segment];
	}
	const key = path[path.length - 1];
	if (key === undefined || !isRecord(current) || !Object.hasOwn(current, key)) {
		throw new Error(`missing fixture path: ${path.join('.')}`);
	}
	current[key] = next;
}

function bindingNamed(label: string) {
	const binding = presetBindings.find((candidate) => candidate.label === label);
	if (!binding) throw new Error(`missing fixture binding: ${label}`);
	return binding;
}

function replacePresetReference(value: unknown, token: string, replacement: string): unknown {
	if (typeof value === 'string') {
		return value === `var(${token})` ? `var(${replacement})` : value;
	}
	if (Array.isArray(value)) {
		return value.map((item) => replacePresetReference(item, token, replacement));
	}
	if (isRecord(value)) {
		return Object.fromEntries(
			Object.entries(value).map(([key, item]) => [
				key,
				replacePresetReference(item, token, replacement),
			])
		);
	}
	return value;
}

function setToken(
	source: TokenThemes,
	theme: ThemeName,
	token: string,
	value: string
): TokenThemes {
	return {
		light: theme === 'light' ? { ...source.light, [token]: value } : { ...source.light },
		dark: theme === 'dark' ? { ...source.dark, [token]: value } : { ...source.dark },
	};
}

function withoutToken(source: TokenThemes, theme: ThemeName, token: string): TokenThemes {
	const declarations = { ...source[theme] };
	delete declarations[token];
	return { ...source, [theme]: declarations };
}

function validate(source: string | TokenThemes, preset: unknown): ValidationReport {
	return validateTokenSources(source, preset, appCss);
}

function expectHumanMessages(report: ValidationReport): void {
	expect(report.errors).toEqual(report.issues.map((issue) => issue.message));
}

function sortedProjection<T>(entries: readonly T[], project: (entry: T) => unknown): unknown[] {
	return entries
		.map(project)
		.sort((left, right) => (JSON.stringify(left) ?? '').localeCompare(JSON.stringify(right) ?? ''));
}

function semanticKey(entry: InventoryEntry) {
	return {
		theme: entry.theme,
		foreground: entry.foreground,
		background: entry.background,
		required: entry.required,
	};
}

function decorativeKey(entry: InventoryEntry) {
	return { ...semanticKey(entry), backgroundValue: entry.backgroundValue };
}

function mutateAppBinding(token: string): string {
	const mutated = appCss.replace(new RegExp(`(${token}\\s*:\\s*)[^;]+;`), '$1var(--ld-danger);');
	expect(mutated).not.toBe(appCss);
	return mutated;
}

describe('design token contract', () => {
	it('accepts the documented sources', () => {
		const report: ValidationReport = validateTokenSources(css, tailwindPreset, appCss);
		expect(report.errors).toEqual([]);
		expect(report.issues).toEqual([]);
	});

	it.each(requiredExports)('requires the CSS export %s', (token) => {
		const report: ValidationReport = validate(
			withoutToken(parsedThemes, 'light', token),
			tailwindPreset
		);
		expect(report.issues).toContainEqual({
			code: errorCodes.tokenResolution,
			message: `missing token: ${token}`,
			token,
		});
		expectHumanMessages(report);
	});

	it.each(darkOverrides)('requires the dark override %s', (token) => {
		const report: ValidationReport = validate(
			withoutToken(parsedThemes, 'dark', token),
			tailwindPreset
		);
		expect(report.issues).toContainEqual(
			expect.objectContaining({ code: errorCodes.missingDarkOverride, token })
		);
		expectHumanMessages(report);
	});

	it('reports missing light and dark blocks as structured issues', () => {
		const report: ValidationReport = validateTokenSources('', tailwindPreset, appCss);
		expect(report.issues).toContainEqual(
			expect.objectContaining({ code: errorCodes.missingLightBlock })
		);
		expect(report.issues).toContainEqual(
			expect.objectContaining({ code: errorCodes.missingDarkBlock })
		);
		expectHumanMessages(report);
	});

	it('rejects legacy accent CSS names as canonical action exports', () => {
		const legacyCss = css.replaceAll('--color-action', '--color-accent');
		const report: ValidationReport = validate(legacyCss, tailwindPreset);

		for (const { canonical } of actionTokenNames) {
			expect(report.issues).toContainEqual(
				expect.objectContaining({ code: errorCodes.tokenResolution, token: canonical })
			);
			expect(report.issues).toContainEqual(
				expect.objectContaining({ code: errorCodes.missingDarkOverride, token: canonical })
			);
			expect(report.issues).toContainEqual(
				expect.objectContaining({ code: errorCodes.presetUndefinedToken, token: canonical })
			);
		}
		expect(report.issues).toContainEqual(
			expect.objectContaining({
				code: errorCodes.contrastMeasurement,
				theme: 'light',
				foreground: 'action-contrast',
				background: 'action',
			})
		);
		expectHumanMessages(report);
	});

	it('binds decorative accent separately from semantic action states', () => {
		for (const binding of presetBindings) {
			expect(getPath(tailwindPreset, binding.path), binding.label).toBe(binding.expected);
		}
	});

	it.each(presetBindingSwaps)('rejects swapping $label', ({ first, second }) => {
		const candidate = copyPreset();
		const firstValue = getPath(candidate, first.path);
		const secondValue = getPath(candidate, second.path);
		expect(firstValue).toBe(first.expected);
		expect(secondValue).toBe(second.expected);
		setPath(candidate, first.path, secondValue);
		setPath(candidate, second.path, firstValue);

		const report: ValidationReport = validate(css, candidate);
		expect(report.issues).toHaveLength(2);
		expect(report.issues).toEqual(
			expect.arrayContaining([
				expect.objectContaining({
					code: errorCodes.presetBinding,
					path: first.path.join('.'),
					expected: first.expected,
					actual: second.expected,
				}),
				expect.objectContaining({
					code: errorCodes.presetBinding,
					path: second.path.join('.'),
					expected: second.expected,
					actual: first.expected,
				}),
			])
		);
		expectHumanMessages(report);
	});

	it.each(actionTokenNames)(
		'rejects legacy $legacy as the $label binding',
		({ label, canonical, legacy }) => {
			const binding = bindingNamed(label);
			const candidate = copyPreset();
			const actual = `var(${legacy})`;
			setPath(candidate, binding.path, actual);

			const report: ValidationReport = validate(css, candidate);
			expect(report.issues.map((issue) => issue.code).sort()).toEqual(
				[
					errorCodes.presetBinding,
					errorCodes.presetMissingToken,
					errorCodes.presetUndefinedToken,
				].sort()
			);
			expect(report.issues).toEqual(
				expect.arrayContaining([
					expect.objectContaining({
						code: errorCodes.presetBinding,
						path: binding.path.join('.'),
						expected: `var(${canonical})`,
						actual,
					}),
					expect.objectContaining({ code: errorCodes.presetMissingToken, token: canonical }),
					expect.objectContaining({ code: errorCodes.presetUndefinedToken, token: legacy }),
				])
			);
			expectHumanMessages(report);
		}
	);

	it('rejects swapping decorative accent with semantic action despite a decoy string', () => {
		const binding = bindingNamed('accent');
		const candidate = copyPreset();
		if (!isRecord(candidate)) throw new Error('preset fixture must be an object');
		candidate.decoy = '// accent: "var(--color-brand)"';
		const actual = 'var(--color-action)';
		setPath(candidate, binding.path, actual);

		const report: ValidationReport = validate(css, candidate);
		expect(report.issues).toHaveLength(1);
		expect(report.issues[0]).toMatchObject({
			code: errorCodes.presetBinding,
			path: binding.path.join('.'),
			expected: binding.expected,
			actual,
		});
		expectHumanMessages(report);
	});

	it.each(requiredExports)('requires the preset to consume %s', (token) => {
		const replacement = token === '--color-brand-500' ? '--color-brand-50' : '--color-brand-500';
		const candidate = replacePresetReference(tailwindPreset, token, replacement);
		const report: ValidationReport = validate(css, candidate);
		const bindingCount = presetBindings.filter(
			(binding) => binding.expected === `var(${token})`
		).length;
		const expectedCodes = [
			errorCodes.presetMissingToken,
			...Array.from({ length: bindingCount }, () => errorCodes.presetBinding),
		].sort();

		expect(report.issues.map((issue) => issue.code).sort()).toEqual(expectedCodes);
		expect(report.issues).toHaveLength(bindingCount + 1);
		expect(report.issues).toContainEqual(
			expect.objectContaining({ code: errorCodes.presetMissingToken, token })
		);
		expectHumanMessages(report);
	});

	it.each(appThemeBindings)('rejects shipped %s binding drift', (token, expected) => {
		const report: ValidationReport = validateTokenSources(
			css,
			tailwindPreset,
			mutateAppBinding(token)
		);
		expect(report.issues).toHaveLength(1);
		expect(report.issues[0]).toMatchObject({
			code: errorCodes.appThemeBinding,
			token,
			path: token,
			expected,
			actual: 'var(--ld-danger)',
		});
		expectHumanMessages(report);
	});

	it('rejects legacy semantic app theme bindings', () => {
		const mutated = appCss.replace(
			'--font-code: var(--font-mono);',
			`--font-code: var(--font-mono);
	--color-accent-hover: var(--ld-accent-hover);
	--color-accent-contrast: var(--ld-accent-contrast);
	--color-accent-subtle: var(--color-surface-sunken);`
		);
		expect(mutated).not.toBe(appCss);
		const report: ValidationReport = validateTokenSources(css, tailwindPreset, mutated);
		expect(report.issues.map((issue) => issue.code)).toEqual([
			errorCodes.appThemeLegacyBinding,
			errorCodes.appThemeLegacyBinding,
			errorCodes.appThemeLegacyBinding,
		]);
		expect(report.issues.map((issue) => issue.token)).toEqual([
			'--color-accent-hover',
			'--color-accent-contrast',
			'--color-accent-subtle',
		]);
		expectHumanMessages(report);
	});

	it('requires the shipped app theme block', () => {
		const report: ValidationReport = validateTokenSources(css, tailwindPreset, '');
		expect(report.issues).toHaveLength(1);
		expect(report.issues[0]).toMatchObject({ code: errorCodes.appThemeMissing });
		expectHumanMessages(report);
	});

	it('reports the exact 96-pair semantic inventory without extras or duplicates', () => {
		const report: ValidationReport = validate(css, tailwindPreset);
		expect(semanticContrastPairs).toHaveLength(96);
		expect(report.contrasts).toHaveLength(96);
		expect(sortedProjection(report.contrasts, semanticKey)).toEqual(
			sortedProjection(semanticContrastPairs, semanticKey)
		);
	});

	it('reports the exact decorative inventory without extras or duplicates', () => {
		const report: ValidationReport = validate(css, tailwindPreset);
		expect(report.decorative).toHaveLength(decorativeBrandCases.length);
		expect(sortedProjection(report.decorative, decorativeKey)).toEqual(
			sortedProjection(decorativeBrandCases, decorativeKey)
		);
	});

	it.each(semanticContrastPairs)(
		'rejects $theme $foreground on $background below $required:1',
		({ theme, foreground, background, required }) => {
			const withForeground = setToken(
				parsedThemes,
				theme,
				`--color-${foreground}`,
				theme === 'light' ? '#ffffff' : '#000000'
			);
			const mutated = setToken(
				withForeground,
				theme,
				`--color-${background}`,
				theme === 'light' ? '#ffffff' : '#000000'
			);
			const isolated =
				foreground === 'cursor'
					? setToken(mutated, theme === 'light' ? 'dark' : 'light', '--color-cursor', '#10b981')
					: mutated;
			const report: ValidationReport = validate(isolated, tailwindPreset);
			const result: ContrastResult | undefined = report.contrasts.find(
				(candidate) =>
					candidate.theme === theme &&
					candidate.foreground === foreground &&
					candidate.background === background
			);
			expect(result).toMatchObject({ required, ratio: 1, pass: false });

			const contrastIssues = report.issues.filter(
				(issue) =>
					issue.code === errorCodes.contrastFailure &&
					issue.theme === theme &&
					issue.foreground === foreground &&
					issue.background === background
			);
			expect(contrastIssues).toHaveLength(1);
			expect(contrastIssues[0]).toMatchObject({ ratio: 1, required });

			const fixedTokenIssues = report.issues.filter(
				(issue) => issue.code === errorCodes.fixedTokenDrift
			);
			expect(fixedTokenIssues).toHaveLength(foreground === 'cursor' ? 1 : 0);
			if (foreground === 'cursor') {
				expect(fixedTokenIssues[0]).toMatchObject({ theme, token: '--color-cursor' });
			}
			expectHumanMessages(report);
		}
	);

	it.each(fixedTokenCases)('rejects $theme --color-$token drift', ({ theme, token }) => {
		const withDrift = setToken(parsedThemes, theme, `--color-${token}`, '#059669');
		const mutated = setToken(
			withDrift,
			theme === 'light' ? 'dark' : 'light',
			`--color-${token}`,
			'#10b981'
		);
		const report: ValidationReport = validate(mutated, tailwindPreset);
		expect(report.issues).toHaveLength(1);
		expect(report.issues[0]).toMatchObject({
			code: errorCodes.fixedTokenDrift,
			theme,
			token: `--color-${token}`,
			expected: '#10b981',
			actual: '#059669',
		});
		expectHumanMessages(report);
	});

	it.each(decorativeBrandCases)(
		'reports raw brand on $background as decorative',
		({ background, backgroundValue, ratio, pass }) => {
			const report: ValidationReport = validate(css, tailwindPreset);
			const result: ContrastResult | undefined = report.decorative.find(
				(candidate) => candidate.backgroundValue === backgroundValue
			);
			expect(result).toMatchObject({
				foreground: 'brand',
				background,
				backgroundValue,
				required: 4.5,
				pass,
			});
			expect(result?.ratio).toBeCloseTo(ratio, 3);
			expect(report.errors).toEqual([]);
			expect(report.issues).toEqual([]);
		}
	);

	it('rejects raw brand as semantic normal text on white', () => {
		const mutated = css.replace('--color-action: #047857;', '--color-action: #10b981;');
		expect(mutated).not.toBe(css);
		const report: ValidationReport = validate(mutated, tailwindPreset);
		const semantic = report.contrasts.find(
			(candidate) =>
				candidate.theme === 'light' &&
				candidate.foreground === 'action' &&
				candidate.background === 'surface'
		);
		expect(semantic).toMatchObject({ backgroundValue: '#ffffff', pass: false });
		expect(semantic?.ratio).toBeCloseTo(2.537, 3);
		expect(report.issues).toContainEqual(
			expect.objectContaining({
				code: errorCodes.contrastFailure,
				theme: 'light',
				foreground: 'action',
				background: 'surface',
			})
		);
		expect(report.decorative.find((candidate) => candidate.background === 'white')).toMatchObject({
			foreground: 'brand',
			pass: false,
		});
		expectHumanMessages(report);
	});

	it('detects raw hex literals in scanned content', () => {
		expect(containsRawHex('color: #ff0000;')).toBe(true);
		expect(containsRawHex('class="text-[#047857]"')).toBe(true);
		expect(containsRawHex('text-[var(--ld-warning,#b45309)]')).toBe(true);
		expect(containsRawHex('/* #047857 in a comment */')).toBe(false);
		expect(containsRawHex('<!-- #047857 -->')).toBe(false);
		expect(containsRawHex('color: var(--color-action);')).toBe(false);
	});

	it('forbids raw hex colors outside the token definitions', () => {
		const offenders = rawHexFiles().filter((file) => !hexAllowlist.includes(file));
		expect(offenders).toEqual([]);
	});
});
