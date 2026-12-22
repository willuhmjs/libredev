import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** Color theme whose token values are validated. */
export type ThemeName = 'light' | 'dark';
export type TokenDeclarations = Partial<Record<string, string>>;

/** Parsed light and dark custom-property declarations. */
export interface TokenThemes {
	light: TokenDeclarations;
	dark: TokenDeclarations;
}

/** Contrast measured between two semantic or decorative roles. */
export interface ContrastResult {
	/** Theme whose token values were resolved. */
	theme: ThemeName;
	/** Foreground role label, such as "ink", not a color literal. */
	foreground: string;
	/** Background role label, such as "canvas", not a color literal. */
	background: string;
	/** Resolved CSS value used as the background in the contrast calculation. */
	backgroundValue: string;
	/** Calculated WCAG contrast ratio. */
	ratio: number;
	/** Minimum acceptable contrast ratio for this pair. */
	required: number;
	/**
	 * Whether the ratio meets the requirement. For decorative pairs this is informational only:
	 * raw brand fails normal-text AA by design, so this is not a semantic-accessibility judgment.
	 */
	pass: boolean;
}

/** A stable machine-readable validation failure. */
export interface ValidationIssue {
	code: string;
	message: string;
	token?: string;
	path?: string;
	expected?: string;
	actual?: unknown;
	theme?: ThemeName;
	foreground?: string;
	background?: string;
	ratio?: number;
	required?: number;
}

/** Errors and contrast inventories produced by token validation. */
export interface ValidationReport {
	/** Human-readable validation failure messages. */
	errors: string[];
	/** Stable machine-readable failure codes with structured details. */
	issues: ValidationIssue[];
	/** Results for semantic pairs that must satisfy their required contrast. */
	contrasts: ContrastResult[];
	/** Informational results for decorative pairs, which never add contrast errors. */
	decorative: ContrastResult[];
}

interface ContrastInput {
	theme: ThemeName;
	foreground: string;
	background: string;
	required: number;
	backgroundValue?: string;
}

type IssueDetails = Partial<Omit<ValidationIssue, 'code' | 'message'>>;
type AddIssue = (code: string, message: string, details?: IssueDetails) => void;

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

const semanticContrastPairs: readonly ContrastInput[] = themes.flatMap((theme) => [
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

const fixedTokens = [
	{ token: 'brand', value: '#10b981' },
	{ token: 'cursor', value: '#10b981' },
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

const decorativeBrandCases: readonly ContrastInput[] = [
	{
		theme: 'light',
		foreground: 'brand',
		background: 'white',
		backgroundValue: '#ffffff',
		required: 4.5,
	},
	{
		theme: 'light',
		foreground: 'brand',
		background: 'black',
		backgroundValue: '#000000',
		required: 4.5,
	},
];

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

const legacyAppThemeBindings = [
	'--color-accent-hover',
	'--color-accent-contrast',
	'--color-accent-subtle',
] as const;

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

function declarations(block: string | undefined): TokenDeclarations {
	const result: TokenDeclarations = {};
	if (!block) return result;
	for (const match of block.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
		result[match[1]] = match[2].trim();
	}
	return result;
}

function parseTokenThemes(css: string): TokenThemes {
	const light = css.match(/:root\s*\{([\s\S]*?)\}/);
	const dark = css.match(
		/@media\s*\(prefers-color-scheme\s*:\s*dark\)\s*\{\s*:root\s*\{([\s\S]*?)\}\s*\}/
	);
	return { light: declarations(light?.[1]), dark: declarations(dark?.[1]) };
}

function resolveTokenValue(
	themes: TokenThemes,
	theme: ThemeName,
	name: string,
	seenTokens = new Set<string>()
): string {
	if (seenTokens.has(name)) throw new Error(`circular token reference: ${name}`);
	const nextSeen = new Set(seenTokens).add(name);
	const raw = themes[theme][name] ?? (theme === 'dark' ? themes.light[name] : undefined);
	if (raw === undefined) throw new Error(`missing token: ${name}`);
	const reference = raw.match(/^var\((--[a-z0-9-]+)\)$/i);
	return reference ? resolveTokenValue(themes, theme, reference[1], nextSeen) : raw;
}

function rgb(hex: string): [number, number, number] {
	const digits = hex.match(/^#([0-9a-f]{6})$/i)?.[1];
	if (!digits) throw new Error(`expected a six-digit hex color, received: ${hex}`);
	return [
		parseInt(digits.slice(0, 2), 16),
		parseInt(digits.slice(2, 4), 16),
		parseInt(digits.slice(4, 6), 16),
	];
}

function luminance(hex: string): number {
	const channels = rgb(hex).map((channel) => {
		const value = channel / 255;
		return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
	});
	return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrastRatio(foreground: string, background: string): number {
	const first = luminance(foreground);
	const second = luminance(background);
	return (Math.max(first, second) + 0.05) / (Math.min(first, second) + 0.05);
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function measureContrast(themes: TokenThemes, input: ContrastInput): ContrastResult {
	const foregroundValue = resolveTokenValue(themes, input.theme, `--color-${input.foreground}`);
	const backgroundValue =
		input.backgroundValue ?? resolveTokenValue(themes, input.theme, `--color-${input.background}`);
	const ratio = contrastRatio(foregroundValue, backgroundValue);
	return {
		theme: input.theme,
		foreground: input.foreground,
		background: input.background,
		backgroundValue,
		ratio,
		required: input.required,
		pass: ratio >= input.required,
	};
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readPath(value: unknown, path: readonly string[]): unknown {
	let current = value;
	for (const segment of path) {
		if (!isRecord(current) || !Object.hasOwn(current, segment)) return undefined;
		current = current[segment];
	}
	return current;
}

function collectPresetReferences(value: unknown, references = new Set<string>()): Set<string> {
	if (typeof value === 'string') {
		const reference = value.match(/^var\((--[a-z0-9-]+)\)$/i);
		if (reference) references.add(reference[1]);
		return references;
	}
	if (Array.isArray(value)) {
		for (const item of value) collectPresetReferences(item, references);
		return references;
	}
	if (isRecord(value)) {
		for (const item of Object.values(value)) collectPresetReferences(item, references);
	}
	return references;
}

function displayValue(value: unknown): string {
	if (typeof value === 'string') return value;
	try {
		return JSON.stringify(value) ?? String(value);
	} catch {
		return String(value);
	}
}

function validateExports(tokenThemes: TokenThemes, addIssue: AddIssue): void {
	if (Object.keys(tokenThemes.light).length === 0) {
		addIssue(errorCodes.missingLightBlock, 'missing light :root token block');
	}
	if (Object.keys(tokenThemes.dark).length === 0) {
		addIssue(errorCodes.missingDarkBlock, 'missing prefers-color-scheme: dark token block');
	}

	for (const name of requiredExports) {
		try {
			resolveTokenValue(tokenThemes, 'light', name);
		} catch (error) {
			addIssue(errorCodes.tokenResolution, errorMessage(error), { token: name });
		}
	}
	for (const name of darkOverrides) {
		if (!(name in tokenThemes.dark)) {
			addIssue(errorCodes.missingDarkOverride, `missing dark override: ${name}`, { token: name });
		}
	}
	for (const theme of themes) {
		for (const { token, value } of fixedTokens) {
			const name = `--color-${token}`;
			try {
				const actual = resolveTokenValue(tokenThemes, theme, name);
				if (actual.toLowerCase() !== value) {
					addIssue(errorCodes.fixedTokenDrift, `${theme} ${name} must remain ${value}`, {
						theme,
						token: name,
						expected: value,
						actual,
					});
				}
			} catch (error) {
				addIssue(errorCodes.tokenResolution, errorMessage(error), { theme, token: name });
			}
		}
	}
}

function validatePreset(tokenThemes: TokenThemes, preset: unknown, addIssue: AddIssue): void {
	const presetReferences = collectPresetReferences(preset);
	for (const name of presetReferences) {
		if (!(name in tokenThemes.light)) {
			addIssue(errorCodes.presetUndefinedToken, `preset references undefined token: ${name}`, {
				token: name,
			});
		}
	}
	for (const name of requiredExports) {
		if (!presetReferences.has(name)) {
			addIssue(errorCodes.presetMissingToken, `preset does not consume required token: ${name}`, {
				token: name,
			});
		}
	}
	for (const binding of presetBindings) {
		const actual = readPath(preset, binding.path);
		if (actual !== binding.expected) {
			const path = binding.path.join('.');
			addIssue(
				errorCodes.presetBinding,
				`preset ${binding.label} must reference ${binding.expected}; received ${displayValue(actual)}`,
				{ path, expected: binding.expected, actual }
			);
		}
	}
}

function validateAppTheme(appCss: string, addIssue: AddIssue): void {
	const block = appCss.match(/@theme\s+inline\s+reference\s*\{([\s\S]*?)\}/);
	if (!block) {
		addIssue(errorCodes.appThemeMissing, 'missing app @theme inline reference block');
		return;
	}
	const actualBindings = declarations(block[1]);
	for (const [token, expected] of appThemeBindings) {
		const actual = actualBindings[token];
		if (actual !== expected) {
			addIssue(
				errorCodes.appThemeBinding,
				`app theme ${token} must reference ${expected}; received ${displayValue(actual)}`,
				{ token, path: token, expected, actual }
			);
		}
	}
	for (const token of legacyAppThemeBindings) {
		if (token in actualBindings) {
			addIssue(
				errorCodes.appThemeLegacyBinding,
				`app theme must not define legacy semantic binding: ${token}`,
				{ token, actual: actualBindings[token] }
			);
		}
	}
}

function tryContrast(
	tokenThemes: TokenThemes,
	input: ContrastInput,
	addIssue: AddIssue
): ContrastResult | undefined {
	try {
		return measureContrast(tokenThemes, input);
	} catch (error) {
		addIssue(errorCodes.contrastMeasurement, errorMessage(error), {
			theme: input.theme,
			foreground: input.foreground,
			background: input.background,
			required: input.required,
		});
		return undefined;
	}
}

function validateContrasts(tokenThemes: TokenThemes, addIssue: AddIssue) {
	const contrasts: ContrastResult[] = [];
	const decorative: ContrastResult[] = [];
	for (const input of semanticContrastPairs) {
		const result = tryContrast(tokenThemes, input, addIssue);
		if (!result) continue;
		contrasts.push(result);
		if (!result.pass) {
			addIssue(
				errorCodes.contrastFailure,
				`${result.theme} ${result.foreground} on ${result.background} is ${result.ratio.toFixed(3)}:1; requires ${result.required}:1`,
				{
					theme: result.theme,
					foreground: result.foreground,
					background: result.background,
					ratio: result.ratio,
					required: result.required,
				}
			);
		}
	}
	for (const input of decorativeBrandCases) {
		const result = tryContrast(tokenThemes, input, addIssue);
		if (result) decorative.push(result);
	}
	return { contrasts, decorative };
}

/**
 * Validate token exports, parsed preset references and bindings, fixed values, and contrast pairs.
 * When appCss is supplied, the shipped Tailwind theme bindings are validated as well.
 * Raw brand results are decorative; semantic action default and hover pairs are required.
 */
export function validateTokenSources(
	source: string | TokenThemes,
	preset: unknown,
	appCss?: string
): ValidationReport {
	const tokenThemes = typeof source === 'string' ? parseTokenThemes(source) : source;
	const errors: string[] = [];
	const issues: ValidationIssue[] = [];
	const addIssue: AddIssue = (code, message, details = {}) => {
		issues.push({ ...details, code, message });
		errors.push(message);
	};

	validateExports(tokenThemes, addIssue);
	validatePreset(tokenThemes, preset, addIssue);
	if (appCss !== undefined) validateAppTheme(appCss, addIssue);
	const { contrasts, decorative } = validateContrasts(tokenThemes, addIssue);
	return { errors, issues, contrasts, decorative };
}

async function main(): Promise<void> {
	const css = readFileSync(new URL('./tokens.css', import.meta.url), 'utf8');
	const appCss = readFileSync(new URL('../../app.css', import.meta.url), 'utf8');
	const presetUrl = new URL('./tailwind.preset.ts', import.meta.url).href;
	const { default: preset } = (await import(presetUrl)) as { default: unknown };
	const report = validateTokenSources(css, preset, appCss);
	for (const result of report.contrasts) {
		console.log(
			`${result.pass ? 'PASS' : 'FAIL'} ${result.theme} ${result.foreground} on ${result.background}: ${result.ratio.toFixed(3)}:1 (minimum ${result.required}:1)`
		);
	}
	for (const result of report.decorative) {
		console.log(
			`DECORATIVE raw brand on ${result.background}: ${result.ratio.toFixed(3)}:1; normal-text AA ${result.pass ? 'passes' : 'fails'}`
		);
	}
	if (report.errors.length > 0) {
		for (const error of report.errors) console.error(`ERROR ${error}`);
		process.exitCode = 1;
		return;
	}
	console.log(
		`Validated ${report.contrasts.length} required contrast pairs, token exports, and shipped bindings.`
	);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	await main();
}
