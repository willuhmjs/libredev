import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	DEFAULT_APPEARANCE,
	PALETTE_OPTIONS,
	TERMINAL_FONT_SIZE_DEFAULT,
	TERMINAL_FONT_SIZE_MAX,
	TERMINAL_FONT_SIZE_MIN,
	applyAppearance,
	clearAppearance,
	isTerminalFontSize,
	normalizeAppearance,
	normalizeThemeMode,
	paletteScheme,
	resolveActivePalette,
	resolveTheme,
	terminalFontFamily,
	terminalFontSize,
	type AppearanceSettings,
} from './appearance';

function settingsWith(overrides: Partial<AppearanceSettings>): AppearanceSettings {
	return { ...DEFAULT_APPEARANCE, ...overrides };
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('appearance defaults and validation', () => {
	it('keeps the existing system and JetBrains Mono defaults for partial responses', () => {
		expect(normalizeAppearance(undefined)).toEqual(DEFAULT_APPEARANCE);
		expect(normalizeAppearance({ theme_option: 'dark' })).toEqual(
			settingsWith({ theme_option: 'dark', theme_mode: 'single' })
		);
		expect(
			normalizeAppearance({ theme_option: 'blue', terminal_font: 'not-a-font' } as never)
		).toEqual(DEFAULT_APPEARANCE);
	});

	it('backfills theme_mode from the legacy theme like migration 0055', () => {
		expect(normalizeThemeMode('system', undefined)).toBe('sync');
		expect(normalizeThemeMode('light', undefined)).toBe('single');
		expect(normalizeThemeMode('dark', undefined)).toBe('single');
		expect(normalizeThemeMode('dark', 'sync')).toBe('sync');
		expect(normalizeThemeMode('system', 'blue' as never)).toBe('sync');
		expect(normalizeAppearance({ theme_option: 'system' }).theme_mode).toBe('sync');
		expect(normalizeAppearance({ theme_option: 'light' }).theme_mode).toBe('single');
	});

	it('coerces unknown palettes to the slot defaults', () => {
		const coerced = normalizeAppearance({
			theme_mode: 'sync',
			theme_light: 'neon',
			theme_dark: 'dark',
		});
		expect(coerced.theme_light).toBe('light');
		expect(coerced.theme_dark).toBe('dark');
	});

	it('resolves system preference without weakening forced choices', () => {
		expect(resolveTheme('system', 'dark')).toBe('dark');
		expect(resolveTheme('system', 'light')).toBe('light');
		expect(resolveTheme('light', 'dark')).toBe('light');
		expect(resolveTheme('dark', 'light')).toBe('dark');
	});

	it('maps saved font ids to fixed CSS stacks', () => {
		expect(terminalFontFamily('fira-code')).toContain("'Fira Code'");
		expect(terminalFontFamily('system-mono')).toContain('ui-monospace');
		expect(terminalFontFamily('not-a-font')).toBe(terminalFontFamily('jetbrains-mono'));
	});
});

describe('independent palette resolution', () => {
	it('offers exactly six independent LibreDev palette options', () => {
		expect(PALETTE_OPTIONS).toHaveLength(6);
		const ids = PALETTE_OPTIONS.map((option) => option.value);
		expect(new Set(ids).size).toBe(6);
		expect(PALETTE_OPTIONS.every((option) => option.label.length > 0)).toBe(true);
		expect(PALETTE_OPTIONS.every((option) => option.value !== option.label)).toBe(true);
	});

	it('sync mode resolves the per-slot palette and follows OS scheme changes', () => {
		const settings = settingsWith({
			theme_mode: 'sync',
			theme_light: 'high-contrast-light',
			theme_dark: 'solarized-dark',
		});
		expect(resolveActivePalette(settings, 'light')).toBe('high-contrast-light');
		// The matchMedia flip re-resolves to the other slot.
		expect(resolveActivePalette(settings, 'dark')).toBe('solarized-dark');
	});

	it('sync mode ignores the legacy theme option', () => {
		const settings = settingsWith({
			theme_option: 'light',
			theme_mode: 'sync',
			theme_light: 'solarized-light',
			theme_dark: 'solarized-dark',
		});
		expect(resolveActivePalette(settings, 'dark')).toBe('solarized-dark');
	});

	it('single mode keeps one explicit palette regardless of the OS', () => {
		const settings = settingsWith({
			theme_option: 'dark',
			theme_mode: 'single',
			theme_light: 'solarized-light',
			theme_dark: 'solarized-dark',
		});
		expect(resolveActivePalette(settings, 'light')).toBe('solarized-dark');
		expect(resolveActivePalette(settings, 'dark')).toBe('solarized-dark');
	});

	it('single mode with Follow OS follows the OS through the matching slot', () => {
		const settings = settingsWith({ theme_option: 'system', theme_mode: 'single' });
		expect(resolveActivePalette(settings, 'light')).toBe('light');
		expect(resolveActivePalette(settings, 'dark')).toBe('dark');
		expect(resolveActivePalette(settings, 'dark')).not.toBe(
			resolveActivePalette(settings, 'light')
		);
	});

	it('falls back to the slot default for damaged slot data', () => {
		const broken = {
			...settingsWith({ theme_mode: 'sync' }),
			theme_dark: 'not-a-palette',
		} as unknown as AppearanceSettings;
		expect(resolveActivePalette(broken, 'dark')).toBe('dark');
		expect(resolveActivePalette(broken, 'light')).toBe('light');
	});

	it('every palette carries its light/dark scheme in the identifier', () => {
		const lightSchemes = PALETTE_OPTIONS.filter((option) => paletteScheme(option.value) === 'light');
		const darkSchemes = PALETTE_OPTIONS.filter((option) => paletteScheme(option.value) === 'dark');
		expect(lightSchemes).toHaveLength(3);
		expect(darkSchemes).toHaveLength(3);
	});
});

describe('terminal font size bounds and the unset 13px default', () => {
	it('accepts only whole pixels inside 8..=32', () => {
		expect(TERMINAL_FONT_SIZE_MIN).toBe(8);
		expect(TERMINAL_FONT_SIZE_MAX).toBe(32);
		expect(isTerminalFontSize(8)).toBe(true);
		expect(isTerminalFontSize(13)).toBe(true);
		expect(isTerminalFontSize(32)).toBe(true);
		expect(isTerminalFontSize(7)).toBe(false);
		expect(isTerminalFontSize(33)).toBe(false);
		expect(isTerminalFontSize(12.5)).toBe(false);
		expect(isTerminalFontSize('13')).toBe(false);
		expect(isTerminalFontSize(null)).toBe(false);
		expect(isTerminalFontSize(undefined)).toBe(false);
	});

	it('unset or invalid sizes render the preserved 13px default', () => {
		expect(TERMINAL_FONT_SIZE_DEFAULT).toBe(13);
		expect(terminalFontSize(null)).toBe(13);
		expect(terminalFontSize(undefined)).toBe(13);
		expect(terminalFontSize(40)).toBe(13);
		expect(terminalFontSize(20)).toBe(20);
		expect(normalizeAppearance({ terminal_font_size: 40 }).terminal_font_size).toBeNull();
		expect(normalizeAppearance({ terminal_font_size: 18 }).terminal_font_size).toBe(18);
		expect(normalizeAppearance({}).terminal_font_size).toBeNull();
	});
});

describe('root appearance application', () => {
	function stubRoot() {
		const dataset: Record<string, string> = {};
		const properties = new Map<string, string>();
		const root = {
			dataset,
			style: {
				colorScheme: '',
				setProperty: (name: string, value: string) => properties.set(name, value),
				removeProperty: (name: string) => properties.delete(name),
			},
		} as unknown as HTMLElement;
		vi.stubGlobal('document', { documentElement: root });
		return { root, dataset, properties };
	}

	it('writes concrete theme, palette, and font overrides and clears them on sign-out', () => {
		const { root, dataset, properties } = stubRoot();

		applyAppearance(settingsWith({ theme_option: 'dark', terminal_font: 'fira-code' }), 'light');
		expect(dataset.theme).toBe('dark');
		expect(dataset.palette).toBe('dark');
		expect(dataset.themeOption).toBe('dark');
		expect(dataset.themeMode).toBe('single');
		expect(root.style.colorScheme).toBe('dark');
		expect(properties.get('--font-mono')).toContain("'Fira Code'");

		clearAppearance();
		expect(dataset.theme).toBeUndefined();
		expect(dataset.palette).toBeUndefined();
		expect(dataset.themeOption).toBeUndefined();
		expect(dataset.themeMode).toBeUndefined();
		expect(root.style.colorScheme).toBe('');
		expect(properties.has('--font-mono')).toBe(false);
	});

	it('re-applying on an OS change switches to the other sync slot', () => {
		const { dataset } = stubRoot();
		const settings = settingsWith({
			theme_option: 'system',
			theme_mode: 'sync',
			theme_light: 'solarized-light',
			theme_dark: 'high-contrast-dark',
		});

		applyAppearance(settings, 'light');
		expect(dataset.palette).toBe('solarized-light');
		expect(dataset.theme).toBe('light');

		// The matchMedia listener re-invokes applyAppearance with the new OS.
		applyAppearance(settings, 'dark');
		expect(dataset.palette).toBe('high-contrast-dark');
		expect(dataset.theme).toBe('dark');
	});

	it('a light palette chosen for the dark slot still renders light', () => {
		const { dataset, root } = stubRoot();
		applyAppearance(
			settingsWith({ theme_mode: 'sync', theme_dark: 'high-contrast-light' }),
			'dark'
		);
		expect(dataset.palette).toBe('high-contrast-light');
		expect(dataset.theme).toBe('light');
		expect(root.style.colorScheme).toBe('light');
	});
});
