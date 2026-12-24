/** User-owned appearance values and the small DOM adapter used at the root. */

export const THEME_OPTIONS = ['system', 'light', 'dark'] as const;
export type ThemeOption = (typeof THEME_OPTIONS)[number];

/**
 * Theme modes mirrored from the server (`THEME_MODES`): `single` keeps the
 * explicitly chosen `theme_option` in effect (legacy semantics), while `sync`
 * follows the browser's light/dark preference through the palette slots.
 */
export const THEME_MODE_OPTIONS = ['single', 'sync'] as const;
export type ThemeMode = (typeof THEME_MODE_OPTIONS)[number];

/**
 * Six independent, LibreDev-owned, colorblind-accessible palette options.
 * Each identifier is a complete light-or-dark appearance (the scheme is part
 * of the id), and `tokens.css` defines the tokens for each. The vocabulary is
 * pinned by `reports/appearance-accessibility-lane.md` and matches the
 * server's `APPEARANCE_PALETTES`; nothing here copies Coder theme sources or
 * branding.
 */
export const PALETTE_OPTIONS = [
	{ value: 'light', label: 'LibreDev Light' },
	{ value: 'dark', label: 'LibreDev Dark' },
	{ value: 'solarized-light', label: 'Solarized Light' },
	{ value: 'solarized-dark', label: 'Solarized Dark' },
	{ value: 'high-contrast-light', label: 'High-contrast Light' },
	{ value: 'high-contrast-dark', label: 'High-contrast Dark' },
] as const;
export type Palette = (typeof PALETTE_OPTIONS)[number]['value'];

export const TERMINAL_FONT_OPTIONS = [
	{ value: 'jetbrains-mono', label: 'JetBrains Mono' },
	{ value: 'fira-code', label: 'Fira Code' },
	{ value: 'source-code-pro', label: 'Source Code Pro' },
	{ value: 'ibm-plex-mono', label: 'IBM Plex Mono' },
	{ value: 'geist-mono', label: 'Geist Mono' },
	{ value: 'system-mono', label: 'System monospace' },
] as const;
export type TerminalFont = (typeof TERMINAL_FONT_OPTIONS)[number]['value'];

/** Slot defaults served by GET for rows whose slot was never chosen. */
export const LIGHT_SLOT_DEFAULT_PALETTE: Palette = 'light';
export const DARK_SLOT_DEFAULT_PALETTE: Palette = 'dark';

/** Server-side `terminal_font_size` bounds (inclusive) and unset default. */
export const TERMINAL_FONT_SIZE_MIN = 8;
export const TERMINAL_FONT_SIZE_MAX = 32;
/** A never-set size renders exactly like the historical hard-coded 13px. */
export const TERMINAL_FONT_SIZE_DEFAULT = 13;

export interface AppearanceSettings {
	theme_option: ThemeOption;
	terminal_font: TerminalFont;
	theme_mode: ThemeMode;
	/** Light-slot palette; the server never answers null (defaults apply). */
	theme_light: Palette;
	/** Dark-slot palette; the server never answers null (defaults apply). */
	theme_dark: Palette;
	/** `null` is unset: the terminal keeps rendering 13px. */
	terminal_font_size: number | null;
}

/**
 * PUT accepts a sparse update; the server preserves omitted fields. For
 * `terminal_font_size` an omitted entry preserves the stored size while an
 * explicit `null` clears it back to unset (13px).
 */
export type AppearanceUpdate = Partial<AppearanceSettings>;

export const DEFAULT_APPEARANCE: AppearanceSettings = {
	theme_option: 'system',
	terminal_font: 'jetbrains-mono',
	theme_mode: 'single',
	theme_light: LIGHT_SLOT_DEFAULT_PALETTE,
	theme_dark: DARK_SLOT_DEFAULT_PALETTE,
	terminal_font_size: null,
};

const GENERIC_MONO =
	"ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace";

const FONT_FAMILIES: Record<TerminalFont, string> = {
	'jetbrains-mono': `'JetBrains Mono', ${GENERIC_MONO}`,
	'fira-code': `'Fira Code', 'JetBrains Mono', ${GENERIC_MONO}`,
	'source-code-pro': `'Source Code Pro', 'JetBrains Mono', ${GENERIC_MONO}`,
	'ibm-plex-mono': `'IBM Plex Mono', 'JetBrains Mono', ${GENERIC_MONO}`,
	'geist-mono': `'Geist Mono', 'JetBrains Mono', ${GENERIC_MONO}`,
	'system-mono': GENERIC_MONO,
};

export function isThemeOption(value: unknown): value is ThemeOption {
	return typeof value === 'string' && THEME_OPTIONS.includes(value as ThemeOption);
}

export function isTerminalFont(value: unknown): value is TerminalFont {
	return (
		typeof value === 'string' && TERMINAL_FONT_OPTIONS.some((option) => option.value === value)
	);
}

export function isThemeMode(value: unknown): value is ThemeMode {
	return typeof value === 'string' && THEME_MODE_OPTIONS.includes(value as ThemeMode);
}

export function isPalette(value: unknown): value is Palette {
	return typeof value === 'string' && PALETTE_OPTIONS.some((option) => option.value === value);
}

/** An integer inside the server's accepted 8..=32 px bounds. */
export function isTerminalFontSize(value: unknown): value is number {
	return (
		typeof value === 'number' &&
		Number.isInteger(value) &&
		value >= TERMINAL_FONT_SIZE_MIN &&
		value <= TERMINAL_FONT_SIZE_MAX
	);
}

/**
 * Backfill rule for responses from a server that predates the extension:
 * `system` accounts read as sync mode and `light`/`dark` as single mode,
 * exactly like migration 0055 rewrote stored rows.
 */
export function normalizeThemeMode(themeOption: ThemeOption, value: unknown): ThemeMode {
	if (isThemeMode(value)) return value;
	return themeOption === 'system' ? 'sync' : 'single';
}

/** Coerce an older/partial server response without allowing arbitrary CSS. */
export function normalizeAppearance(
	value: Partial<AppearanceSettings> | null | undefined
): AppearanceSettings {
	const theme_option: ThemeOption = isThemeOption(value?.theme_option)
		? value.theme_option
		: DEFAULT_APPEARANCE.theme_option;
	return {
		theme_option,
		terminal_font: isTerminalFont(value?.terminal_font)
			? value.terminal_font
			: DEFAULT_APPEARANCE.terminal_font,
		theme_mode: normalizeThemeMode(theme_option, value?.theme_mode),
		theme_light: isPalette(value?.theme_light)
			? value.theme_light
			: LIGHT_SLOT_DEFAULT_PALETTE,
		theme_dark: isPalette(value?.theme_dark) ? value.theme_dark : DARK_SLOT_DEFAULT_PALETTE,
		terminal_font_size: isTerminalFontSize(value?.terminal_font_size)
			? value.terminal_font_size
			: null,
	};
}

/** Resolve the saved preference to the concrete scheme used by CSS and xterm. */
export function resolveTheme(theme: ThemeOption, osScheme: 'light' | 'dark'): 'light' | 'dark' {
	return theme === 'system' ? osScheme : theme;
}

/** Which independent palette a resolved light/dark scheme reads from. */
export function resolveSlotPalette(settings: AppearanceSettings, scheme: 'light' | 'dark'): Palette {
	const slot = scheme === 'dark' ? settings.theme_dark : settings.theme_light;
	if (isPalette(slot)) return slot;
	return scheme === 'dark' ? DARK_SLOT_DEFAULT_PALETTE : LIGHT_SLOT_DEFAULT_PALETTE;
}

/**
 * Resolve the independent palette currently in effect. `sync` follows the OS
 * scheme and reads that scheme's slot — this is the function that changes
 * result when a `matchMedia` event flips the OS scheme — while `single`
 * keeps the legacy `theme_option` resolution.
 */
export function resolveActivePalette(
	settings: AppearanceSettings,
	osScheme: 'light' | 'dark'
): Palette {
	const scheme =
		settings.theme_mode === 'sync'
			? osScheme
			: resolveTheme(settings.theme_option, osScheme);
	return resolveSlotPalette(settings, scheme);
}

/** Every palette id carries its light/dark scheme in the identifier. */
export function paletteScheme(palette: Palette): 'light' | 'dark' {
	return palette.endsWith('dark') ? 'dark' : 'light';
}

/** Return only a fixed font stack; never pass a server string into CSS. */
export function terminalFontFamily(font: unknown): string {
	return FONT_FAMILIES[isTerminalFont(font) ? font : DEFAULT_APPEARANCE.terminal_font];
}

/** Stored size or the preserved 13px default for unset/invalid values. */
export function terminalFontSize(value: unknown): number {
	return isTerminalFontSize(value) ? value : TERMINAL_FONT_SIZE_DEFAULT;
}

/** Remove root overrides when signed out or when a different user loads. */
export function clearAppearance(): void {
	if (typeof document === 'undefined') return;
	const root = document.documentElement;
	delete root.dataset.theme;
	delete root.dataset.themeOption;
	delete root.dataset.themeMode;
	delete root.dataset.palette;
	root.style.colorScheme = '';
	root.style.removeProperty('--font-mono');
}

/**
 * Apply a saved preference at the application root. `data-palette` selects
 * the independent palette block in `tokens.css`; `data-theme` is the concrete
 * light/dark scheme of that palette (so xterm and CSS agree, and a slot that
 * names a light palette in the dark scheme still renders light); and
 * `data-theme-option`/`data-theme-mode` retain the persisted choices for
 * diagnostics and tests.
 */
export function applyAppearance(
	settings: AppearanceSettings,
	osScheme: 'light' | 'dark' = 'light'
): void {
	if (typeof document === 'undefined') return;
	const normalized = normalizeAppearance(settings);
	const palette = resolveActivePalette(normalized, osScheme);
	const scheme = paletteScheme(palette);
	const root = document.documentElement;
	root.dataset.theme = scheme;
	root.dataset.palette = palette;
	root.dataset.themeOption = normalized.theme_option;
	root.dataset.themeMode = normalized.theme_mode;
	root.style.colorScheme = scheme;
	root.style.setProperty('--font-mono', terminalFontFamily(normalized.terminal_font));
}
