<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { page } from '$app/stores';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import {
		appearanceQueryKey,
		appearanceQueryOptions,
		saveAppearance,
	} from '$lib/api/queries/directories';
	import { ApiError } from '$lib/api/client';
	import type { User } from '$lib/api/types.gen';
	import {
		DEFAULT_APPEARANCE,
		isTerminalFontSize,
		normalizeAppearance,
		PALETTE_OPTIONS,
		TERMINAL_FONT_OPTIONS,
		TERMINAL_FONT_SIZE_DEFAULT,
		TERMINAL_FONT_SIZE_MAX,
		TERMINAL_FONT_SIZE_MIN,
		type Palette,
		type TerminalFont,
		type ThemeMode,
		type ThemeOption,
	} from '$lib/appearance';
	import { toast } from '$lib/toast';

	const me = $derived(($page.data.me as User | null | undefined) ?? null);
	const appearance = createQuery(() => appearanceQueryOptions(me?.id));
	const queryClient = useQueryClient();

	const themeChoices: Array<{ value: ThemeOption; label: string }> = [
		{ value: 'system', label: 'Follow OS (default)' },
		{ value: 'light', label: 'Force light' },
		{ value: 'dark', label: 'Force dark' },
	];

	const modeChoices: Array<{ value: ThemeMode; label: string; hint: string }> = [
		{
			value: 'single',
			label: 'Single theme (default)',
			hint: 'One explicit theme stays in effect, following the OS only when set to Follow OS.',
		},
		{
			value: 'sync',
			label: 'Sync with OS',
			hint: 'The OS scheme decides which independently chosen palette is active.',
		},
	];

	let theme = $state<ThemeOption>(DEFAULT_APPEARANCE.theme_option);
	let terminalFont = $state<TerminalFont>(DEFAULT_APPEARANCE.terminal_font);
	let themeMode = $state<ThemeMode>(DEFAULT_APPEARANCE.theme_mode);
	let paletteLight = $state<Palette>(DEFAULT_APPEARANCE.theme_light);
	let paletteDark = $state<Palette>(DEFAULT_APPEARANCE.theme_dark);
	let customSize = $state(false);
	let terminalFontSizeInput = $state<number>(TERMINAL_FONT_SIZE_DEFAULT);
	let saving = $state(false);
	let saved = $state(false);
	let saveError = $state<string | null>(null);
	let loadedUser = $state<string | null>(null);

	const previewFontSize = $derived(
		customSize && isTerminalFontSize(terminalFontSizeInput)
			? terminalFontSizeInput
			: TERMINAL_FONT_SIZE_DEFAULT
	);

	$effect(() => {
		const stored = appearance.data;
		const userId = me?.id ?? null;
		if (!stored) return;
		const normalized = normalizeAppearance(stored);
		theme = normalized.theme_option;
		terminalFont = normalized.terminal_font;
		themeMode = normalized.theme_mode;
		paletteLight = normalized.theme_light;
		paletteDark = normalized.theme_dark;
		customSize = normalized.terminal_font_size !== null;
		terminalFontSizeInput = normalized.terminal_font_size ?? TERMINAL_FONT_SIZE_DEFAULT;
		if (loadedUser !== userId) {
			loadedUser = userId;
			saved = false;
			saveError = null;
		}
	});

	async function save() {
		if (saving) return;
		if (customSize && !isTerminalFontSize(terminalFontSizeInput)) {
			saveError = `Terminal font size must be a whole number between ${TERMINAL_FONT_SIZE_MIN} and ${TERMINAL_FONT_SIZE_MAX}.`;
			return;
		}
		saving = true;
		saved = false;
		saveError = null;
		try {
			const next = await saveAppearance({
				theme_option: theme,
				terminal_font: terminalFont,
				theme_mode: themeMode,
				theme_light: paletteLight,
				theme_dark: paletteDark,
				// Explicit null clears the size back to the unset 13px default.
				terminal_font_size: customSize ? terminalFontSizeInput : null,
			});
			const key = appearanceQueryKey(me?.id);
			queryClient.setQueryData(key, next);
			void queryClient.invalidateQueries({ queryKey: key });
			saved = true;
			toast.success('Appearance saved');
		} catch (err) {
			const message = err instanceof ApiError ? err.message : 'Could not save appearance';
			saveError = message;
			toast.error(message);
		} finally {
			saving = false;
		}
	}
</script>

<h1 class="text-content text-lg font-semibold">Appearance</h1>
<p class="text-content-muted mt-1 text-sm">
	Choose how LibreDev looks and which monospace font code and terminals use.
</p>

{#if appearance.isPending}
	<Card class="mt-6 p-5">
		<p class="text-content-muted text-sm" role="status">Loading appearance…</p>
	</Card>
{:else if appearance.isError}
	<Card class="mt-6 p-5">
		<h2 class="text-content text-sm font-semibold">Appearance unavailable</h2>
		<p class="text-content-muted mt-2 text-sm" role="alert">
			{appearance.error instanceof ApiError
				? appearance.error.message
				: 'Could not load appearance.'}
		</p>
		<div class="mt-4">
			<Button variant="outline" onclick={() => void appearance.refetch()}>Try again</Button>
		</div>
	</Card>
{:else}
	<Card class="mt-6 p-5">
		<h2 class="text-content text-sm font-semibold">Theme</h2>
		<div class="mt-3 flex flex-col gap-2 text-sm" role="radiogroup" aria-label="Theme mode">
			{#each modeChoices as choice (choice.value)}
				<label class="flex flex-col">
					<span class="flex items-center gap-2">
						<input
							type="radio"
							name="theme-mode"
							value={choice.value}
							bind:group={themeMode}
							class="accent-[var(--ld-action)]"
						/>
						<span>{choice.label}</span>
					</span>
					<span class="text-content-faint ml-6 text-xs">{choice.hint}</span>
				</label>
			{/each}
		</div>

		{#if themeMode === 'single'}
			<div class="mt-4 flex flex-col gap-2 text-sm" role="radiogroup" aria-label="Theme">
				{#each themeChoices as choice (choice.value)}
					<label class="flex items-center gap-2">
						<input
							type="radio"
							name="theme"
							value={choice.value}
							bind:group={theme}
							class="accent-[var(--ld-action)]"
						/>
						<span>{choice.label}</span>
					</label>
				{/each}
			</div>
		{:else}
			<div class="mt-4 grid gap-3 sm:grid-cols-2">
				<div>
					<label class="text-content text-sm font-semibold" for="palette-light"
						>Light palette</label
					>
					<select
						id="palette-light"
						bind:value={paletteLight}
						class="border-line bg-surface text-content mt-2 w-full rounded-md border px-3 py-2 text-sm"
					>
						{#each PALETTE_OPTIONS as option (option.value)}
							<option value={option.value}>{option.label}</option>
						{/each}
					</select>
				</div>
				<div>
					<label class="text-content text-sm font-semibold" for="palette-dark"
						>Dark palette</label
					>
					<select
						id="palette-dark"
						bind:value={paletteDark}
						class="border-line bg-surface text-content mt-2 w-full rounded-md border px-3 py-2 text-sm"
					>
						{#each PALETTE_OPTIONS as option (option.value)}
							<option value={option.value}>{option.label}</option>
						{/each}
					</select>
				</div>
			</div>
			<p class="text-content-faint mt-2 text-xs">
				Each slot is an independent, colorblind-accessible palette; your OS light/dark
				choice picks which one is active.
			</p>
		{/if}

		<div class="mt-5">
			<label class="text-content text-sm font-semibold" for="terminal-font">Terminal font</label>
			<select
				id="terminal-font"
				bind:value={terminalFont}
				class="border-line bg-surface text-content mt-2 w-full rounded-md border px-3 py-2 text-sm sm:max-w-xs"
			>
				{#each TERMINAL_FONT_OPTIONS as option (option.value)}
					<option value={option.value}>{option.label}</option>
				{/each}
			</select>
		</div>

		<div class="mt-5 flex flex-col gap-2">
			<label class="text-content flex items-center gap-2 text-sm">
				<input type="checkbox" bind:checked={customSize} class="accent-[var(--ld-action)]" />
				<span>Set a custom terminal text size</span>
			</label>
			{#if customSize}
				<label class="text-content text-sm font-semibold" for="terminal-font-size"
					>Terminal font size (px)</label
				>
				<input
					id="terminal-font-size"
					type="number"
					bind:value={terminalFontSizeInput}
					min={TERMINAL_FONT_SIZE_MIN}
					max={TERMINAL_FONT_SIZE_MAX}
					step="1"
					class="border-line bg-surface text-content w-full rounded-md border px-3 py-2 text-sm sm:max-w-32"
				/>
				<p class="text-content-faint text-xs">
					Whole pixels between {TERMINAL_FONT_SIZE_MIN} and {TERMINAL_FONT_SIZE_MAX}.
				</p>
			{:else}
				<p class="text-content-muted text-sm">
					Using the default {TERMINAL_FONT_SIZE_DEFAULT}px terminal text.
				</p>
			{/if}
		</div>

		<div class="mt-5 grid gap-3 sm:grid-cols-2" aria-label="Appearance previews">
			<div class="border-line bg-surface-sunken rounded-md p-3" data-testid="code-preview">
				<p class="text-content-faint mb-2 text-xs">Code</p>
				<code class="text-sm">const greeting = "hello";</code>
			</div>
			<div
				class="border-line rounded-md bg-[var(--color-terminal-bg)] p-3 text-[var(--color-terminal-fg)]"
				data-testid="terminal-preview"
			>
				<p class="mb-2 text-xs opacity-60">
					Terminal
					{customSize
						? `· ${previewFontSize}px`
						: `· ${TERMINAL_FONT_SIZE_DEFAULT}px (default)`}
				</p>
				<div
					class="font-code"
					style="font-size: {previewFontSize}px"
					data-testid="terminal-font-size-preview"
				>
					$ pnpm dev
				</div>
			</div>
		</div>

		<p class="text-content-faint mt-3 text-xs">
			Saved to your account. UI text uses Inter; code and terminal surfaces use your selected
			font.
		</p>
		{#if saveError}
			<p class="text-danger mt-3 text-sm" role="alert">{saveError}</p>
		{/if}
		<div class="mt-4 flex items-center gap-3">
			<Button loading={saving} disabled={saving} onclick={save}>Save</Button>
			{#if saved}
				<span class="text-content-muted text-sm" role="status">Saved</span>
			{/if}
		</div>
	</Card>
{/if}
