<script lang="ts">
	import { onMount } from 'svelte';
	import { createQuery } from '@tanstack/svelte-query';
	import { page } from '$app/stores';
	import { FitAddon } from '@xterm/addon-fit';
	import { Unicode11Addon } from '@xterm/addon-unicode11';
	import { WebLinksAddon } from '@xterm/addon-web-links';
	import { Terminal } from '@xterm/xterm';
	import '@xterm/xterm/css/xterm.css';
	import type { User } from '$lib/api/types.gen';
	import { appearanceQueryOptions } from '$lib/api/queries/directories';
	import {
		terminalFontFamily,
		terminalFontSize,
		type AppearanceSettings,
	} from '$lib/appearance';
	import { writeClipboard, decodeOsc52 } from './clipboard';
	import { TerminalConnection } from './connection';
	import { terminalKeyInput } from './keyboard';
	import { installRenderer, type TerminalRenderer } from './renderer';
	import { createTerminalStatusStore, terminalStateLabel } from './status';
	import { terminalWebSocketUrl, type TerminalUrlInput } from './url';

	interface Props {
		agentId: string;
		session: string;
		shell?: string;
		app?: string;
		/** DC-TERM exec target (spec 38 section 10); unset means the plain agent PTY. */
		container?: string;
		/** User switch inside the child container; child-side enforcement, LDC21 on refusal. */
		containerUser?: string;
		onExit?: (code: number | null) => void;
	}

	let { agentId, session, shell, app, container, containerUser, onExit }: Props = $props();
	let host: InstanceType<typeof globalThis.HTMLDivElement> | undefined = $state();
	let connection: TerminalConnection | undefined;
	let renderer = $state<TerminalRenderer>('dom');
	let error = $state<string | null>(null);
	let clipboardWarning = $state(false);
	const status = createTerminalStatusStore();
	const me = $derived(($page.data.me as User | null | undefined) ?? null);
	const appearance = createQuery(() => appearanceQueryOptions(me?.id));
	let terminalInstance = $state<Terminal | undefined>();

	function cssValue(name: string): string {
		return globalThis
			.getComputedStyle(globalThis.document.documentElement)
			.getPropertyValue(name)
			.trim();
	}

	function syncAppearance(settings: AppearanceSettings | undefined): void {
		const current = terminalInstance;
		if (!current) return;
		current.options.fontFamily = terminalFontFamily(settings?.terminal_font);
		// Normalized size: unset (null) stays on the historical 13px path.
		current.options.fontSize = terminalFontSize(settings?.terminal_font_size);
		// Read the token-resolved values after the root has applied a saved
		// theme. This keeps xterm on the same palette as code and UI surfaces,
		// including the ANSI slots an independent palette re-tints.
		current.options.theme = {
			...current.options.theme,
			background: cssValue('--color-terminal-bg'),
			foreground: cssValue('--color-terminal-fg'),
			cursor: cssValue('--color-cursor'),
			cursorAccent: cssValue('--color-terminal-bg'),
			selectionBackground: cssValue('--color-terminal-selection'),
			black: cssValue('--color-terminal-black'),
			red: cssValue('--color-terminal-red'),
			green: cssValue('--color-terminal-green'),
			yellow: cssValue('--color-terminal-yellow'),
			blue: cssValue('--color-terminal-blue'),
			magenta: cssValue('--color-terminal-magenta'),
			cyan: cssValue('--color-terminal-cyan'),
			white: cssValue('--color-terminal-white'),
			brightBlack: cssValue('--color-terminal-bright-black'),
			brightRed: cssValue('--color-terminal-bright-red'),
			brightGreen: cssValue('--color-terminal-bright-green'),
			brightYellow: cssValue('--color-terminal-bright-yellow'),
			brightBlue: cssValue('--color-terminal-bright-blue'),
			brightMagenta: cssValue('--color-terminal-bright-magenta'),
			brightCyan: cssValue('--color-terminal-bright-cyan'),
			brightWhite: cssValue('--color-terminal-bright-white'),
		};
	}

	$effect(() => {
		const settings = appearance.data;
		const current = terminalInstance;
		if (!current || !settings) return;
		syncAppearance(settings);
		const observer = new globalThis.MutationObserver(() => syncAppearance(settings));
		observer.observe(globalThis.document.documentElement, {
			attributes: true,
			attributeFilter: ['data-theme', 'data-theme-option', 'data-palette', 'style'],
		});
		return () => observer.disconnect();
	});

	function copy(text: string): void {
		if (!text) return;
		void writeClipboard(text).then((written) => {
			clipboardWarning = !written;
		});
	}

	function openWebLink(uri: string): void {
		try {
			const url = new globalThis.URL(uri);
			if (url.protocol === 'http:' || url.protocol === 'https:') {
				globalThis.open(url.href, '_blank', 'noopener,noreferrer');
			}
		} catch {
			// Link matching can surface incomplete text while the terminal is updating.
		}
	}

	onMount(() => {
		if (!host) return;
		const term = new Terminal({
			allowProposedApi: true,
			cursorBlink: true,
			fontFamily: cssValue('--font-mono'),
			fontSize: terminalFontSize(appearance.data?.terminal_font_size),
			lineHeight: 1.4,
			scrollback: 10_000,
			theme: {
				background: cssValue('--color-terminal-bg'),
				foreground: cssValue('--color-terminal-fg'),
				cursor: cssValue('--color-cursor'),
				cursorAccent: cssValue('--color-terminal-bg'),
				selectionBackground: cssValue('--color-terminal-selection'),
				black: cssValue('--color-terminal-black'),
				red: cssValue('--color-terminal-red'),
				green: cssValue('--color-terminal-green'),
				yellow: cssValue('--color-terminal-yellow'),
				blue: cssValue('--color-terminal-blue'),
				magenta: cssValue('--color-terminal-magenta'),
				cyan: cssValue('--color-terminal-cyan'),
				white: cssValue('--color-terminal-white'),
				brightBlack: cssValue('--color-terminal-bright-black'),
				brightRed: cssValue('--color-terminal-bright-red'),
				brightGreen: cssValue('--color-terminal-bright-green'),
				brightYellow: cssValue('--color-terminal-bright-yellow'),
				brightBlue: cssValue('--color-terminal-bright-blue'),
				brightMagenta: cssValue('--color-terminal-bright-magenta'),
				brightCyan: cssValue('--color-terminal-bright-cyan'),
				brightWhite: cssValue('--color-terminal-bright-white'),
			},
		});
		const fit = new FitAddon();
		term.loadAddon(fit);
		term.loadAddon(new Unicode11Addon());
		term.unicode.activeVersion = '11';
		term.loadAddon(new WebLinksAddon((_event, uri) => openWebLink(uri)));
		term.open(host);
		terminalInstance = term;
		syncAppearance(appearance.data);
		renderer = installRenderer(term, (next) => {
			renderer = next;
		});
		fit.fit();

		connection = new TerminalConnection({
			session,
			url: () => {
				const input: TerminalUrlInput = {
					agentId,
					session,
					cols: term.cols,
					rows: term.rows,
					shell,
					app,
					container,
					containerUser,
				};
				return terminalWebSocketUrl(input);
			},
			hooks: {
				onOutput: (data) => term.write(data),
				onReady: () => {
					fit.fit();
					term.focus();
				},
				onExit: (code) => {
					status.exited(code);
					onExit?.(code);
				},
				onState: (next, latencyMs) => status.setState(next, latencyMs),
				onError: (message) => {
					error = message;
				},
			},
		});
		term.onData((data) => connection?.sendInput(data));
		term.onResize(({ cols, rows }) => connection?.resize(cols, rows));
		term.onSelectionChange(() => copy(term.getSelection()));
		term.parser.registerOscHandler(52, (data) => {
			const text = decodeOsc52(data);
			if (text) copy(text);
			return true;
		});
		term.attachCustomKeyEventHandler((event) => {
			const input = terminalKeyInput(event);
			if (input === null) return true;
			connection?.sendInput(input);
			return false;
		});

		const observer = new globalThis.ResizeObserver(() => {
			if (host && host.clientWidth > 0 && host.clientHeight > 0) fit.fit();
		});
		observer.observe(host);
		connection.start();
		return () => {
			terminalInstance = undefined;
			observer.disconnect();
			connection?.dispose();
			term.dispose();
		};
	});
</script>

<div
	class="font-code flex h-full min-h-0 flex-col bg-[var(--color-terminal-bg)] text-[var(--color-terminal-fg)]"
>
	<div
		class="border-line font-code flex min-h-9 flex-wrap items-center gap-x-3 gap-y-1 border-b px-3 py-1 text-xs"
	>
		<span role="status" aria-live="polite">{terminalStateLabel($status.state)}</span>
		{#if $status.latencyMs !== null}
			<span class="opacity-70">{$status.latencyMs} ms</span>
		{/if}
		{#if $status.state === 'exited'}
			<span>exit code {$status.exitCode ?? 'unknown'}</span>
		{/if}
		<span class="ml-auto opacity-50">{renderer}</span>
		{#if $status.state === 'disconnected'}
			<button
				type="button"
				class="border-line rounded border px-2 py-0.5 hover:opacity-80"
				onclick={() => {
					error = null;
					connection?.start();
				}}
			>
				Retry
			</button>
		{/if}
	</div>
	{#if error}
		<p class="border-line border-b px-3 py-2 text-xs text-[var(--color-terminal-red)]" role="alert">
			{error}
		</p>
	{/if}
	{#if clipboardWarning}
		<p class="border-line border-b px-3 py-1 text-xs opacity-70" role="status">
			Clipboard access is unavailable.
		</p>
	{/if}
	<div bind:this={host} class="min-h-0 flex-1 overflow-hidden p-2"></div>
</div>
