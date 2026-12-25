<script module lang="ts">
	// Keep ids unique if this route is mounted more than once during navigation.
	let dialogSequence = 0;
</script>

<script lang="ts">
	import Button from '$lib/components/ui/button.svelte';
	import { tabFocusDecision } from './git-ssh-key-regeneration';

	interface Props {
		open: boolean;
		pending: boolean;
		error: string | null;
		publicKey?: string;
		returnFocus?: HTMLElement;
		onCancel: () => void;
		onEscape: () => void;
		onConfirm: () => void;
	}

	let {
		open,
		pending,
		error,
		publicKey,
		returnFocus,
		onCancel,
		onEscape,
		onConfirm
	}: Props = $props();

	let dialog = $state<HTMLDialogElement>();
	let cancelControl = $state<HTMLSpanElement>();
	const uid = ++dialogSequence;
	const titleId = `git-ssh-key-regeneration-title-${uid}`;
	const descriptionId = `git-ssh-key-regeneration-description-${uid}`;
	const errorId = `git-ssh-key-regeneration-error-${uid}`;
	let hasOpened = false;

	function focusReturn(): void {
		const trigger = returnFocus?.matches('button')
			? returnFocus
			: returnFocus?.querySelector<HTMLButtonElement>('button');
		trigger?.focus();
	}

	// A native modal dialog supplies the top layer and inert background. These
	// explicit focus operations also cover browsers with imperfect dialog focus
	// restoration and make the trigger hand-off deterministic.
	$effect(() => {
		if (!dialog) return;
		if (open) {
			if (!dialog.open) dialog.showModal();
			hasOpened = true;
			if (pending) dialog.focus();
			else cancelControl?.querySelector<HTMLButtonElement>('button')?.focus();
		} else if (dialog.open) {
			dialog.close();
			if (hasOpened) {
				focusReturn();
				hasOpened = false;
			}
		}
	});

	function requestCancel(): void {
		if (!open || pending) return;
		onCancel();
	}

	function requestEscape(): void {
		if (!open || pending) return;
		onEscape();
	}

	function focusableControls(): HTMLElement[] {
		if (!dialog) return [];
		return Array.from(
			dialog.querySelectorAll<HTMLElement>(
				'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
			)
		).filter((element) => element.tabIndex >= 0);
	}

	function handleKeydown(event: KeyboardEvent): void {
		if (event.key === 'Escape') {
			event.preventDefault();
			requestEscape();
			return;
		}
		if (event.key !== 'Tab' || !dialog) return;

		const active = document.activeElement;
		const decision = tabFocusDecision(
			focusableControls(),
			active,
			dialog.contains(active),
			active === dialog,
			event.shiftKey
		);
		if (!decision.preventDefault) return;

		event.preventDefault();
		if (decision.target) decision.target.focus();
		else dialog.focus();
	}

	function handleNativeCancel(event: Event): void {
		// Route Escape through the same guarded state transition as the keydown
		// handler instead of allowing the browser to close the dialog directly.
		event.preventDefault();
		requestEscape();
	}
</script>

<dialog
	bind:this={dialog}
	class="border-line bg-surface m-auto w-full max-w-lg rounded-lg border p-0 backdrop:bg-black/40"
	role="dialog"
	aria-labelledby={titleId}
	aria-describedby={error ? `${descriptionId} ${errorId}` : descriptionId}
	aria-modal="true"
	aria-busy={pending}
	tabindex="-1"
	onkeydown={handleKeydown}
	oncancel={handleNativeCancel}
>
	<div class="p-6">
		<h2 id={titleId} class="text-base font-semibold">Regenerate Git SSH key?</h2>
		<p id={descriptionId} class="text-content-muted mt-2 text-sm">
			Regeneration invalidates the current key used by existing workspace agents. Git providers must be
			updated with the new public key. Affected workspaces may need to be rebuilt.
		</p>

		{#if publicKey}
			<div class="mt-4">
				<h3 class="text-content text-sm font-semibold">Current public key</h3>
				<pre
					class="border-line bg-canvas text-content mt-2 max-w-full overflow-x-auto rounded-md border p-3 text-xs break-all whitespace-pre-wrap"
					aria-label="Current Git SSH public key">{publicKey}</pre>
				<p class="text-content-muted mt-2 text-xs">
					Only public-key information is shown. The private key is never displayed.
				</p>
			</div>
		{:else}
			<p class="text-content-muted mt-4 text-sm">No current public key is available to display.</p>
		{/if}

		<p
			class="text-content-muted mt-4 text-sm"
			role="status"
			aria-live="polite"
			aria-atomic="true"
		>
			{pending ? 'Regenerating Git SSH key… Keep this dialog open while the request completes.' : ''}
		</p>
		{#if error}
			<p
				id={errorId}
				class="mt-3 text-sm text-[var(--ld-danger)]"
				role="alert"
				aria-live="assertive"
			>
				{error}
			</p>
		{/if}

		<div class="mt-6 flex justify-end gap-2">
			<span bind:this={cancelControl} class="contents">
				<Button type="button" variant="outline" disabled={pending} onclick={requestCancel}>
					Cancel
				</Button>
			</span>
			<Button
				type="button"
				variant="destructive"
				loading={pending}
				disabled={pending}
				onclick={onConfirm}
			>
				{pending ? 'Regenerating…' : 'Regenerate key'}
			</Button>
		</div>
	</div>
</dialog>
