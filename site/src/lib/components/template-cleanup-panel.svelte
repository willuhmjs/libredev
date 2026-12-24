<!--
Bulk cleanup of unused template versions (`POST /templates/{id}/versions/
cleanup`). The sweep is server-enforced: the reply lists exactly the versions
this call archived, and the active version plus every version a live
workspace consumes through its newest build are never touched. The preview
count below is only an upper bound for the confirmation dialog; the dialog
says so, and the success projection is built from the server reply.

The confirm button is inert until the operator acknowledges the archive
(explicit confirmation), stays disabled while the sweep is in flight, and
errors stay inside the dialog so the operator can retry or cancel.
-->
<script lang="ts">
	import {
		cleanupConfirmLabel,
		cleanupModeLabel,
		cleanupPreviewCount,
		cleanupResultMessage,
		type CleanupMode,
	} from '$lib/template-cleanup';
	import type {
		CleanupTemplateVersionsResult,
		TemplateRecord,
		TemplateVersionRecord,
	} from '$lib/api/templates';
	import Button from '$lib/components/ui/button.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';

	interface Props {
		template: TemplateRecord;
		versions: TemplateVersionRecord[];
		/** Runs the sweep; injected so the page owns the API call. */
		runCleanup: (mode: CleanupMode) => Promise<CleanupTemplateVersionsResult>;
		/** Called after a sweep changed something (query invalidation). */
		onChanged?: () => void;
	}

	let { template, versions, runCleanup, onChanged = undefined }: Props = $props();

	let failedOnly = $state(false);
	let dialogOpen = $state(false);
	let acknowledged = $state(false);
	let pending = $state(false);
	let error = $state<string | null>(null);
	let result = $state<string | null>(null);

	const mode = $derived<CleanupMode>(failedOnly ? 'failed-only' : 'all-unused');
	const preview = $derived(cleanupPreviewCount(template, versions, mode));

	function openDialog() {
		acknowledged = false;
		error = null;
		dialogOpen = true;
	}

	function errorMessage(caught: unknown): string {
		return caught instanceof Error ? caught.message : String(caught);
	}

	async function confirmCleanup() {
		if (!acknowledged || pending) return;
		pending = true;
		error = null;
		try {
			const reply = await runCleanup(mode);
			result = cleanupResultMessage(reply, versions);
			dialogOpen = false;
			if (reply.archived_version_ids.length > 0) onChanged?.();
		} catch (caught) {
			// Surfaced inside the dialog; the sweep either committed fully
			// or not at all, so retrying is always safe.
			error = errorMessage(caught);
		} finally {
			pending = false;
		}
	}
</script>

<section
	class="border-line bg-surface mt-6 rounded-md border p-4"
	aria-labelledby="cleanup-heading"
>
	<h3 id="cleanup-heading" class="text-content text-sm font-semibold">Clean up unused versions</h3>
	<p class="text-content-muted mt-1 text-sm">
		Archives every version no live workspace uses through its newest build. The active version is
		never archived, and archiving is reversible per version from its detail page.
	</p>
	<label class="text-content-muted mt-3 flex items-center gap-2 text-sm" for="cleanup-failed-only">
		<input id="cleanup-failed-only" type="checkbox" bind:checked={failedOnly} />
		Restrict to failed imports
	</label>
	<p class="text-content-muted mt-2 text-sm">
		Preview: up to {preview}
		{preview === 1 ? 'version' : 'versions'} ({cleanupModeLabel(mode)}). The server decides the
		final set.
	</p>
	<div class="mt-3">
		<Button type="button" variant="outline" onclick={openDialog}>Clean up unused versions…</Button>
	</div>
	{#if result}
		<p class="text-content mt-3 text-sm" role="status">{result}</p>
	{/if}
</section>

<Dialog
	bind:open={dialogOpen}
	title="Clean up unused template versions"
	description="The server archives exactly the versions that qualify and nothing else."
>
	<p class="text-content-muted text-sm">
		Mode: {cleanupModeLabel(mode)} — previewed at up to {preview}
		{preview === 1 ? 'version' : 'versions'}. Versions still consumed by a live workspace's newest
		build stay untouched; the server archives exactly what qualifies and nothing else.
	</p>
	<label class="text-content mt-4 flex items-center gap-2 text-sm" for="cleanup-acknowledge">
		<input id="cleanup-acknowledge" type="checkbox" bind:checked={acknowledged} />
		I understand these versions will be archived (new workspaces could not select them; existing workspaces
		keep running).
	</label>
	{#if error}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{error}</p>
	{/if}
	{#snippet footer()}
		<Button type="button" variant="ghost" onclick={() => (dialogOpen = false)}>Cancel</Button>
		<Button
			type="button"
			variant="destructive"
			onclick={() => void confirmCleanup()}
			disabled={!acknowledged || pending}
		>
			{pending ? 'Cleaning up…' : cleanupConfirmLabel(mode, preview)}
		</Button>
	{/snippet}
</Dialog>
