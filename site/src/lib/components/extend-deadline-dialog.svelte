<script lang="ts">
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import { extendWorkspaceMutationOptions, workspaceKeys } from '$lib/api/queries/workspaces';
	import Button from '$lib/components/ui/button.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import {
		DURATION_UNITS,
		EXTEND_PRESETS,
		describeDeadline,
		durationToMs,
		formatInstant,
		previewNewDeadline,
		validateExtension,
		type DurationUnit,
	} from '$lib/deadline';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	interface Props {
		workspaceId: string;
		/** Current autostop deadline from the latest build (raw wire value). */
		deadline?: string | null;
		/** Template max deadline from the latest build, when it carries one. */
		maxDeadline?: string | null;
	}

	let { workspaceId, deadline = null, maxDeadline = null }: Props = $props();

	let open = $state(false);
	let raw = $state('4');
	let unit = $state<DurationUnit>('hours');

	const DAY_MS = 24 * 60 * 60 * 1000;
	const queryClient = useQueryClient();
	const extend = createMutation(() => extendWorkspaceMutationOptions(workspaceId));

	const durationMs = $derived(durationToMs(Number(raw), unit));
	const newDeadline = $derived(previewNewDeadline(deadline, durationMs));
	const validationError = $derived(
		open
			? validateExtension({
					durationMs,
					currentDeadlineMs: deadline ? Date.parse(deadline) : null,
					maxDeadlineMs: maxDeadline ? Date.parse(maxDeadline) : null,
					// Re-read on each submit: the dialog is short-lived, and a
					// stale `now` only softens the pre-check; the server rules.
					nowMs: Date.now(),
				})
			: null
	);
	// Server rejections (400 validation, 409 "must be running", locked
	// autostop, …) render next to the form so the dialog stays open.
	const serverError = $derived(
		extend.isError
			? extend.error instanceof ApiError
				? extend.error.message
				: (extend.error?.message ?? 'The extension request failed.')
			: null
	);
	const explanation = $derived(describeDeadline(deadline, maxDeadline));

	function applyPreset(ms: number) {
		// Presets round-trip through the value+unit form so the preview,
		// validation, and submit path all read the same state.
		if (ms % DAY_MS === 0) {
			raw = String(ms / DAY_MS);
			unit = 'days';
		} else {
			raw = String(ms / (60 * 60 * 1000));
			unit = 'hours';
		}
	}

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		if (validationError || extend.isPending || durationMs === null) return;
		try {
			await extend.mutateAsync(durationMs);
			extend.reset();
			open = false;
			raw = '4';
			unit = 'hours';
			await queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
		} catch {
			// The error surfaces through `extend.isError` (serverError above).
		}
	}
</script>

<div class="flex items-center gap-2">
	<span class="text-content-muted">
		Stops at
		{#if deadline}
			<time datetime={deadline}>{formatInstant(deadline)}</time>
			{#if maxDeadline}
				<span class="text-content-faint">(max {formatInstant(maxDeadline)})</span>
			{/if}
		{:else}
			manually (no TTL)
		{/if}
	</span>
	<Button
		size="sm"
		variant="outline"
		disabled={extend.isPending}
		title={deadline
			? undefined
			: 'Open the deadline details; enable an auto-stop TTL before extending'}
		onclick={() => {
			extend.reset();
			open = true;
		}}
	>
		Extend
	</Button>
</div>

<Dialog bind:open title="Extend autostop deadline">
	<form class="flex flex-col gap-3" onsubmit={submit} novalidate>
		<p>{explanation}</p>

		<div class="flex flex-wrap gap-2" role="group" aria-label="Quick durations">
			{#each EXTEND_PRESETS as preset (preset.label)}
				<Button
					size="sm"
					variant={durationMs === preset.ms ? 'default' : 'outline'}
					onclick={() => applyPreset(preset.ms)}
				>
					{preset.label}
				</Button>
			{/each}
		</div>

		<div class="flex items-end gap-2">
			<label class="flex flex-1 flex-col gap-1.5">
				<span class="text-content-muted">Extension duration</span>
				<Input
					type="number"
					name="extend-duration"
					min="1"
					step="1"
					inputmode="numeric"
					bind:value={raw}
					required
					aria-invalid={Boolean(validationError)}
					aria-describedby={validationError ? 'extend-duration-error' : undefined}
				/>
			</label>
			<label class="flex flex-col gap-1.5">
				<span class="text-content-muted">Unit</span>
				<select
					name="extend-unit"
					class="border-line bg-surface text-content rounded-md border px-2 py-1.5 text-sm"
					bind:value={unit}
				>
					{#each DURATION_UNITS as option (option)}
						<option value={option}>{option}</option>
					{/each}
				</select>
			</label>
		</div>

		{#if newDeadline && !validationError}
			<p class="text-content-muted text-sm">
				New stop time: <time datetime={newDeadline}>{formatInstant(newDeadline)}</time>
			</p>
		{/if}
		{#if validationError}
			<p id="extend-duration-error" class="text-sm text-[var(--ld-danger)]" role="alert">
				{validationError}
			</p>
		{/if}
		{#if serverError}
			<p id="extend-server-error" class="text-sm text-[var(--ld-danger)]" role="alert">
				{serverError}
			</p>
		{/if}

		<div class="mt-2 flex justify-end gap-2">
			<Button variant="ghost" size="sm" onclick={() => (open = false)}>Cancel</Button>
			<Button
				type="submit"
				size="sm"
				loading={extend.isPending}
				disabled={Boolean(validationError) || !deadline}
			>
				{extend.isPending ? 'Extending…' : 'Extend deadline'}
			</Button>
		</div>
	</form>
</Dialog>
