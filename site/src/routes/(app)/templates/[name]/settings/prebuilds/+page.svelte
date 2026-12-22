<script lang="ts">
	import { page } from '$app/stores';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import {
		deletePrebuildPoolMutationOptions,
		prebuildKeys,
		prebuildPoolStatusesQueryOptions,
		prebuildPoolsQueryOptions,
		putPrebuildPoolMutationOptions,
	} from '$lib/api/queries/prebuilds';
	import { templateByNameQueryOptions } from '$lib/api/queries/templates';
	import {
		PREBUILD_POOL_HEALTH_LABELS,
		prebuildPoolHealth,
		type UpsertPrebuildPool,
	} from '$lib/api/prebuilds';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { isControlPlaneUnavailable } from '$lib/status';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const name = $derived($page.params.name ?? '');
	const template = reactiveQuery(() => templateByNameQueryOptions(name));
	const templateId = $derived($template.data?.id);

	const pools = reactiveQuery(() => prebuildPoolsQueryOptions(templateId));
	const statuses = reactiveQuery(() => prebuildPoolStatusesQueryOptions(templateId));
	const poolItems = $derived($pools.data ?? []);
	const statusByPool = $derived(new Map(($statuses.data ?? []).map((s) => [s.pool_id, s])));

	const queryClient = useQueryClient();
	// Getter options: svelte-query freezes the options object at
	// createMutation time, and the template query has not resolved when this
	// page initializes, so the mutation reads the derived id when it runs.
	const save = createMutation(putPrebuildPoolMutationOptions(() => templateId));
	const remove = createMutation(deletePrebuildPoolMutationOptions(() => templateId));

	const hasActiveVersion = $derived(Boolean($template.data?.active_version_id));

	let presetId = $state('');
	let minReady = $state('0');
	let maxReady = $state('0');
	let scheduleCron = $state('');
	let scheduleTimezone = $state('');
	let formError = $state<string | null>(null);
	let editingPresetId = $state<string | null>(null);

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';

	function startEdit(
		preset_id: string,
		min_ready: number,
		max_ready: number,
		cron?: string | null,
		timezone?: string | null
	) {
		editingPresetId = preset_id;
		presetId = preset_id;
		minReady = String(min_ready);
		maxReady = String(max_ready);
		scheduleCron = cron ?? '';
		scheduleTimezone = timezone ?? '';
		formError = null;
	}

	/** Mirror the delivered validation so the form fails before the round trip. */
	function validate(): UpsertPrebuildPool | null {
		if (!presetId.trim()) {
			formError = "A preset id from the template's active version is required.";
			return null;
		}
		const min = Number(minReady);
		const max = Number(maxReady);
		if (!Number.isInteger(min) || min < 0) {
			formError = 'Desired members must be a whole number of at least 0.';
			return null;
		}
		if (!Number.isInteger(max) || max < min) {
			formError = 'The ceiling must be a whole number at least as large as the desired count.';
			return null;
		}
		const cron = scheduleCron.trim();
		if (cron && cron.split(/\s+/).length !== 5) {
			formError = 'The schedule must be a five-field cron expression, or empty for always.';
			return null;
		}
		formError = null;
		return {
			preset_id: presetId.trim(),
			min_ready: min,
			max_ready: max,
			...(cron ? { schedule_cron: cron } : {}),
			...(scheduleTimezone.trim() ? { schedule_timezone: scheduleTimezone.trim() } : {}),
		};
	}

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		const request = validate();
		if (!request || $save.isPending) return;
		try {
			await $save.mutateAsync(request);
			await queryClient.invalidateQueries({ queryKey: prebuildKeys.all });
			editingPresetId = null;
		} catch (error) {
			formError = error instanceof ApiError ? error.message : 'Could not save the pool.';
		}
	}

	async function destroy(poolId: string) {
		if ($remove.isPending) return;
		try {
			await $remove.mutateAsync(poolId);
			await queryClient.invalidateQueries({ queryKey: prebuildKeys.all });
		} catch {
			// The pools query keeps rendering the row; a failed delete needs no
			// fabricated state, the next refresh shows the truth.
		}
	}

	const listUnavailable = $derived(
		isControlPlaneUnavailable($pools.error, true) ||
			isControlPlaneUnavailable($template.error, true)
	);
	const refreshError = $derived($pools.error ?? $statuses.error);
	const refreshErrorMessage = $derived(
		$pools.isError || $statuses.isError
			? refreshError instanceof Error
				? refreshError.message
				: 'Could not refresh the pools.'
			: null
	);
</script>

<h2 class="text-content text-base font-semibold">Prebuild pools</h2>
<p class="text-content-muted mt-1 text-sm">
	Keep warm workspaces ready so matching workspaces start instantly. Each pool covers one preset of
	the template's active version; setting desired members to 0 turns the pool off.
</p>
{#if refreshErrorMessage}
	<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
		Refresh failed: {refreshErrorMessage}
	</p>
{/if}

<div class="mt-5">
	<QueryState
		pending={$pools.isPending && !$pools.data}
		error={$pools.error}
		hasData={Boolean($pools.data)}
		empty={poolItems.length === 0}
		loadingText="Loading prebuild pools…"
		errorTitle={listUnavailable ? 'Control plane not yet available' : 'Pools unavailable'}
		emptyTitle="No prebuild pools"
		emptyDescription="Add a pool below to keep warm members ready for a preset of the active version."
	>
		<Table>
			<caption class="sr-only">Prebuild pools for this template</caption>
			<thead>
				<tr>
					<th class={thClass}>Preset</th>
					<th class={thClass}>Desired</th>
					<th class={thClass}>Ready / building / claimed</th>
					<th class={thClass}>Schedule</th>
					<th class={thClass}>Health</th>
					<th class={thClass}>Actions</th>
				</tr>
			</thead>
			<tbody>
				{#each poolItems as pool (pool.id)}
					{@const status = statusByPool.get(pool.id)}
					<tr>
						<td class={`${tdClass} font-medium`}>
							{status?.preset_name || pool.preset_id}
							{#if status}
								<p class="font-code text-content-faint mt-0.5 text-xs">{pool.preset_id}</p>
							{/if}
						</td>
						<td class={tdClass}>
							{pool.min_ready}
							<span class="text-content-faint text-xs">/ {pool.max_ready} ceiling</span>
						</td>
						<td class={tdClass}>
							{status
								? `${status.ready_count} / ${status.building_count} / ${status.claimed_count}`
								: 'Not reported'}
						</td>
						<td class={tdClass}>
							{#if pool.schedule_cron}
								<span class="font-code text-xs">{pool.schedule_cron}</span>
								{#if pool.schedule_timezone}
									<span class="text-content-faint text-xs">({pool.schedule_timezone})</span>
								{/if}
							{:else}
								Always
							{/if}
							{#if status && !status.in_window}
								<span class="text-content-faint ml-1 text-xs">outside window</span>
							{/if}
						</td>
						<td class={tdClass}>
							{#if status}
								{@const health = prebuildPoolHealth(status.status)}
								<span>{PREBUILD_POOL_HEALTH_LABELS[health]}</span>
								{#if status.failure_count > 0}
									<span class="text-content-faint ml-1 text-xs">
										{status.failure_count}/{status.hard_failure_limit} failures
									</span>
								{/if}
							{:else}
								<span class="text-content-faint">No status yet</span>
							{/if}
						</td>
						<td class={tdClass}>
							<div class="flex gap-2">
								<Button
									variant="outline"
									size="sm"
									disabled={!hasActiveVersion}
									onclick={() =>
										startEdit(
											pool.preset_id,
											pool.min_ready,
											pool.max_ready,
											pool.schedule_cron,
											pool.schedule_timezone
										)}
								>
									Edit
								</Button>
								<Button
									variant="destructive"
									size="sm"
									disabled={$remove.isPending}
									onclick={() => void destroy(pool.id)}
								>
									Delete
								</Button>
							</div>
						</td>
					</tr>
				{/each}
			</tbody>
		</Table>
	</QueryState>
</div>

<Card class="mt-6 p-5">
	<h3 class="text-content text-sm font-semibold">
		{editingPresetId ? 'Edit pool' : 'Add pool'}
	</h3>
	{#if !hasActiveVersion}
		<EmptyState
			title="No active version"
			description="Prebuild pools attach to the template's active version. Activate a version first; nothing has been changed."
		/>
	{:else}
		<p class="text-content-muted mt-1 text-sm">
			The preset id comes from the template's active version. Saving an existing preset's pool
			updates it (upsert per preset) and re-arms a pool the reconciler paused on repeated build
			failures. Deleting a pool retires its warm members; already-claimed workspaces are never
			touched.
		</p>
		<form class="mt-4 space-y-4" onsubmit={submit}>
			<div>
				<label class="text-content-muted block text-sm" for="prebuild-preset">Preset id</label>
				<div class="mt-1">
					<Input
						id="prebuild-preset"
						class="font-code"
						placeholder="uuid of a preset on the active version"
						bind:value={presetId}
						readonly={Boolean(editingPresetId)}
					/>
				</div>
			</div>
			<div class="grid gap-4 sm:grid-cols-2">
				<div>
					<label class="text-content-muted block text-sm" for="prebuild-min">Desired members</label>
					<div class="mt-1">
						<Input id="prebuild-min" type="number" min="0" step="1" bind:value={minReady} />
					</div>
				</div>
				<div>
					<label class="text-content-muted block text-sm" for="prebuild-max">Ceiling</label>
					<div class="mt-1">
						<Input id="prebuild-max" type="number" min="0" step="1" bind:value={maxReady} />
					</div>
				</div>
			</div>
			<div class="grid gap-4 sm:grid-cols-2">
				<div>
					<label class="text-content-muted block text-sm" for="prebuild-cron"
						>Schedule (optional)</label
					>
					<div class="mt-1">
						<Input
							id="prebuild-cron"
							class="font-code"
							placeholder="0 9 * * 1-5 (five-field cron)"
							bind:value={scheduleCron}
						/>
					</div>
				</div>
				<div>
					<label class="text-content-muted block text-sm" for="prebuild-tz"
						>Timezone (optional)</label
					>
					<div class="mt-1">
						<Input id="prebuild-tz" placeholder="UTC" bind:value={scheduleTimezone} />
					</div>
				</div>
			</div>
			{#if formError}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
			{/if}
			<div class="flex items-center gap-2">
				<Button type="submit" loading={$save.isPending} disabled={!templateId}>
					{editingPresetId ? 'Save pool' : 'Create pool'}
				</Button>
				{#if editingPresetId}
					<Button
						variant="ghost"
						onclick={() => {
							editingPresetId = null;
							presetId = '';
							minReady = '0';
							maxReady = '0';
							scheduleCron = '';
							scheduleTimezone = '';
							formError = null;
						}}
					>
						Cancel
					</Button>
				{/if}
			</div>
		</form>
	{/if}
</Card>
