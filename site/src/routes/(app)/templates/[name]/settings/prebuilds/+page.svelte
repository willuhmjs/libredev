<script lang="ts">
	import { page } from '$app/stores';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import {
		deletePrebuildPoolMutationOptions,
		invalidateActiveVersionPresetsMutationOptions,
		invalidateTemplatePresetMutationOptions,
		prebuildKeys,
		prebuildPoolStatusesQueryOptions,
		prebuildPoolsQueryOptions,
		putPrebuildPoolMutationOptions,
		reconciliationQueryOptions,
		setReconciliationPausedMutationOptions,
	} from '$lib/api/queries/prebuilds';
	import {
		PREBUILD_POOL_HEALTH_LABELS,
		prebuildPoolHealth,
		type BulkPresetInvalidation,
		type UpsertPrebuildPool,
	} from '$lib/api/prebuilds';
	import type { User } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import { isControlPlaneUnavailable } from '$lib/status';
	import { prebuildScheduleTimezoneStatus } from '$lib/prebuild-schedule';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	// Every pool mutation resolves the template id from the STRICT
	// organization-scoped row at call time, so a same-named template in
	// another organization can never receive a pool write.
	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const template = reactiveQuery(() => identity.byName());
	const templateId = $derived(template.data?.id);
	const templateUnavailable = $derived(Boolean(template.error) && !template.data);

	const pools = reactiveQuery(() => prebuildPoolsQueryOptions(templateId));
	const statuses = reactiveQuery(() => prebuildPoolStatusesQueryOptions(templateId));
	const poolItems = $derived(pools.data ?? []);
	const statusByPool = $derived(new Map((statuses.data ?? []).map((s) => [s.pool_id, s])));

	const queryClient = useQueryClient();
	// The template query has not resolved when this page initializes, so each
	// mutation reads the latest derived id when it runs.
	const save = createMutation(() => putPrebuildPoolMutationOptions(() => templateId));
	const remove = createMutation(() => deletePrebuildPoolMutationOptions(() => templateId));
	const invalidate = createMutation(() =>
		invalidateTemplatePresetMutationOptions(() => templateId)
	);
	// Bulk invalidation of the active version's presets: one server-side
	// transactionally locked stamp sweep; the level-triggered reconciler does
	// the draining, so this page never loops.
	const invalidateAll = createMutation(() =>
		invalidateActiveVersionPresetsMutationOptions(() => templateId)
	);

	// Deployment-wide pause state. Gated on deployment-read RBAC: pool admins
	// who are not deployment admins answer 403, and the control is simply
	// hidden from them (the query error is a normal outcome, not an alert).
	const reconciliation = reactiveQuery(() => reconciliationQueryOptions());
	const pause = createMutation(() => setReconciliationPausedMutationOptions());
	const reconciliationPaused = $derived(Boolean(reconciliation.data?.reconciliation_paused));

	let invalidateError = $state<string | null>(null);
	let bulkInvalidateError = $state<string | null>(null);
	let bulkInvalidateResult = $state<BulkPresetInvalidation | null>(null);
	let confirmingBulkInvalidate = $state(false);

	const hasActiveVersion = $derived(Boolean(template.data?.active_version_id));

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
		if (!request || save.isPending) return;
		try {
			await save.mutateAsync(request);
			await queryClient.invalidateQueries({ queryKey: prebuildKeys.all });
			editingPresetId = null;
		} catch (error) {
			formError = error instanceof ApiError ? error.message : 'Could not save the pool.';
		}
	}

	async function destroy(poolId: string) {
		if (remove.isPending) return;
		try {
			await remove.mutateAsync(poolId);
			await queryClient.invalidateQueries({ queryKey: prebuildKeys.all });
		} catch {
			// The pools query keeps rendering the row; a failed delete needs no
			// fabricated state, the next refresh shows the truth.
		}
	}

	/** Stamp the preset's durable invalidation; the next sweep drains the
	 *  affected warm members and refills fresh. Claimed workspaces are safe. */
	async function invalidatePreset(presetId: string) {
		if (invalidate.isPending) return;
		invalidateError = null;
		try {
			await invalidate.mutateAsync(presetId);
			await queryClient.invalidateQueries({ queryKey: prebuildKeys.all });
		} catch (error) {
			invalidateError =
				error instanceof ApiError
					? error.message
					: 'Could not invalidate the preset; nothing was drained.';
		}
	}

	/** Stamp every preset of the active version in one server-side sweep
	 *  (locked template + version-bound statement). One call is the whole
	 *  operation: the level-triggered reconciler drains pre-stamp members
	 *  across all pools and refills, and a re-run is idempotent. The success
	 *  projection reports exactly what the transaction stamped. */
	async function runInvalidateAll() {
		if (invalidateAll.isPending) return;
		bulkInvalidateError = null;
		bulkInvalidateResult = null;
		try {
			bulkInvalidateResult = await invalidateAll.mutateAsync();
			await queryClient.invalidateQueries({ queryKey: prebuildKeys.all });
			confirmingBulkInvalidate = false;
		} catch (error) {
			// A failed sweep stamped and drained nothing (the transaction
			// rolled back atomically); keep the answer honest.
			bulkInvalidateError =
				error instanceof ApiError
					? error.message
					: 'Could not invalidate the active version’s presets; nothing was stamped.';
		}
	}

	async function toggleReconciliation() {
		if (pause.isPending) return;
		try {
			await pause.mutateAsync(!reconciliationPaused);
			await queryClient.invalidateQueries({ queryKey: prebuildKeys.reconciliation });
		} catch {
			// The reconciliation query re-reads the durable flag; the button
			// label follows the truth on the next fetch.
		}
	}

	const listUnavailable = $derived(
		isControlPlaneUnavailable(pools.error, true) || isControlPlaneUnavailable(template.error, true)
	);
	const refreshError = $derived(pools.error ?? statuses.error);
	const refreshErrorMessage = $derived(
		pools.isError || statuses.isError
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
{#if identity.resolving}
	<p class="text-content-muted mt-4 text-sm" role="status">Loading template…</p>
{:else if identity.missing}
	<div class="mt-4">
		<EmptyState
			title="No organization selected"
			description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
		/>
	</div>
{:else if templateUnavailable}
	<div class="mt-4">
		<EmptyState
			title="Template unavailable"
			description={template.error?.message ?? 'Could not load this template.'}
		/>
	</div>
{/if}
{#if reconciliation.data}
	<div class="border-line mt-4 flex items-center justify-between gap-4 rounded-md border px-4 py-3">
		<div>
			<p class="text-content text-sm font-medium">Warm-fleet reconciliation</p>
			<p class="text-content-muted mt-0.5 text-xs">
				{reconciliationPaused
					? 'Paused deployment-wide: the sweep neither builds, drains, nor retires members. Claims and pool edits keep working.'
					: 'Running: the sweep converges every pool on its desired members.'}
			</p>
		</div>
		<Button
			variant={reconciliationPaused ? 'default' : 'outline'}
			size="sm"
			loading={pause.isPending}
			onclick={() => void toggleReconciliation()}
		>
			{reconciliationPaused ? 'Resume reconciliation' : 'Pause reconciliation'}
		</Button>
	</div>
{/if}
{#if refreshErrorMessage}
	<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
		Refresh failed: {refreshErrorMessage}
	</p>
{/if}

<div class="mt-5">
	<QueryState
		pending={identity.resolving || template.isPending || (pools.isPending && !pools.data)}
		error={templateUnavailable ? undefined : pools.error}
		hasData={Boolean(pools.data)}
		empty={poolItems.length === 0 && !identity.missing && !templateUnavailable}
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
					{@const timezone = prebuildScheduleTimezoneStatus(pool.schedule_timezone, status?.status)}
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
								<span class="text-content-faint mt-0.5 block text-xs">{timezone.message}</span>
							{:else}
								Always
								{#if timezone.degraded}
									<span class="text-content-faint mt-0.5 block text-xs">{timezone.message}</span>
								{/if}
							{/if}
							{#if status && !status.in_window && !timezone.degraded}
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
									title="Drain this preset's warm members on the next sweep and rebuild them fresh; claimed workspaces are never touched."
									disabled={invalidate.isPending}
									onclick={() => void invalidatePreset(pool.preset_id)}
								>
									Invalidate
								</Button>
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
									disabled={remove.isPending}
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
{#if invalidateError}
	<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{invalidateError}</p>
{/if}

<div class="border-line mt-4 flex flex-wrap items-center justify-between gap-4 rounded-md border px-4 py-3">
	<div class="min-w-0">
		<p class="text-content text-sm font-medium">Invalidate all active presets</p>
		<p class="text-content-muted mt-0.5 text-xs">
			Stamps every preset of the template’s active version in one atomic sweep. The next
			reconciliation pass drains each pool’s members built before the stamp and rebuilds
			them fresh; claimed workspaces are never touched, and repeating the stamp is safe.
		</p>
		{#if bulkInvalidateResult}
			{#if bulkInvalidateResult.preset_ids.length > 0}
				<p class="mt-1 text-xs text-[var(--ld-success)]" role="status">
					Stamped {bulkInvalidateResult.preset_ids.length}
					{bulkInvalidateResult.preset_ids.length === 1 ? 'preset' : 'presets'} at
					{new Date(bulkInvalidateResult.invalidated_at).toLocaleString()}. The next sweep
					drains their pre-stamp members and refills fresh.
				</p>
			{:else}
				<p class="text-content-muted mt-1 text-xs" role="status">
					The active version carries no presets — the sweep succeeded and stamped nothing.
				</p>
			{/if}
		{/if}
		{#if bulkInvalidateError}
			<p class="mt-1 text-xs text-[var(--ld-danger)]" role="alert">{bulkInvalidateError}</p>
		{/if}
	</div>
	{#if confirmingBulkInvalidate}
		<div
			class="flex items-center gap-2"
			role="group"
			aria-label="Confirm invalidating every active-version preset"
		>
			<span class="text-content-muted text-xs">
				{invalidateAll.isPending
					? 'Stamping every active-version preset…'
					: 'Drain every pool of the active version on the next sweep?'}
			</span>
			<Button
				variant="destructive"
				size="sm"
				loading={invalidateAll.isPending}
				disabled={invalidateAll.isPending}
				onclick={() => void runInvalidateAll()}
			>
				Confirm invalidation
			</Button>
			<Button
				variant="ghost"
				size="sm"
				disabled={invalidateAll.isPending}
				onclick={() => (confirmingBulkInvalidate = false)}
			>
				Cancel
			</Button>
		</div>
	{:else}
		<Button
			variant="outline"
			size="sm"
			disabled={!hasActiveVersion || invalidateAll.isPending}
			title={hasActiveVersion
				? 'Stamp every preset of the active version; warm members drain and rebuild on the next sweep.'
				: 'The template has no active version to invalidate.'}
			onclick={() => {
				bulkInvalidateResult = null;
				bulkInvalidateError = null;
				confirmingBulkInvalidate = true;
			}}
		>
			Invalidate all active presets
		</Button>
	{/if}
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
					<label class="text-content-muted block text-sm" for="prebuild-cron">
						Schedule (optional)
					</label>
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
					<label class="text-content-muted block text-sm" for="prebuild-tz">
						Timezone (IANA, optional)
					</label>
					<div class="mt-1">
						<Input id="prebuild-tz" placeholder="UTC" bind:value={scheduleTimezone} />
					</div>
					<p class="text-content-faint mt-1 text-xs">
						Cron fields use this zone (UTC when blank). DST gaps are skipped; ambiguous times use
						the first occurrence.
					</p>
				</div>
			</div>
			{#if formError}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
			{/if}
			<div class="flex items-center gap-2">
				<Button type="submit" loading={save.isPending} disabled={!templateId}>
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
