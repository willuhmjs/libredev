<script lang="ts">
	import { page } from '$app/stores';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import {
		invalidateWorkspaceQueries,
		updateWorkspaceSchedulingMutationOptions,
		workspaceByNameQueryOptions,
		workspaceSchedulingQueryOptions,
	} from '$lib/api/queries/workspaces';
	import type {
		UpdateWorkspaceSchedulingRequest,
		WorkspaceSchedulingView,
	} from '$lib/api/workspaces';
	import type { AutomaticUpdates, User } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import { buildScheduleUpdate } from '$lib/schedule';
	import { formatDurationMs } from '$lib/status';
	import { parseWorkspaceSegment } from '$lib/urls';
	import {
		buildAutomaticUpdatesUpdate,
		canUpdateAutomaticUpdates,
		canUpdateWorkspace,
		workspaceSettingsErrorMessage,
	} from '$lib/workspace-settings';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const me: User | null | undefined = $derived($page.data.me);
	const owner = $derived(resolveOwner($page.params.owner, me));
	const workspaceName = $derived(parseWorkspaceSegment($page.params.workspace ?? '').name);
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, workspaceName));
	const workspaceId = $derived(workspace.data?.id);
	const scheduling = reactiveQuery(() => workspaceSchedulingQueryOptions(workspaceId));
	const queryClient = useQueryClient();
	const save = createMutation(() => updateWorkspaceSchedulingMutationOptions(workspaceId));

	let loadedId = $state<string | null>(null);
	let autostartEnabled = $state(false);
	let autostartCron = $state('');
	let autostopEnabled = $state(false);
	let ttlHours = $state('');
	let automaticUpdates = $state<AutomaticUpdates>('never');
	let initialCron = $state<string | null>(null);
	let initialEffectiveTtl = $state(0);
	let formError = $state<string | null>(null);
	let successMessage = $state<string | null>(null);

	const canUpdateSchedule = $derived(
		Boolean(scheduling.data?.can_update && canUpdateWorkspace(workspace.data?.can_update))
	);
	const canEdit = $derived(canUpdateSchedule && !save.isPending);
	const updatesLocked = $derived(
		Boolean(scheduling.data?.lock_updates || workspace.data?.lock_updates)
	);
	const updatePolicyAllowed = $derived(
		canUpdateAutomaticUpdates({
			canUpdate: canUpdateSchedule,
			lockUpdates: updatesLocked,
		})
	);
	const autostartPolicyAllowed = $derived(
		Boolean(scheduling.data?.allow_user_autostart && !scheduling.data?.lock_autostart)
	);
	const autostopPolicyAllowed = $derived(
		Boolean(scheduling.data?.allow_user_autostop && !scheduling.data?.lock_autostop)
	);
	const refreshError = $derived(workspace.error ?? scheduling.error);

	function applySchedule(id: string, schedule: WorkspaceSchedulingView) {
		loadedId = id;
		autostartEnabled = Boolean(schedule.autostart_schedule);
		autostartCron = schedule.autostart_schedule ?? '';
		autostopEnabled = schedule.effective_ttl_ms > 0;
		ttlHours = schedule.effective_ttl_ms > 0 ? String(schedule.effective_ttl_ms / 3_600_000) : '';
		automaticUpdates = schedule.automatic_updates;
		initialCron = schedule.autostart_schedule;
		initialEffectiveTtl = schedule.effective_ttl_ms;
		formError = null;
		successMessage = null;
	}

	// Query data arrives after the first render. Initialize once per workspace,
	// rather than overwriting dirty form state on every background refetch.
	$effect(() => {
		const id = workspaceId;
		const schedule = scheduling.data;
		if (id && schedule && loadedId !== id) applySchedule(id, schedule);
	});

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		const id = workspaceId;
		const schedule = scheduling.data;
		if (!id || !schedule || !canUpdateSchedule || save.isPending) return;
		formError = null;
		successMessage = null;
		try {
			const request: UpdateWorkspaceSchedulingRequest = {
				...buildScheduleUpdate(
					{
						autostartEnabled,
						autostartCron,
						autostopEnabled,
						ttlHours,
					},
					initialCron,
					initialEffectiveTtl,
					{ autostart: autostartPolicyAllowed, autostop: autostopPolicyAllowed }
				),
				...buildAutomaticUpdatesUpdate(schedule.automatic_updates, automaticUpdates, {
					canUpdate: canUpdateSchedule,
					lockUpdates: updatesLocked,
				}),
			};
			if (Object.keys(request).length === 0) {
				formError = 'There are no schedule or update-policy changes to save.';
				return;
			}
			const ttlChanged = request.ttl_ms !== undefined;
			const scheduleChanged =
				request.autostart_schedule !== undefined || request.ttl_ms !== undefined;
			const updatePolicyChanged = request.automatic_updates !== undefined;
			const saved = await save.mutateAsync(request);
			applySchedule(id, saved);
			await invalidateWorkspaceQueries(queryClient);
			successMessage = scheduleChanged
				? updatePolicyChanged
					? 'Schedule and automatic-update policy saved.'
					: 'Schedule saved.'
				: 'Automatic-update policy saved.';
			if (
				ttlChanged &&
				(request.ttl_ms ?? initialEffectiveTtl) > 0 &&
				workspace.data?.status === 'running'
			) {
				successMessage +=
					' The new TTL applies to the next start; the current build deadline was not changed.';
			}
		} catch (error) {
			formError = workspaceSettingsErrorMessage(error, 'Could not save the workspace schedule.');
		}
	}
</script>

<h2 class="text-content text-base font-semibold">Schedule</h2>
<p class="text-content-muted mt-1 text-sm">
	Autostart, shutdown, and automatic-update policy for {workspaceName}.
</p>

{#if workspace.isPending}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading schedule…</p>
{:else if workspace.isError}
	<div class="mt-5">
		<EmptyState
			title="Schedule unavailable"
			description={workspace.error?.message ?? 'Could not load this workspace.'}
		/>
	</div>
{:else if workspace.data}
	{@const ws = workspace.data}
	{#if scheduling.isPending && !scheduling.data}
		<p class="text-content-muted mt-5 text-sm" role="status">Loading schedule policy…</p>
	{:else if scheduling.isError && !scheduling.data}
		<div class="mt-5">
			<EmptyState
				title="Schedule unavailable"
				description={scheduling.error?.message ?? 'Could not load the scheduling policy.'}
			/>
		</div>
	{:else if scheduling.data}
		{@const schedule = scheduling.data}
		{#if workspace.isError || scheduling.isError}
			<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
				Refresh failed: {refreshError?.message ?? 'Could not refresh the schedule.'}
			</p>
		{/if}

		{#if ws.is_prebuild}
			<div class="mt-5">
				<EmptyState
					title="Managed by the prebuild pool"
					description="Workspace-level autostart, autostop, and automatic-update overrides are not supported until a prebuilt workspace is claimed."
				/>
			</div>
		{:else}
			<form class="mt-5 space-y-5" onsubmit={submit}>
				{#if !schedule.can_update}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">
						You do not have permission to update this workspace's schedule or update policy.
					</p>
				{/if}

				<Card class="p-5">
					<div class="flex items-start justify-between gap-4">
						<div>
							<h3 class="text-content text-sm font-semibold">Automatic start</h3>
							<p class="text-content-muted mt-1 text-sm">
								Start a stopped workspace on a recurring UTC cron schedule.
							</p>
						</div>
						<input
							type="checkbox"
							aria-label="Enable autostart"
							bind:checked={autostartEnabled}
							disabled={!canEdit || !autostartPolicyAllowed}
						/>
					</div>
					<div class="mt-4">
						<label for="autostart-cron" class="text-content mb-1.5 block text-sm font-medium">
							Cron expression (UTC)
						</label>
						<Input
							id="autostart-cron"
							bind:value={autostartCron}
							placeholder="30 9 * * 1-5"
							disabled={!canEdit || !autostartPolicyAllowed || !autostartEnabled}
							aria-describedby="autostart-help"
						/>
						<p id="autostart-help" class="text-content-muted mt-1.5 text-xs">
							Five fields: minute, hour, day of month, month, and day of week. For example,
							<code>30 9 * * 1-5</code> starts at 09:30 on weekdays.
						</p>
						{#if !schedule.allow_user_autostart}
							<p class="mt-2 text-sm text-[var(--ld-danger)]">
								This template does not allow workspace autostart overrides.
							</p>
						{:else if schedule.lock_autostart}
							<p class="mt-2 text-sm text-[var(--ld-danger)]">
								Autostart is locked for this workspace.
							</p>
						{/if}
					</div>
				</Card>

				<Card class="p-5">
					<div class="flex items-start justify-between gap-4">
						<div>
							<h3 class="text-content text-sm font-semibold">Automatic stop</h3>
							<p class="text-content-muted mt-1 text-sm">
								Stop each start build after its time to live elapses.
							</p>
						</div>
						<input
							type="checkbox"
							aria-label="Enable autostop"
							bind:checked={autostopEnabled}
							disabled={!canEdit || !autostopPolicyAllowed}
						/>
					</div>
					<div class="mt-4">
						<label for="autostop-ttl" class="text-content mb-1.5 block text-sm font-medium">
							Time until shutdown (hours)
						</label>
						<Input
							id="autostop-ttl"
							type="number"
							min="0.0166666667"
							max="720"
							step="any"
							bind:value={ttlHours}
							placeholder="8"
							disabled={!canEdit || !autostopPolicyAllowed || !autostopEnabled}
						/>
						<p class="text-content-muted mt-1.5 text-xs">
							Between one minute and 30 days. Template default: {formatDurationMs(
								schedule.default_ttl_ms
							) ?? 'none'}. Positive changes apply to the next start; disabling also clears the
							current deadline.
						</p>
						{#if !schedule.allow_user_autostop}
							<p class="mt-2 text-sm text-[var(--ld-danger)]">
								This template manages autostop and does not allow workspace TTL overrides.
							</p>
						{:else if schedule.lock_autostop}
							<p class="mt-2 text-sm text-[var(--ld-danger)]">
								Autostop is locked for this workspace.
							</p>
						{/if}
					</div>
				</Card>

				<Card class="p-5">
					<fieldset aria-describedby="automatic-updates-help">
						<legend class="text-content text-sm font-semibold">Automatic updates</legend>
						<p id="automatic-updates-help" class="text-content-muted mt-1 text-sm">
							Choose the template version used on future starts. This does not rebuild a running
							workspace.
						</p>
						<div class="mt-4 space-y-3">
							<label class="flex items-start gap-2 text-sm">
								<input
									type="radio"
									name="automatic_updates"
									value="never"
									bind:group={automaticUpdates}
									disabled={!canEdit || !updatePolicyAllowed}
									class="border-line mt-0.5 size-4"
								/>
								<span>
									<span class="text-content block font-medium">Never</span>
									<span class="text-content-muted block text-xs">
										Keep the current template version on future starts.
									</span>
								</span>
							</label>
							<label class="flex items-start gap-2 text-sm">
								<input
									type="radio"
									name="automatic_updates"
									value="always"
									bind:group={automaticUpdates}
									disabled={!canEdit || !updatePolicyAllowed}
									class="border-line mt-0.5 size-4"
								/>
								<span>
									<span class="text-content block font-medium">Always</span>
									<span class="text-content-muted block text-xs">
										Use the template's active version on future starts when available.
									</span>
								</span>
							</label>
						</div>
					</fieldset>
					{#if updatesLocked}
						<p class="mt-3 text-sm text-[var(--ld-danger)]">
							Automatic updates are locked for this workspace.
						</p>
					{/if}
					{#if schedule.automatic_updates === 'unknown'}
						<p class="mt-3 text-sm text-[var(--ld-warning)]">
							The server returned an unknown update policy; no update-policy choice is selected.
						</p>
					{/if}
				</Card>

				<Card class="p-5">
					<dl class="grid gap-3 text-sm sm:grid-cols-2">
						<div>
							<dt class="text-content-muted">Next automatic start</dt>
							<dd class="text-content mt-1">{schedule.next_start_at ?? 'Not scheduled'}</dd>
						</div>
						<div>
							<dt class="text-content-muted">Current build deadline</dt>
							<dd class="text-content mt-1">{schedule.deadline_at ?? 'No deadline'}</dd>
						</div>
						<div>
							<dt class="text-content-muted">Effective TTL</dt>
							<dd class="text-content mt-1">
								{schedule.effective_ttl_ms > 0
									? formatDurationMs(schedule.effective_ttl_ms)
									: 'Manual shutdown'}
							</dd>
						</div>
						<div>
							<dt class="text-content-muted">Last used</dt>
							<dd class="text-content mt-1">{ws.last_used_at}</dd>
						</div>
					</dl>
				</Card>

				{#if formError}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
				{/if}
				{#if successMessage}
					<p class="text-content-muted text-sm" role="status">{successMessage}</p>
				{/if}
				<div class="flex justify-end">
					<Button type="submit" loading={save.isPending} disabled={!canEdit}>Save schedule</Button>
				</div>
			</form>
		{/if}
	{:else}
		<p class="text-content-muted mt-5 text-sm" role="status">Loading schedule policy…</p>
	{/if}
{:else}
	<div class="mt-5">
		<EmptyState title="Schedule unavailable" description="No workspace matched this address." />
	</div>
{/if}
