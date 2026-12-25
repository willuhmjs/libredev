<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import {
		malformedWorkspaceIds,
		type UpdateUserDefaultScheduleRequest,
	} from '$lib/api/workspaces';
	import {
		allWorkspacesQueryOptions,
		updateUserDefaultScheduleMutationOptions,
		updateUserQuietHoursMutationOptions,
		userDefaultScheduleQueryOptions,
		userQuietHoursQueryOptions,
		workspaceKeys,
	} from '$lib/api/queries/workspaces';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import {
		autostopModeForTtl,
		buildScheduleTtlUpdate,
		quietHoursCron,
		scheduleTimezone,
		withScheduleTimezone,
		withoutScheduleTimezone,
		type ScheduleTtlMode,
	} from '$lib/schedule';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const defaults = createQuery(() => userDefaultScheduleQueryOptions());
	const quietHours = createQuery(() => userQuietHoursQueryOptions());
	const ownedWorkspaces = createQuery(() => allWorkspacesQueryOptions());
	const queryClient = useQueryClient();
	const saveDefault = createMutation(() => updateUserDefaultScheduleMutationOptions());
	const saveQuietHours = createMutation(() => updateUserQuietHoursMutationOptions());

	let defaultsInitialized = false;
	let quietInitialized = false;
	let autostartEnabled = $state(false);
	let autostartCron = $state('');
	let autostartTimezone = $state('UTC');
	let autostopMode = $state<ScheduleTtlMode>('inherit');
	let initialTtlMs = $state<number | null | undefined>(undefined);
	let ttlHours = $state('');
	let applyToExisting = $state(false);
	let excludedIds = $state<string[]>([]);
	let quietEnabled = $state(false);
	let quietTime = $state('02:00');
	let quietTimezone = $state('UTC');
	let defaultError = $state('');
	let quietError = $state('');
	let defaultSuccess = $state('');
	let quietSuccess = $state('');

	$effect(() => {
		const schedule = defaults.data;
		if (schedule && !defaultsInitialized) {
			defaultsInitialized = true;
			autostartEnabled = Boolean(schedule.autostart_schedule);
			autostartCron = withoutScheduleTimezone(schedule.autostart_schedule);
			autostartTimezone = scheduleTimezone(schedule.autostart_schedule);
			initialTtlMs = schedule.ttl_ms;
			autostopMode = autostopModeForTtl(schedule.ttl_ms);
			ttlHours =
				autostopMode === 'enabled' ? String((schedule.ttl_ms ?? 0) / 3_600_000) : '';
			// Seed the complete stored document: a saved bulk scope or
			// exclusion list must survive unrelated edits, so both ride every
			// later save until the user changes them here.
			applyToExisting = schedule.apply_to_existing_workspaces ?? false;
			excludedIds = [...(schedule.excluded_workspace_ids ?? [])];
		}
		const quiet = quietHours.data;
		if (quiet && !quietInitialized) {
			quietInitialized = true;
			quietEnabled = Boolean(quiet.raw_schedule);
			quietTime = quiet.time || '02:00';
			quietTimezone = quiet.timezone || 'UTC';
		}
	});

	// Owned, non-prebuild workspaces sorted for a stable selector: the
	// server's bulk pass covers exactly this scope, so the list never hides a
	// workspace a bulk save would touch. Workspaces can live in different
	// organizations, so each option carries its owner and organization for
	// identification.
	const selectableWorkspaces = $derived(
		(ownedWorkspaces.data ?? [])
			.filter((workspace) => !workspace.is_prebuild)
			.sort(
				(left, right) =>
					left.name.localeCompare(right.name) ||
					left.owner.username.localeCompare(right.owner.username)
			)
	);
	const excludedSet = $derived(new Set(excludedIds));
	// Saved exclusions the list cannot name (deleted, filtered, or the list
	// failed to load). They stay visible and removable — never silently
	// dropped from the submitted document.
	const unavailableExcludedIds = $derived(
		ownedWorkspaces.isPending
			? []
			: excludedIds.filter(
					(id) => !selectableWorkspaces.some((workspace) => workspace.id === id)
				)
	);
	const allWorkspacesExcluded = $derived(
		!ownedWorkspaces.isPending &&
			!ownedWorkspaces.isError &&
			selectableWorkspaces.length > 0 &&
			selectableWorkspaces.every((workspace) => excludedSet.has(workspace.id))
	);

	function toggleExcluded(workspaceId: string, exclude: boolean): void {
		if (exclude) {
			if (!excludedIds.includes(workspaceId)) excludedIds = [...excludedIds, workspaceId];
		} else {
			excludedIds = excludedIds.filter((id) => id !== workspaceId);
		}
	}

	function errorMessage(error: unknown): string {
		if (error instanceof ApiError) {
			const validations = error.validations
				?.map((validation) => `${validation.field}: ${validation.detail}`)
				.join('; ');
			return validations || error.message;
		}
		return error instanceof Error ? error.message : 'Could not save the schedule.';
	}

	async function submitDefaults(event: FormSubmitEvent): Promise<void> {
		event.preventDefault();
		defaultError = '';
		defaultSuccess = '';
		try {
			const malformed = malformedWorkspaceIds(excludedIds);
			if (malformed.length > 0) {
				// Reject before the PUT so a typo never becomes a stored
				// exclusion that silently excludes nothing.
				const details = malformed
					.map((id) => `“${id}” is not a valid workspace id`)
					.join('; ');
				defaultError = `excluded_workspace_ids: ${details}`;
				return;
			}
			if (applyToExisting && allWorkspacesExcluded) {
				defaultError =
					'Every workspace is excluded, so applying to existing workspaces would do ' +
					'nothing. Clear at least one exclusion, or turn the option off.';
				return;
			}
			// Bulk scope and exclusions ride the single atomic PUT so unrelated
			// edits preserve them. TTL uses sparse presence: unchanged inheritance
			// is omitted, while deliberately clearing an override sends null.
			const input: UpdateUserDefaultScheduleRequest = {
				autostart_schedule: autostartEnabled
					? withScheduleTimezone(autostartCron, autostartTimezone)
					: '',
				...buildScheduleTtlUpdate(autostopMode, ttlHours, initialTtlMs),
				apply_to_existing_workspaces: applyToExisting,
				excluded_workspace_ids: [...excludedIds],
			};
			const saved = await saveDefault.mutateAsync(input);
			initialTtlMs = saved.ttl_ms;
			await queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
			defaultSuccess = saved.apply_to_existing_workspaces
				? 'Default workspace schedule saved. Your existing workspaces now use it; excluded workspaces kept their schedule.'
				: 'Default workspace schedule saved. New workspaces will use it.';
		} catch (error) {
			defaultError = errorMessage(error);
		}
	}

	async function submitQuietHours(event: FormSubmitEvent): Promise<void> {
		event.preventDefault();
		quietError = '';
		quietSuccess = '';
		try {
			const schedule = quietEnabled ? quietHoursCron(quietTime, quietTimezone) : '';
			await saveQuietHours.mutateAsync(schedule);
			await queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
			quietSuccess = 'Quiet hours schedule saved.';
		} catch (error) {
			quietError = errorMessage(error);
		}
	}
</script>

<h1 class="text-content text-lg font-semibold">Workspace schedules</h1>
<p class="text-content-muted mt-1 text-sm">
	Default start and stop policy for your new workspaces, with an option to apply it to the
	workspaces you already have.
</p>

{#if defaults.isPending || quietHours.isPending}
	<p class="text-content-muted mt-6 text-sm" role="status">Loading schedule settings…</p>
{:else if defaults.isError || quietHours.isError}
	<div class="mt-6">
		<EmptyState
			title="Schedule settings unavailable"
			description={(defaults.error ?? quietHours.error)?.message ??
				'Could not load your schedules.'}
		/>
	</div>
{:else}
	<div class="mt-6 grid gap-5 xl:grid-cols-2">
		<Card class="p-5">
			<h2 class="text-content text-sm font-semibold">Default workspace schedule</h2>
			<p class="text-content-muted mt-1 text-sm">
				Applied when you create a workspace without an explicit schedule.
			</p>
			<form class="mt-5 space-y-4" onsubmit={submitDefaults}>
				<label class="flex items-center gap-2 text-sm">
					<input type="checkbox" bind:checked={autostartEnabled} />
					Automatic start
				</label>
				<label class="block text-sm">
					<span class="text-content-muted mb-1.5 block">Cron expression</span>
					<Input
						bind:value={autostartCron}
						placeholder="30 9 * * 1-5"
						disabled={!autostartEnabled}
					/>
				</label>
				<label class="block text-sm">
					<span class="text-content-muted mb-1.5 block">Timezone</span>
					<Input bind:value={autostartTimezone} placeholder="UTC" />
				</label>
				<fieldset class="space-y-2" aria-describedby="autostop-help">
					<legend class="text-content mb-1.5 text-sm font-medium">Automatic stop</legend>
					<div class="flex flex-col gap-2 text-sm">
						<label class="flex items-center gap-2">
							<input
								type="radio"
								name="autostop-mode"
								value="inherit"
								bind:group={autostopMode}
							/>
							Inherit template policy
						</label>
						<label class="flex items-center gap-2">
							<input
								type="radio"
								name="autostop-mode"
								value="disabled"
								bind:group={autostopMode}
							/>
							Explicitly disabled
						</label>
						<label class="flex items-center gap-2">
							<input
								type="radio"
								name="autostop-mode"
								value="enabled"
								bind:group={autostopMode}
							/>
							Enabled with a duration
						</label>
					</div>
				</fieldset>
				<label class="block text-sm">
					<span class="text-content-muted mb-1.5 block">Time until shutdown (hours)</span>
					<Input
						type="number"
						min="0.0166666667"
						max="720"
						step="any"
						bind:value={ttlHours}
						disabled={autostopMode !== 'enabled'}
						aria-describedby="autostop-help"
					/>
				</label>
				<p id="autostop-help" class="text-content-muted text-xs">
					Inherit template policy clears the default TTL override and leaves unchanged inheritance
					untouched on unrelated saves. Explicitly disabled stores a zero TTL instead of inheriting
					a template duration. Enabled with a duration sets a shutdown delay from one minute to 720
					hours; template policy can still restrict automatic stops.
				</p>

				<fieldset class="border-line rounded-md border px-4 pb-4 pt-1">
					<legend class="text-content px-1 text-sm font-semibold">Existing workspaces</legend>
					<div class="mt-2 flex items-start gap-2">
						<input
							id="apply-to-existing"
							type="checkbox"
							class="mt-0.5"
							aria-describedby="apply-to-existing-help"
							bind:checked={applyToExisting}
						/>
						<div class="flex flex-col">
							<label class="text-content text-sm leading-6" for="apply-to-existing">
								Apply to my existing workspaces
							</label>
							<p id="apply-to-existing-help" class="text-content-muted text-xs">
								Saving with this option switches every workspace you own to this schedule in
								the same server-side save. New workspaces always start from this default.
							</p>
						</div>
					</div>

					{#if ownedWorkspaces.isPending}
						<p class="text-content-muted mt-3 text-sm" role="status">
							Loading your workspaces…
						</p>
					{:else if ownedWorkspaces.isError}
						<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
							Could not load your workspace list, so exclusions cannot be changed right now.
							Your saved exclusions are kept and still apply.
						</p>
					{:else if selectableWorkspaces.length === 0}
						<p class="text-content-muted mt-3 text-sm" role="status">
							You have no workspaces to exclude.
						</p>
					{:else}
						<fieldset class="mt-3" data-testid="schedule-exclusion-fieldset">
							<legend class="text-content-muted mb-1.5 text-xs font-medium">
								Exclude workspaces from the bulk update
							</legend>
							<div class="space-y-1.5">
								{#each selectableWorkspaces as workspace (workspace.id)}
									<label
										class="flex items-start gap-2 text-sm"
										data-testid="schedule-exclusion-option"
									>
										<input
											type="checkbox"
											checked={excludedSet.has(workspace.id)}
											onchange={(event) => toggleExcluded(workspace.id, event.currentTarget.checked)}
										/>
										<span>
											<span class="text-content">{workspace.name}</span>
											<span class="text-content-muted block text-xs">
												@{workspace.owner.username} · organization {workspace.organization_id}
											</span>
										</span>
									</label>
								{/each}
							</div>
						</fieldset>
					{/if}

					{#if unavailableExcludedIds.length > 0}
						<fieldset class="mt-3" data-testid="schedule-exclusion-unavailable">
							<legend class="text-content-muted mb-1.5 text-xs font-medium">
								Excluded but not listed
							</legend>
							<p class="text-content-muted mb-1.5 text-xs">
								These saved exclusions do not match a listed workspace (deleted, or the list
								failed to load). They are kept on every save until you clear them here.
							</p>
							<div class="space-y-1.5">
								{#each unavailableExcludedIds as id (id)}
									<label class="flex items-center gap-2 text-sm">
										<input
											type="checkbox"
											checked
											onchange={(event) => toggleExcluded(id, !event.currentTarget.checked)}
										/>
										<span class="text-content-muted break-all text-xs">{id}</span>
									</label>
								{/each}
							</div>
						</fieldset>
					{/if}
				</fieldset>

				{#if defaultError}<p class="text-sm text-[var(--ld-danger)]" role="alert">
						{defaultError}
					</p>{/if}
				{#if defaultSuccess}<p class="text-content-muted text-sm" role="status">
						{defaultSuccess}
					</p>{/if}
				<Button type="submit" loading={saveDefault.isPending}>Save default schedule</Button>
			</form>
		</Card>

		<Card class="p-5">
			<h2 class="text-content text-sm font-semibold">Quiet hours</h2>
			<p class="text-content-muted mt-1 text-sm">
				The daily start of the four-hour window used for required automatic stops.
			</p>
			<form class="mt-5 space-y-4" onsubmit={submitQuietHours}>
				<label class="flex items-center gap-2 text-sm">
					<input type="checkbox" bind:checked={quietEnabled} />
					Use a custom quiet-hours schedule
				</label>
				<label class="block text-sm">
					<span class="text-content-muted mb-1.5 block">Start time</span>
					<Input
						type="time"
						bind:value={quietTime}
						disabled={!quietEnabled || !quietHours.data?.user_can_set}
					/>
				</label>
				<label class="block text-sm">
					<span class="text-content-muted mb-1.5 block">Timezone</span>
					<Input
						bind:value={quietTimezone}
						placeholder="Europe/Amsterdam"
						disabled={!quietEnabled || !quietHours.data?.user_can_set}
					/>
				</label>
				{#if quietHours.data && !quietHours.data.user_can_set}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">
						Your administrator has disabled custom quiet hours. The deployment default is used.
					</p>
				{/if}
				{#if quietError}<p class="text-sm text-[var(--ld-danger)]" role="alert">
						{quietError}
					</p>{/if}
				{#if quietSuccess}<p class="text-content-muted text-sm" role="status">
						{quietSuccess}
					</p>{/if}
				<Button
					type="submit"
					loading={saveQuietHours.isPending}
					disabled={!quietHours.data?.user_can_set}
				>
					Save quiet hours
				</Button>
			</form>
		</Card>
	</div>
{/if}
