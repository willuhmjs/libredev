<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import type { UserDefaultSchedule } from '$lib/api/workspaces';
	import {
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
		quietHoursCron,
		scheduleTimezone,
		ttlHoursToMs,
		withScheduleTimezone,
	} from '$lib/schedule';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const defaults = createQuery(() => userDefaultScheduleQueryOptions());
	const quietHours = createQuery(() => userQuietHoursQueryOptions());
	const queryClient = useQueryClient();
	const saveDefault = createMutation(() => updateUserDefaultScheduleMutationOptions());
	const saveQuietHours = createMutation(() => updateUserQuietHoursMutationOptions());

	let defaultsInitialized = false;
	let quietInitialized = false;
	let autostartEnabled = $state(false);
	let autostartCron = $state('');
	let autostartTimezone = $state('UTC');
	let autostopEnabled = $state(false);
	let ttlHours = $state('');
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
			autostartCron = schedule.autostart_schedule
				? schedule.autostart_schedule.replace(/^CRON_TZ=\S+\s+/, '')
				: '';
			autostartTimezone = scheduleTimezone(schedule.autostart_schedule);
			autostopEnabled =
				schedule.ttl_ms !== null && schedule.ttl_ms !== undefined && schedule.ttl_ms > 0;
			ttlHours = autostopEnabled ? String((schedule.ttl_ms ?? 0) / 3_600_000) : '';
		}
		const quiet = quietHours.data;
		if (quiet && !quietInitialized) {
			quietInitialized = true;
			quietEnabled = Boolean(quiet.raw_schedule);
			quietTime = quiet.time || '02:00';
			quietTimezone = quiet.timezone || 'UTC';
		}
	});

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
			const input: UserDefaultSchedule = {
				autostart_schedule: autostartEnabled
					? withScheduleTimezone(autostartCron, autostartTimezone)
					: '',
				ttl_ms: autostopEnabled ? ttlHoursToMs(ttlHours) : 0,
			};
			await saveDefault.mutateAsync(input);
			await queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
			defaultSuccess = 'Default workspace schedule saved. New workspaces will use it.';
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
	Default start, stop, and quiet-hours policy for your new workspaces.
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
				<label class="flex items-center gap-2 text-sm">
					<input type="checkbox" bind:checked={autostopEnabled} />
					Automatic stop
				</label>
				<label class="block text-sm">
					<span class="text-content-muted mb-1.5 block">Time until shutdown (hours)</span>
					<Input
						type="number"
						min="0.0166666667"
						max="720"
						step="any"
						bind:value={ttlHours}
						disabled={!autostopEnabled}
					/>
				</label>
				<p class="text-content-muted text-xs">
					Turn automatic stop off to disable it for new workspaces. A template may still manage its
					own policy.
				</p>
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
