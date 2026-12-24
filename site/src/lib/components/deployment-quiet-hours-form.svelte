<script lang="ts">
	import type { HTMLFormAttributes } from 'svelte/elements';
	import type {
		DeploymentQuietHoursView,
		UpdateDeploymentQuietHoursRequest,
	} from '$lib/api/workspaces';
	import {
		buildDeploymentQuietHoursUpdate,
		deploymentQuietHoursFormFromView,
	} from '$lib/deployment-quiet-hours';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	interface Props {
		value: DeploymentQuietHoursView;
		allowed: boolean;
		saving?: boolean;
		saved?: boolean;
		error?: string | null;
		permissionError?: boolean;
		/** Return the saved view on success, or null when the parent handled a failure. */
		onSave: (
			input: UpdateDeploymentQuietHoursRequest
		) => Promise<DeploymentQuietHoursView | null>;
	}

	let {
		value,
		allowed,
		saving = false,
		saved = false,
		error = null,
		permissionError = false,
		onSave,
	}: Props = $props();

	const initial = deploymentQuietHoursFormFromView(value);
	let schedule = $state(initial.schedule);
	let timezone = $state(initial.timezone);
	let allowCustom = $state(initial.allowCustom);
	let dirty = $state(false);
	let validationError = $state('');
	// Track the last query value, not the mutation response. The old prop remains
	// visible until invalidation, and must not be mistaken for a new external edit.
	let lastRaw = value.raw_schedule;
	let lastAllowCustom = value.allow_custom;

	function applyValue(next: DeploymentQuietHoursView): void {
		const form = deploymentQuietHoursFormFromView(next);
		schedule = form.schedule;
		timezone = form.timezone;
		allowCustom = form.allowCustom;
		dirty = false;
		validationError = '';
	}

	// A refetch must not overwrite an in-progress edit. After a successful save,
	// the mutation response and then the invalidated query both supply fresh values.
	$effect(() => {
		const raw = value.raw_schedule;
		const allowCustomValue = value.allow_custom;
		if (raw !== lastRaw || allowCustomValue !== lastAllowCustom) {
			lastRaw = raw;
			lastAllowCustom = allowCustomValue;
			if (!dirty) applyValue(value);
		}
	});

	function markDirty(): void {
		dirty = true;
		validationError = '';
	}

	async function submit(event: FormSubmitEvent): Promise<void> {
		event.preventDefault();
		if (!allowed || saving) return;
		validationError = '';

		let input: UpdateDeploymentQuietHoursRequest;
		try {
			input = buildDeploymentQuietHoursUpdate({ schedule, timezone, allowCustom });
		} catch (cause) {
			validationError = cause instanceof Error ? cause.message : 'Invalid quiet-hours schedule.';
			return;
		}

		try {
			const savedValue = await onSave(input);
			if (savedValue) applyValue(savedValue);
		} catch (cause) {
			validationError =
				cause instanceof Error ? cause.message : 'Could not save deployment quiet hours.';
		}
	}
</script>

<Card class="p-5" aria-labelledby="deployment-quiet-hours-title">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div>
			<h2 id="deployment-quiet-hours-title" class="text-content text-sm font-semibold">
				Deployment quiet hours
			</h2>
			<p class="text-content-muted mt-1 text-xs">
				Set the default start of the four-hour quiet-hours window and whether users may choose a
				custom schedule.
			</p>
		</div>
		<span class="text-content-faint text-xs">Deployment policy</span>
	</div>

	<form class="mt-5" onsubmit={submit} aria-busy={saving || undefined}>
		<fieldset class="space-y-4" disabled={!allowed || saving}>
			<legend class="sr-only">Deployment quiet-hours settings</legend>

			<div class="flex items-start justify-between gap-4">
				<div class="min-w-0">
					<p id="deployment-quiet-hours-allow-label" class="text-content text-sm font-medium">
						Allow custom quiet-hours schedules
					</p>
					<p id="deployment-quiet-hours-allow-help" class="text-content-muted mt-0.5 text-xs">
						When off, users inherit this deployment default instead of selecting their own. This is
						the <code>allow_custom</code> deployment setting.
					</p>
				</div>
				<button
					type="button"
					role="switch"
					aria-checked={allowCustom}
					aria-label="Allow custom quiet-hours schedules"
					aria-describedby="deployment-quiet-hours-allow-help"
					class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50 {allowCustom
						? 'bg-[var(--ld-accent-500)]'
						: 'bg-[var(--ld-border)]'}"
					disabled={!allowed || saving}
					onclick={() => {
						allowCustom = !allowCustom;
						markDirty();
					}}
				>
					<span
						class="inline-block size-4 transform rounded-full bg-[var(--ld-surface)] transition-transform {allowCustom
							? 'translate-x-6'
							: 'translate-x-1'}"
						aria-hidden="true"
					></span>
				</button>
			</div>

			<div>
				<label
					class="text-content-muted mb-1.5 block text-sm"
					for="deployment-quiet-hours-schedule"
				>
					Default schedule (cron)
				</label>
				<Input
					id="deployment-quiet-hours-schedule"
					bind:value={schedule}
					oninput={markDirty}
					placeholder="0 2 * * *"
					disabled={!allowed || saving}
					autocomplete="off"
					spellcheck="false"
					aria-describedby={validationError
						? 'deployment-quiet-hours-schedule-help deployment-quiet-hours-form-error'
						: 'deployment-quiet-hours-schedule-help'}
					aria-invalid={validationError ? 'true' : undefined}
				/>
				<p id="deployment-quiet-hours-schedule-help" class="text-content-faint mt-1.5 text-xs">
					Use five fields: minute hour day-of-month month day-of-week. The date fields must be
					<code>* * *</code>. Leave empty for no deployment default.
				</p>
			</div>

			<div>
				<label
					class="text-content-muted mb-1.5 block text-sm"
					for="deployment-quiet-hours-timezone"
				>
					Timezone
				</label>
				<Input
					id="deployment-quiet-hours-timezone"
					bind:value={timezone}
					oninput={markDirty}
					placeholder="Europe/Amsterdam"
					disabled={!allowed || saving}
					autocomplete="off"
					spellcheck="false"
					aria-describedby={validationError
						? 'deployment-quiet-hours-timezone-help deployment-quiet-hours-form-error'
						: 'deployment-quiet-hours-timezone-help'}
					aria-invalid={validationError ? 'true' : undefined}
				/>
				<p id="deployment-quiet-hours-timezone-help" class="text-content-faint mt-1.5 text-xs">
					Enter an IANA name such as <code>UTC</code> or <code>Europe/Amsterdam</code>. Saving
					adds the corresponding <code>CRON_TZ=</code> prefix.
				</p>
			</div>
		</fieldset>

		{#if !schedule.trim()}
			<p class="text-content-muted mt-4 text-sm" data-testid="deployment-quiet-hours-empty">
				No deployment default quiet-hours schedule is configured in this draft. Saving an empty
				schedule clears the deployment default. Users inherit no default window unless they have an
				allowed custom schedule.
			</p>
		{/if}

		{#if !allowed}
			<p class="text-content-muted mt-4 text-xs">
				{permissionError
					? 'Deployment update permission could not be confirmed, so these controls are read-only.'
					: 'Read-only for your account. Changes require the deployment:update scope and deployment update permission.'}
			</p>
		{:else}
			<p class="text-content-faint mt-4 text-xs">
				Saving requires the deployment:update scope and deployment update permission; the server
				remains the authority.
			</p>
		{/if}

		{#if saving}
			<p class="text-content-muted mt-4 text-sm" role="status">
				Saving deployment quiet hours…
			</p>
		{:else if saved && !dirty}
			<p class="mt-4 text-sm text-[var(--ld-success)]" role="status">
				Deployment quiet hours saved.
			</p>
		{/if}
		{#if validationError || error}
			<p
				id="deployment-quiet-hours-form-error"
				class="mt-4 text-sm text-[var(--ld-danger)]"
				role="alert"
			>
				{validationError || error}
			</p>
		{/if}

		<div class="mt-5">
			<Button type="submit" loading={saving} disabled={!allowed || saving}>
				Save quiet hours
			</Button>
		</div>
	</form>
</Card>
