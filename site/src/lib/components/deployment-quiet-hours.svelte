<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import type {
		DeploymentQuietHoursView,
		UpdateDeploymentQuietHoursRequest,
	} from '$lib/api/workspaces';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import {
		deploymentQuietHoursQueryOptions,
		invalidateDeploymentQuietHoursQueries,
		updateDeploymentQuietHoursMutationOptions,
	} from '$lib/api/queries/meta';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import DeploymentQuietHoursForm from '$lib/components/deployment-quiet-hours-form.svelte';
	import { saveDeploymentQuietHours } from '$lib/deployment-quiet-hours';

	const queryClient = useQueryClient();
	const quietHours = createQuery(() => deploymentQuietHoursQueryOptions());
	// The server requires both deployment:update scope and deployment-update RBAC.
	// A stale allow is harmless: a denied PUT is rendered inline below.
	const canManage = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'update', resource: 'deployment' })
	);
	const save = createMutation(() => updateDeploymentQuietHoursMutationOptions());

	let saveState = $state<'idle' | 'saving' | 'saved' | 'error'>('idle');
	let saveError = $state<string | null>(null);

	const allowed = $derived(canManage.data?.allowed === true);

	function errorMessage(error: unknown, fallback: string): string {
		if (error instanceof ApiError) {
			const validations = error.validations
				?.map((validation) => `${validation.field}: ${validation.detail}`)
				.join('; ');
			return validations || error.message || fallback;
		}
		return error instanceof Error && error.message ? error.message : fallback;
	}

	async function saveSettings(
		input: UpdateDeploymentQuietHoursRequest
	): Promise<DeploymentQuietHoursView | null> {
		saveState = 'saving';
		saveError = null;
		try {
			const saved = await saveDeploymentQuietHours(
				input,
				(next) => save.mutateAsync(next),
				() => invalidateDeploymentQuietHoursQueries(queryClient)
			);
			saveState = 'saved';
			return saved;
		} catch (error) {
			saveState = 'error';
			saveError = errorMessage(error, 'Could not save deployment quiet hours.');
			return null;
		}
	}
</script>

{#if quietHours.data}
	{@const current = quietHours.data}
	{#if quietHours.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Could not refresh deployment quiet hours: {errorMessage(
				quietHours.error,
				'The request failed.'
			)}
		</p>
	{/if}
	<DeploymentQuietHoursForm
		value={current}
		{allowed}
		saving={saveState === 'saving'}
		saved={saveState === 'saved'}
		error={saveState === 'error' ? saveError : null}
		permissionError={canManage.isError}
		onSave={saveSettings}
	/>
{:else if quietHours.isPending}
	<Card class="p-5" aria-labelledby="deployment-quiet-hours-title">
		<h2 id="deployment-quiet-hours-title" class="text-content text-sm font-semibold">
			Deployment quiet hours
		</h2>
		<p class="text-content-muted mt-3 text-sm" role="status">Loading deployment quiet hours…</p>
	</Card>
{:else if quietHours.isError}
	<Card class="p-5" aria-labelledby="deployment-quiet-hours-title">
		<h2 id="deployment-quiet-hours-title" class="text-content text-sm font-semibold">
			Deployment quiet hours
		</h2>
		<div class="mt-3" role="alert">
			<p class="text-sm text-[var(--ld-danger)]">
				Deployment quiet hours unavailable: {errorMessage(
					quietHours.error,
					'The request failed.'
				)}
			</p>
		</div>
		<Button class="mt-4" variant="outline" onclick={() => void quietHours.refetch()}>
			Try again
		</Button>
	</Card>
{:else}
	<Card class="p-5" aria-labelledby="deployment-quiet-hours-title">
		<h2 id="deployment-quiet-hours-title" class="text-content text-sm font-semibold">
			Deployment quiet hours
		</h2>
		<div class="mt-3">
			<EmptyState
				title="No deployment quiet-hours settings"
				description="The endpoint returned no settings document. Try loading the card again."
			>
				<Button variant="outline" onclick={() => void quietHours.refetch()}>Try again</Button>
			</EmptyState>
		</div>
	</Card>
{/if}
