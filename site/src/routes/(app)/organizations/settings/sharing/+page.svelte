<script lang="ts">
	import { page } from '$app/stores';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import type { User } from '$lib/api/types.gen';
	import { ApiError } from '$lib/api/client';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import {
		changeRevokesShares,
		type ShareableWorkspaceOwners,
		type WorkspaceSharingSettings,
	} from '$lib/api/organization-sharing';
	import {
		organizationSharingKeys,
		updateWorkspaceSharingMutationOptions,
		workspaceSharingSettingsQueryOptions,
	} from '$lib/api/queries/organization-sharing';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { useOrganizationContext } from '$lib/organization-context.svelte';
	import { toast } from '$lib/toast';

	const context = useOrganizationContext($page.data.me as User | null | undefined);
	const organizationId = $derived(context.organizationId);

	const queryClient = useQueryClient();
	const settings = createQuery(() => workspaceSharingSettingsQueryOptions(organizationId));

	// Type-set checks only shape the UI; the PATCH route stays the authority.
	const canUpdate = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'update', resource: 'organization' })
	);
	const update = createMutation(() => updateWorkspaceSharingMutationOptions());

	const MODES: Array<{
		value: ShareableWorkspaceOwners;
		label: string;
		description: string;
		revocation: string | null;
	}> = [
		{
			value: 'everyone',
			label: 'Everyone',
			description:
				'Every workspace owner can share their own workspace. This is the product default.',
			revocation: null,
		},
		{
			value: 'service_accounts',
			label: 'Service accounts only',
			description:
				'Only workspaces owned by service accounts (machine principals) may carry shares.',
			revocation:
				'Saving removes the existing shares on every workspace NOT owned by a service account, immediately.',
		},
		{
			value: 'none',
			label: 'Disabled',
			description: 'Workspace sharing is off. No workspace in this organization may carry shares.',
			revocation:
				'Saving removes ALL existing workspace shares in this organization, immediately. Previously shared people lose access on the spot.',
		},
	];

	let selected = $state<ShareableWorkspaceOwners>('everyone');
	let formError = $state<string | null>(null);

	// Seed the selection when the settings row for a (re)selected
	// organization arrives; background refetches never roll back a pending
	// choice.
	let seededFor = '';
	$effect(() => {
		const current: WorkspaceSharingSettings | undefined = settings.data;
		if (!current || organizationId === seededFor) return;
		seededFor = organizationId;
		selected = current.shareable_workspace_owners;
		formError = null;
	});

	const current = $derived(settings.data?.shareable_workspace_owners ?? 'everyone');
	const dirty = $derived(settings.data !== undefined && selected !== current);
	const revokes = $derived(
		dirty && changeRevokesShares(current, selected)
			? (MODES.find((mode) => mode.value === selected)?.revocation ?? null)
			: null
	);

	function errorMessage(error: unknown, fallback: string): string {
		if (error instanceof ApiError) {
			const validation = error.validations?.[0];
			return validation ? `${error.message}: ${validation.detail}` : error.message;
		}
		return error instanceof Error && error.message ? error.message : fallback;
	}

	async function save(): Promise<void> {
		const orgId = organizationId;
		if (!orgId || !settings.data || update.isPending || !dirty) return;
		formError = null;
		if (revokes && !window.confirm(`${revokes}\n\nApply this change?`)) return;
		try {
			const next = await update.mutateAsync({
				organizationId: orgId,
				request: { shareable_workspace_owners: selected },
			});
			// The server already revoked the now-invalid workspace ACLs on
			// success; refresh the settings row and every workspace-sharing
			// view that may have been serving a just-revoked share.
			queryClient.setQueryData(organizationSharingKeys.settings(orgId), next);
			await queryClient.invalidateQueries({ queryKey: organizationSharingKeys.all });
			await queryClient.invalidateQueries({ queryKey: ['workspaces'] });
			toast.success('Workspace-sharing policy updated');
		} catch (error) {
			formError = errorMessage(error, 'Could not update the workspace-sharing policy.');
		}
	}

	const fieldClass = 'flex flex-col gap-1.5 text-sm';
</script>

{#if !organizationId}
	<EmptyState
		title="No organization selected"
		description="Join or create an organization to manage its workspace-sharing policy."
	/>
{:else}
	{#key organizationId}
		<QueryState
			pending={settings.isPending}
			error={settings.error}
			hasData={Boolean(settings.data)}
			loadingVariant="form"
			loadingText="Loading sharing policy…"
			errorTitle="Sharing policy unavailable"
			errorDescription="Your role may not allow reading this organization."
			empty={false}
		>
			{#if settings.data}
				<div class="grid gap-6 lg:grid-cols-3">
					<Card class="p-5 lg:col-span-2">
						<h2 class="text-content text-sm font-semibold">Workspace sharing</h2>
						<p class="text-content-muted mt-1 text-xs">
							{#if canUpdate.data?.allowed === false}
								Your role does not allow updating this organization; the policy below is read-only.
							{:else}
								Choose whose workspaces in this organization may carry sharing permissions. A
								stricter policy immediately revokes the shares it no longer permits.
							{/if}
						</p>
						<form
							class="mt-4 flex flex-col gap-4"
							onsubmit={(event) => {
								event.preventDefault();
								void save();
							}}
						>
							<fieldset class="flex flex-col gap-3" disabled={canUpdate.data?.allowed === false}>
								<legend class="sr-only">Shareable workspace owners</legend>
								{#each MODES as mode (mode.value)}
									<label class={fieldClass}>
										<span class="text-content flex items-center gap-2 text-sm font-medium">
											<input
												type="radio"
												name="shareable_workspace_owners"
												value={mode.value}
												bind:group={selected}
											/>
											{mode.label}
										</span>
										<span class="text-content-muted pl-6 text-xs">{mode.description}</span>
									</label>
								{/each}
							</fieldset>
							{#if revokes}
								<p
									class="rounded-md border border-[var(--ld-danger)] p-3 text-xs text-[var(--ld-danger)]"
									role="alert"
								>
									{revokes}
								</p>
							{/if}
							{#if formError}
								<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
							{/if}
							<div class="flex justify-end">
								<Button
									type="submit"
									loading={update.isPending}
									disabled={canUpdate.data?.allowed === false || !dirty}
								>
									Save policy
								</Button>
							</div>
						</form>
					</Card>

					<div class="flex flex-col gap-6">
						<Card class="p-5">
							<h2 class="text-content text-sm font-semibold">Current policy</h2>
							<dl class="mt-3 space-y-3 text-sm">
								<div class="flex justify-between gap-4">
									<dt class="text-content-muted">Mode</dt>
									<dd class="font-code text-xs">{settings.data.shareable_workspace_owners}</dd>
								</div>
								<div class="flex justify-between gap-4">
									<dt class="text-content-muted">Sharing disabled</dt>
									<dd>{settings.data.sharing_disabled ? 'Yes' : 'No'}</dd>
								</div>
							</dl>
							<p class="text-content-muted mt-3 text-xs">
								Changing the policy is recorded in the audit log; revocations apply in the same
								transaction as the change itself.
							</p>
						</Card>
					</div>
				</div>
			{/if}
		</QueryState>
	{/key}
{/if}
