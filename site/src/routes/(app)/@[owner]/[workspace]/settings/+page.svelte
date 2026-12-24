<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import {
		invalidateWorkspaceQueries,
		updateWorkspaceMutationOptions,
		workspaceByNameQueryOptions,
	} from '$lib/api/queries/workspaces';
	import type { UpdateWorkspaceRequest, WorkspaceView } from '$lib/api/workspaces';
	import type { User } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import { parseWorkspaceSegment } from '$lib/urls';
	import {
		buildWorkspaceRenameUpdate,
		canUpdateWorkspace,
		workspaceSettingsErrorMessage,
	} from '$lib/workspace-settings';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const me: User | null | undefined = $derived($page.data.me);
	const owner = $derived(resolveOwner($page.params.owner, me));
	const workspaceName = $derived(parseWorkspaceSegment($page.params.workspace ?? '').name);
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, workspaceName));
	const workspaceId = $derived(workspace.data?.id);
	const queryClient = useQueryClient();
	const save = createMutation(() => updateWorkspaceMutationOptions(workspaceId));

	let loadedId = $state<string | null>(null);
	let name = $state('');
	let formError = $state<string | null>(null);
	let successMessage = $state<string | null>(null);

	const canUpdate = $derived(canUpdateWorkspace(workspace.data?.can_update));
	const canRename = $derived(Boolean(workspace.data && canUpdate && !save.isPending));
	const dirty = $derived(Boolean(workspace.data && name !== workspace.data.name));

	// Initialize once per workspace so background refetches do not overwrite a dirty name.
	$effect(() => {
		const record = workspace.data;
		if (record && loadedId !== record.id) {
			loadedId = record.id;
			name = record.name;
			formError = null;
			successMessage = null;
		}
	});

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		const record = workspace.data;
		if (!record || record.can_update === false || save.isPending) return;
		formError = null;
		successMessage = null;

		let patch: UpdateWorkspaceRequest | null;
		try {
			patch = buildWorkspaceRenameUpdate(name, record.name);
		} catch (error) {
			formError = workspaceSettingsErrorMessage(error, 'Could not rename the workspace.');
			return;
		}
		if (!patch) {
			formError = 'There are no workspace name changes to save.';
			return;
		}

		let updated: WorkspaceView;
		try {
			updated = await save.mutateAsync(patch);
		} catch (error) {
			formError = workspaceSettingsErrorMessage(error, 'Could not rename the workspace.');
			return;
		}

		name = updated.name;
		await invalidateWorkspaceQueries(queryClient);
		successMessage = `Workspace renamed to ${updated.name}.`;
		if (updated.name !== record.name) {
			await goto(
				resolve('/(app)/@[owner]/[workspace]/settings', {
					owner: updated.owner.username,
					workspace: updated.name,
				})
			);
		}
	}
</script>

{#if workspace.data}
	{@const ws = workspace.data}
	<h2 class="text-content text-base font-semibold">General</h2>
	<p class="text-content-muted mt-1 text-sm">Workspace identity and current build state.</p>
	{#if workspace.isError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {workspace.error?.message ?? 'Could not refresh the workspace.'}
		</p>
	{/if}
	<Card class="mt-5 p-5">
		<dl class="space-y-3 text-sm">
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Name</dt>
				<dd>{ws.name}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Owner</dt>
				<dd>@{ws.owner.username}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Template</dt>
				<dd>{ws.template_name}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Status</dt>
				<dd class="ld-status--{ws.status}">{ws.status}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Latest build</dt>
				<dd>{ws.latest_build ? `#${ws.latest_build.build_number}` : 'No build recorded'}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Created</dt>
				<dd>{ws.created_at}</dd>
			</div>
		</dl>
	</Card>
	<Card class="mt-5 p-5">
		<h3 class="text-content text-sm font-semibold">Rename workspace</h3>
		<p class="text-content-muted mt-2 text-sm">
			Changing the name updates the workspace address. Existing bookmarks to the old address will
			stop resolving.
		</p>
		{#if !canUpdate}
			<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
				You do not have permission to rename this workspace.
			</p>
		{/if}
		<form class="mt-4" onsubmit={submit}>
			<label for="workspace-name" class="text-content mb-1.5 block text-sm font-medium">
				Workspace name
			</label>
			<Input
				id="workspace-name"
				bind:value={name}
				autocomplete="off"
				autocapitalize="none"
				spellcheck="false"
				disabled={!canRename}
				aria-describedby="workspace-name-help"
			/>
			<p id="workspace-name-help" class="text-content-muted mt-1.5 text-xs">
				1-64 characters: start with a lowercase letter, then use lowercase letters, digits, or “-”.
			</p>
			{#if formError}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
			{/if}
			{#if successMessage}
				<p class="mt-3 text-sm text-[var(--ld-success)]" role="status">{successMessage}</p>
			{/if}
			<div class="mt-4 flex justify-end">
				<Button type="submit" loading={save.isPending} disabled={!canRename || !dirty}>
					Rename workspace
				</Button>
			</div>
		</form>
	</Card>
{:else if workspace.isPending}
	<p class="text-content-muted text-sm" role="status">Loading workspace settings…</p>
{:else if workspace.isError}
	<EmptyState
		title="Workspace unavailable"
		description={workspace.error?.message ?? 'Could not load this workspace.'}
	/>
{:else}
	<EmptyState title="Workspace unavailable" description="No workspace matched this address." />
{/if}
