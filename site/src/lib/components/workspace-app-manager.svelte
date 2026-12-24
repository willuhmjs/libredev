<script lang="ts">
	import { tick } from 'svelte';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import {
		appQueryOptions,
		appsQueryOptions,
		createAppMutationOptions,
		deleteAppMutationOptions,
		updateAppMutationOptions,
	} from '$lib/api/queries/apps';
	import { templateByIdQueryOptions } from '$lib/api/queries/templates';
	import type { RegisterBody, UpdateBody } from '$lib/api/apps';
	import type { WorkspaceAgent } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		APP_OPEN_IN_VALUES,
		APP_SHARING_LEVELS,
		appManagementErrorMessage,
		buildAppRegistration,
		buildAppUpdate,
		canManageWorkspaceApps,
		draftForApp,
		emptyCreateAppDraft,
		emptyUpdateAppDraft,
		type CreateAppDraft,
		type UpdateAppDraft,
	} from '$lib/workspace-app-management';

	interface Props {
		owner: string;
		workspace: string;
		agents: WorkspaceAgent[];
		/** Workspace Update hint; only an explicit false makes the manager read-only. */
		canUpdate?: boolean;
		templateId?: string;
		initialAgentId?: string;
		initialSlug?: string;
		onBack?: () => void;
	}

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	let {
		owner,
		workspace,
		agents,
		canUpdate = undefined,
		templateId = undefined,
		initialAgentId = undefined,
		initialSlug = undefined,
		onBack = undefined,
	}: Props = $props();

	const queryClient = useQueryClient();
	let selectedAgentId = $state(initialAgentId ?? agents[0]?.id ?? '');
	let selectedSlug = $state(initialSlug ?? '');
	let selectionTouched = $state(false);
	let createDraft = $state<CreateAppDraft>(emptyCreateAppDraft());
	let editDraft = $state<UpdateAppDraft>(emptyUpdateAppDraft());
	let editKey = $state('');
	let createError = $state<string | null>(null);
	let updateError = $state<string | null>(null);
	let deleteError = $state<string | null>(null);
	let successMessage = $state<string | null>(null);
	let deleteOpen = $state(false);
	let deleteName = $state('');
	let deleteConfirmField = $state<HTMLSpanElement | undefined>();

	const canManage = $derived(canManageWorkspaceApps(canUpdate));

	// Keep the selected agent valid when a workspace refresh replaces its build
	// projection. The server remains the final authority for every operation.
	$effect(() => {
		if (agents.length === 0) {
			selectedAgentId = '';
			if (selectionTouched) selectedSlug = '';
		} else if (!agents.some((agent) => agent.id === selectedAgentId)) {
			selectedAgentId = agents[0].id;
			if (selectionTouched) selectedSlug = '';
		}
	});

	const agentId = $derived(selectedAgentId || agents[0]?.id || '');
	const appsQuery = reactiveQuery(() => appsQueryOptions(agentId));
	const apps = $derived(appsQuery.data ?? []);
	const activeSlug = $derived(
		selectedSlug || (!selectionTouched ? (initialSlug ?? apps[0]?.slug ?? '') : '')
	);
	const appQuery = reactiveQuery(() => appQueryOptions(agentId, activeSlug));
	const app = $derived(appQuery.data);
	const templateQuery = reactiveQuery(() => templateByIdQueryOptions(templateId));
	const sharingCap = $derived(templateQuery.data?.max_port_share_level);
	const listForbidden = $derived(
		appsQuery.error instanceof ApiError && appsQuery.error.status === 403
	);
	const listError = $derived(
		appsQuery.error && !listForbidden ? errorText(appsQuery.error) : null
	);
	const detailError = $derived(appQuery.error ? errorText(appQuery.error) : null);
	const deleteConfirmed = $derived(Boolean(app && deleteName === app.slug));

	const createMutation = createMutation(() => createAppMutationOptions(agentId, queryClient));
	const updateMutation = createMutation(() =>
		updateAppMutationOptions(agentId, activeSlug, queryClient)
	);
	const deleteMutation = createMutation(() =>
		deleteAppMutationOptions(agentId, activeSlug, queryClient)
	);
	const busy = $derived(
		createMutation.isPending || updateMutation.isPending || deleteMutation.isPending
	);

	// Initialize one edit draft per selected app. Background refetches must not
	// overwrite a draft the user is currently editing.
	$effect(() => {
		const record = app;
		const key = `${agentId}:${activeSlug}`;
		if (record && editKey !== key) {
			editKey = key;
			editDraft = draftForApp(record);
			updateError = null;
		}
	});

	function errorText(error: unknown): string {
		return error instanceof Error ? error.message : String(error ?? 'Request failed');
	}

	function selectAgent(id: string): void {
		if (busy) return;
		selectedAgentId = id;
		selectedSlug = '';
		selectionTouched = true;
		editKey = '';
		createError = null;
		updateError = null;
		deleteError = null;
		successMessage = null;
	}

	function selectApp(slug: string): void {
		if (busy) return;
		selectedSlug = slug;
		selectionTouched = true;
		editKey = '';
		updateError = null;
		deleteError = null;
		successMessage = null;
	}

	async function submitCreate(event: FormSubmitEvent): Promise<void> {
		event.preventDefault();
		if (!canManage || createMutation.isPending) return;
		createError = null;
		successMessage = null;
		let input: RegisterBody | null = null;
		try {
			input = buildAppRegistration(createDraft);
		} catch (error) {
			createError = appManagementErrorMessage(error, 'Could not register the app.');
			return;
		}
		if (!input) return;
		try {
			const created = await createMutation.mutateAsync(input);
			selectedSlug = created.slug;
			selectionTouched = true;
			editKey = '';
			createDraft = emptyCreateAppDraft();
			successMessage = `App ${created.slug} registered.`;
		} catch (error) {
			createError = appManagementErrorMessage(error, 'Could not register the app.');
		}
	}

	async function submitUpdate(event: FormSubmitEvent): Promise<void> {
		event.preventDefault();
		if (!app || !canManage || updateMutation.isPending) return;
		updateError = null;
		successMessage = null;
		let input: UpdateBody | null = null;
		try {
			const patch = buildAppUpdate(app, editDraft);
			if (Object.keys(patch).length === 0) {
				throw new Error('There are no app changes to save.');
			}
			input = patch;
		} catch (error) {
			updateError = appManagementErrorMessage(error, 'Could not save the app.');
			return;
		}
		if (!input) return;
		try {
			const updated = await updateMutation.mutateAsync(input);
			editDraft = draftForApp(updated);
			editKey = `${agentId}:${activeSlug}`;
			successMessage = `App ${updated.slug} saved.`;
		} catch (error) {
			updateError = appManagementErrorMessage(error, 'Could not save the app.');
		}
	}

	async function openDeleteDialog(): Promise<void> {
		if (!app || !canManage || busy) return;
		deleteName = '';
		deleteError = null;
		deleteOpen = true;
		await tick();
		deleteConfirmField?.querySelector('input')?.focus();
	}

	async function confirmDelete(): Promise<void> {
		if (!app || !deleteConfirmed || !canManage || deleteMutation.isPending) return;
		const slug = app.slug;
		deleteError = null;
		try {
			await deleteMutation.mutateAsync();
			deleteOpen = false;
			selectedSlug = '';
			selectionTouched = true;
			editKey = '';
			successMessage = `App ${slug} deleted.`;
		} catch (error) {
			// Keep the confirmation open so a refused delete remains visible and
			// retryable; no optimistic removal is performed.
			deleteError = appManagementErrorMessage(error, 'Could not delete the app.');
		}
	}
</script>

<div class="bg-canvas min-h-screen p-4" data-testid="workspace-app-manager">
	<div class="mx-auto max-w-6xl">
		<header class="flex flex-wrap items-start justify-between gap-3">
			<div>
				<h1 class="text-content text-lg font-semibold">Workspace apps</h1>
				<p class="text-content-muted mt-1 text-sm">
					Manage registrations, sharing, display, healthchecks, visibility, and enablement for
					<code class="font-code">@{owner}/{workspace}</code>.
				</p>
			</div>
			{#if onBack}
				<Button variant="outline" onclick={() => onBack?.()}>Back to app</Button>
			{/if}
		</header>

		{#if !canManage}
			<p class="border-line mt-4 rounded-md border p-3 text-sm" role="note">
				<strong class="text-content">Read-only access.</strong>
				You can inspect apps that the workspace read grant exposes, but you do not have permission
				to create, edit, or delete them. The server still checks workspace Update on every write.
			</p>
		{/if}

		<section class="border-line mt-4 rounded-md border p-3" aria-labelledby="app-manager-agent-heading">
			<h2 id="app-manager-agent-heading" class="text-content text-sm font-semibold">Agent</h2>
			{#if agents.length === 0}
				<p class="text-content-muted mt-2 text-sm">No agents are available on the latest build.</p>
			{:else}
				<label class="mt-2 grid max-w-sm gap-1.5 text-sm" for="app-manager-agent">
					<span class="text-content-muted">Apps belonging to</span>
					<select
						id="app-manager-agent"
						name="agent_id"
						class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
						value={agentId}
						disabled={busy}
						onchange={(event) => selectAgent((event.currentTarget as HTMLSelectElement).value)}
					>
						{#each agents as agent (agent.id)}
							<option value={agent.id}>{agent.name}</option>
						{/each}
					</select>
				</label>
			{/if}
			<p class="text-content-muted mt-2 text-xs">
				{#if sharingCap}
					Template sharing cap: <code class="font-code">{sharingCap}</code>. The server re-checks
					this cap on every save.
				{:else if templateId}
					The template cap is not readable from this view; the server remains authoritative.
				{:else}
					Template sharing caps and workspace RBAC are enforced by the server on every write.
				{/if}
			</p>
		</section>

		{#if agents.length > 0}
			<div class="mt-4 grid gap-4 lg:grid-cols-[16rem_minmax(0,1fr)]">
				<aside class="border-line rounded-md border p-3" aria-labelledby="app-list-heading">
					<h2 id="app-list-heading" class="text-content text-sm font-semibold">Apps</h2>
					{#if appsQuery.isPending}
						<p class="text-content-muted mt-3 text-sm" role="status">Loading apps…</p>
					{:else if listForbidden}
						<p class="text-content-muted mt-3 text-sm" role="note">
							Workspace read permission is required to list apps.
						</p>
					{:else if listError}
						<div class="mt-3" role="alert">
							<p class="text-sm text-[var(--ld-danger)]">Apps unavailable: {listError}</p>
							<Button
								size="sm"
								variant="outline"
								class="mt-2"
								onclick={() => void appsQuery.refetch()}
							>
								Try again
							</Button>
						</div>
					{:else if apps.length === 0 && !activeSlug}
						<EmptyState
							title="No apps registered or visible"
							description="No apps are visible for this agent. Register one below, or check your read and sharing access."
						/>
					{:else}
						<ul class="mt-3 space-y-2">
							{#each apps as item (item.id)}
								<li>
									<button
										type="button"
										class="border-line hover:bg-canvas w-full rounded-md border p-2 text-left focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none {activeSlug === item.slug ? 'bg-canvas' : ''}"
										aria-pressed={activeSlug === item.slug}
										disabled={busy}
										onclick={() => selectApp(item.slug)}
									>
										<span class="text-content block text-sm font-medium">{item.display_name}</span>
										<span class="text-content-muted font-code mt-1 block text-xs">{item.slug}</span>
										<span class="text-content-faint mt-1 block text-xs">
											{item.health} · {item.sharing_level}{item.hidden ? ' · hidden' : ''}{item.group
												? ` · ${item.group}`
												: ''}
										</span>
									</button>
								</li>
							{/each}
						</ul>
					{/if}
				</aside>

				<main class="min-w-0">
					{#if !activeSlug}
						<EmptyState
							title="Select an app"
							description="Choose an app to inspect and edit, or register a new one below."
						/>
					{:else if appQuery.isPending}
						<p class="text-content-muted text-sm" role="status">Loading app details…</p>
					{:else if appQuery.isError}
						<div class="border-line rounded-md border p-4" role="alert">
							<p class="text-sm font-medium text-[var(--ld-danger)]">App details unavailable</p>
							<p class="text-content-muted mt-1 text-sm">{detailError}</p>
							<Button
								size="sm"
								variant="outline"
								class="mt-3"
								onclick={() => void appQuery.refetch()}
							>
								Try again
							</Button>
						</div>
					{:else if app}
						<section class="border-line rounded-md border p-4" aria-labelledby="edit-app-heading">
							<div class="flex flex-wrap items-start justify-between gap-2">
								<div>
									<h2 id="edit-app-heading" class="text-content text-base font-semibold">
										{app.display_name}
									</h2>
									<p class="text-content-muted font-code mt-1 text-xs">{app.slug} · {app.health}</p>
								</div>
								<Button
									variant="destructive"
									size="sm"
									disabled={!canManage || busy}
									title={!canManage ? 'You do not have permission to delete this app' : undefined}
									onclick={() => void openDeleteDialog()}
								>
									Delete app
								</Button>
							</div>

							<dl class="mt-4 grid gap-2 text-xs sm:grid-cols-2">
								<div>
									<dt class="text-content-muted">Declared command / URL</dt>
									<dd class="font-code mt-1 break-all">{app.command ?? app.url ?? 'None'}</dd>
								</div>
								<div>
									<dt class="text-content-muted">Declaration flags</dt>
									<dd class="mt-1">external: {app.external} · subdomain: {app.subdomain}</dd>
								</div>
							</dl>

							<form class="mt-5" onsubmit={submitUpdate}>
								<fieldset disabled={!canManage || busy} class="space-y-4">
									<legend class="text-content text-sm font-semibold">Edit app</legend>
									<div class="grid gap-4 sm:grid-cols-2">
										<label class="grid gap-1.5 text-sm" for="edit-display-name">
											<span class="text-content-muted">Display name</span>
											<Input
												id="edit-display-name"
												name="display_name"
												bind:value={editDraft.displayName}
												autocomplete="off"
											/>
										</label>
										<label class="grid gap-1.5 text-sm" for="edit-icon">
											<span class="text-content-muted">Icon</span>
											<Input
												id="edit-icon"
												name="icon"
												bind:value={editDraft.icon}
												placeholder="/icon.svg or a URL"
											/>
										</label>
									</div>

									<div class="grid gap-4 sm:grid-cols-2">
										<label class="grid gap-1.5 text-sm" for="edit-share-level">
											<span class="text-content-muted">Sharing</span>
											<select
												id="edit-share-level"
												name="share_level"
												class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
												bind:value={editDraft.shareLevel}
											>
												{#each APP_SHARING_LEVELS as level (level)}
													<option value={level}>{level}</option>
												{/each}
												{#if editDraft.shareLevel === 'unknown'}
													<option value="unknown" disabled>unknown (read-only)</option>
												{/if}
											</select>
											<span class="text-content-faint text-xs">
												Sharing is additive to workspace RBAC; the template cap and Update grant
												are checked by the server.
											</span>
										</label>
										<label class="grid gap-1.5 text-sm" for="edit-open-in">
											<span class="text-content-muted">Open in</span>
											<select
												id="edit-open-in"
												name="open_in"
												class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
												bind:value={editDraft.openIn}
											>
												{#each APP_OPEN_IN_VALUES as mode (mode)}
													<option value={mode}>{mode}</option>
												{/each}
												{#if editDraft.openIn === 'unknown'}
													<option value="unknown" disabled>unknown (read-only)</option>
												{/if}
											</select>
										</label>
									</div>

									<div class="grid gap-4 sm:grid-cols-2">
										<label class="grid gap-1.5 text-sm" for="edit-group">
											<span class="text-content-muted">Group</span>
											<Input
												id="edit-group"
												name="group"
												bind:value={editDraft.group}
												placeholder="Ungrouped"
											/>
											<span class="text-content-faint text-xs">Leave blank to clear the group.</span>
										</label>
										<label class="grid gap-1.5 text-sm" for="edit-enablement">
											<span class="text-content-muted">Enablement</span>
											<select
												id="edit-enablement"
												name="enabled"
												class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
												bind:value={editDraft.enablement}
											>
												<option value="unchanged">Keep current state</option>
												<option value="enabled">Enabled</option>
												<option value="disabled">Disabled</option>
											</select>
											<span class="text-content-faint text-xs">
												The response exposes health, so choose an explicit action only when changing it.
											</span>
										</label>
									</div>

									<label class="grid gap-1.5 text-sm" for="edit-tooltip">
										<span class="text-content-muted">Tooltip</span>
										<Input id="edit-tooltip" name="tooltip" bind:value={editDraft.tooltip} />
									</label>

									<label class="flex items-center gap-2 text-sm">
										<input
											type="checkbox"
											name="hidden"
											bind:checked={editDraft.hidden}
											class="border-line size-4 rounded"
										/>
										<span>Hidden from app tiles</span>
									</label>

									<fieldset class="border-line rounded-md border p-3">
										<legend class="text-content-muted px-1 text-sm">Healthcheck</legend>
										<label class="flex items-center gap-2 text-sm">
											<input
												type="checkbox"
												name="healthcheck_enabled"
												bind:checked={editDraft.healthcheck.enabled}
												class="border-line size-4 rounded"
											/>
											<span>Probe this app</span>
										</label>
										{#if editDraft.healthcheck.enabled}
											<div class="mt-3 grid gap-3 sm:grid-cols-3">
												<label class="grid gap-1.5 text-sm sm:col-span-3" for="edit-healthcheck-url">
													<span class="text-content-muted">Healthcheck URL</span>
													<Input
														id="edit-healthcheck-url"
														name="healthcheck_url"
														bind:value={editDraft.healthcheck.url}
														placeholder="/healthz"
													/>
												</label>
												<label class="grid gap-1.5 text-sm" for="edit-healthcheck-interval">
													<span class="text-content-muted">Interval (ms)</span>
													<Input
														id="edit-healthcheck-interval"
														name="healthcheck_interval_ms"
														inputmode="numeric"
														bind:value={editDraft.healthcheck.intervalMs}
													/>
												</label>
												<label class="grid gap-1.5 text-sm" for="edit-healthcheck-threshold">
													<span class="text-content-muted">Failure threshold</span>
													<Input
														id="edit-healthcheck-threshold"
														name="healthcheck_threshold"
														inputmode="numeric"
														bind:value={editDraft.healthcheck.threshold}
													/>
												</label>
											</div>
											<p class="text-content-faint mt-2 text-xs">
												Uncheck to clear the probe. Blank interval or threshold leaves the stored
												value unchanged; enter 60000 and 1 to restore the defaults.
											</p>
										{/if}
									</fieldset>
								</fieldset>
								{#if updateError}
									<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{updateError}</p>
								{/if}
								<div class="mt-4 flex justify-end">
									<Button
										type="submit"
										loading={updateMutation.isPending}
										disabled={!canManage || busy}
									>
										Save app changes
									</Button>
								</div>
							</form>
						</section>
					{/if}
				</main>
			</div>

			<details class="border-line mt-4 rounded-md border p-3">
				<summary class="text-action cursor-pointer text-sm font-medium">Register an app</summary>
				<form class="mt-4" onsubmit={submitCreate}>
					<fieldset disabled={!canManage || busy} class="space-y-4">
						<legend class="text-content text-sm font-semibold">New registration</legend>
						<p class="text-content-muted text-xs">
							New registrations start at owner sharing. Re-registering an existing slug refreshes the
							agent-declared fields but preserves user-managed sharing, grouping, and enablement. Set
							sharing, grouping, and enablement with the edit form. Header values are write-only and are
							not returned by the API.
						</p>
						<div class="grid gap-4 sm:grid-cols-2">
							<label class="grid gap-1.5 text-sm" for="create-slug">
								<span class="text-content-muted">Slug</span>
								<Input
									id="create-slug"
									name="slug"
									bind:value={createDraft.slug}
									maxlength={12}
									required
									autocomplete="off"
									autocapitalize="none"
									spellcheck="false"
								/>
								<span class="text-content-faint text-xs">
									1-12 lowercase letters, digits, or “-”; no leading or trailing dash.
								</span>
							</label>
							<label class="grid gap-1.5 text-sm" for="create-display-name">
								<span class="text-content-muted">Display name</span>
								<Input id="create-display-name" name="display_name" bind:value={createDraft.displayName} />
							</label>
						</div>
						<div class="grid gap-4 sm:grid-cols-2">
							<label class="grid gap-1.5 text-sm" for="create-icon">
								<span class="text-content-muted">Icon</span>
								<Input id="create-icon" name="icon" bind:value={createDraft.icon} />
							</label>
							<label class="grid gap-1.5 text-sm" for="create-tooltip">
								<span class="text-content-muted">Tooltip</span>
								<Input id="create-tooltip" name="tooltip" bind:value={createDraft.tooltip} />
							</label>
						</div>
						<div class="grid gap-4 sm:grid-cols-2">
							<label class="grid gap-1.5 text-sm" for="create-command">
								<span class="text-content-muted">Command (terminal apps)</span>
								<Input id="create-command" name="command" bind:value={createDraft.command} />
							</label>
							<label class="grid gap-1.5 text-sm" for="create-url">
								<span class="text-content-muted">URL</span>
								<Input id="create-url" name="url" bind:value={createDraft.url} />
							</label>
						</div>
						<div class="grid gap-4 sm:grid-cols-3">
							<label class="flex items-center gap-2 text-sm">
								<input
									type="checkbox"
									name="external"
									bind:checked={createDraft.external}
									class="border-line size-4 rounded"
								/>
								<span>External app</span>
							</label>
							<label class="flex items-center gap-2 text-sm">
								<input
									type="checkbox"
									name="subdomain"
									bind:checked={createDraft.subdomain}
									class="border-line size-4 rounded"
								/>
								<span>Subdomain app</span>
							</label>
							<label class="flex items-center gap-2 text-sm">
								<input
									type="checkbox"
									name="hidden"
									bind:checked={createDraft.hidden}
									class="border-line size-4 rounded"
								/>
								<span>Hidden from app tiles</span>
							</label>
						</div>
						<label class="grid max-w-sm gap-1.5 text-sm" for="create-open-in">
							<span class="text-content-muted">Open in</span>
							<select
								id="create-open-in"
								name="open_in"
								class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
								bind:value={createDraft.openIn}
							>
								{#each APP_OPEN_IN_VALUES as mode (mode)}
									<option value={mode}>{mode}</option>
								{/each}
							</select>
						</label>

						<fieldset class="border-line rounded-md border p-3">
							<legend class="text-content-muted px-1 text-sm">Healthcheck</legend>
							<label class="flex items-center gap-2 text-sm">
								<input
									type="checkbox"
									name="healthcheck_enabled"
									bind:checked={createDraft.healthcheck.enabled}
									class="border-line size-4 rounded"
								/>
								<span>Probe this app</span>
							</label>
							{#if createDraft.healthcheck.enabled}
								<div class="mt-3 grid gap-3 sm:grid-cols-3">
									<label class="grid gap-1.5 text-sm sm:col-span-3" for="create-healthcheck-url">
										<span class="text-content-muted">Healthcheck URL</span>
										<Input
											id="create-healthcheck-url"
											name="healthcheck_url"
											bind:value={createDraft.healthcheck.url}
											placeholder="/healthz"
										/>
									</label>
									<label class="grid gap-1.5 text-sm" for="create-healthcheck-interval">
										<span class="text-content-muted">Interval (ms)</span>
										<Input
											id="create-healthcheck-interval"
											name="healthcheck_interval_ms"
											inputmode="numeric"
											bind:value={createDraft.healthcheck.intervalMs}
										/>
									</label>
									<label class="grid gap-1.5 text-sm" for="create-healthcheck-threshold">
										<span class="text-content-muted">Failure threshold</span>
										<Input
											id="create-healthcheck-threshold"
											name="healthcheck_threshold"
											inputmode="numeric"
											bind:value={createDraft.healthcheck.threshold}
										/>
									</label>
								</div>
							{/if}
						</fieldset>

						<label class="grid gap-1.5 text-sm" for="create-headers">
							<span class="text-content-muted">Headers (JSON object, optional)</span>
							<textarea
								id="create-headers"
								name="headers"
								bind:value={createDraft.headers}
								rows="3"
								class="border-line bg-surface text-content font-code w-full resize-y rounded-md border px-3 py-2 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
								placeholder={'{"Authorization": "…"}'}
							></textarea>
							<span class="text-content-faint text-xs">
								Probe credentials are never echoed in app responses.
							</span>
						</label>
					</fieldset>
					{#if createError}
						<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{createError}</p>
					{/if}
					<div class="mt-4 flex justify-end">
						<Button
							type="submit"
							loading={createMutation.isPending}
							disabled={!canManage || busy}
						>
							Register app
						</Button>
					</div>
				</form>
			</details>
		{/if}

		{#if successMessage}
			<p class="mt-4 text-sm text-[var(--ld-success)]" role="status">{successMessage}</p>
		{/if}
	</div>
</div>

{#if app}
	<Dialog
		bind:open={deleteOpen}
		title={`Delete ${app.slug}?`}
		description="This soft-unregisters the app from the selected agent. Existing launch links will stop resolving."
	>
		<form
			onsubmit={(event) => {
				event.preventDefault();
				void confirmDelete();
			}}
		>
			<label class="flex flex-col gap-1.5" for="delete-app-confirmation">
				<span class="text-content-muted">
					Type the app slug <code class="font-code">{app.slug}</code> to confirm
				</span>
				<span bind:this={deleteConfirmField} class="contents">
					<Input
						id="delete-app-confirmation"
						bind:value={deleteName}
						autocomplete="off"
						autocapitalize="none"
						spellcheck="false"
						disabled={deleteMutation.isPending || !canManage}
					/>
				</span>
			</label>
			{#if deleteError}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">Delete failed: {deleteError}</p>
			{/if}
			<div class="mt-6 flex justify-end gap-2">
				<Button
					type="button"
					variant="outline"
					disabled={deleteMutation.isPending}
					onclick={() => (deleteOpen = false)}
				>
					Cancel
				</Button>
				<Button
					type="submit"
					variant="destructive"
					loading={deleteMutation.isPending}
					disabled={!deleteConfirmed || !canManage}
				>
					Confirm delete
				</Button>
			</div>
		</form>
	</Dialog>
{/if}
