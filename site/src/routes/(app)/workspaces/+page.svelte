<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { tick } from 'svelte';
	import Button from '$lib/components/ui/button.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import StatusChip from '$lib/components/status-chip.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { ApiError } from '$lib/api/client';
	import { createBuild } from '$lib/api/builds';
	import { workspaceKeys, workspacesQueryOptions } from '$lib/api/queries/workspaces';
	import {
		deleteWorkspace,
		favoriteWorkspace,
		unfavoriteWorkspace,
		type WorkspaceView,
	} from '$lib/api/workspaces';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';
	import { formatRelativeTime } from '$lib/time';
	import { withTemplateIdentity } from '$lib/template-identity';
	import { workspaceHref } from '$lib/urls';
	import {
		runWorkspaceBulkAction,
		workspacesForBulkAction,
		type BulkActionResult,
		type WorkspaceBulkAction,
	} from '$lib/workspace-bulk';
	import { bulkDeleteConfirmationMatches } from '$lib/workspace-delete';
	import {
		filterWorkspaces,
		isWorkspaceFilterActive,
		workspaceStatusChoices,
	} from '$lib/workspace-filter';
	import {
		canSelectWorkspace,
		pruneWorkspaceSelection,
		selectionIdsEqual,
		toggleSelectAllWorkspaces,
		toggleWorkspaceSelection,
		workspaceSelectionState,
	} from '$lib/workspace-selection';

	// The favorites toggle rides the server-side `favorites=true` filter (the
	// query key changes and the page refetches); search, status, and the
	// prebuild toggle stay client-side projections over the served page.
	let favoritesOnly = $state(false);
	const workspaces = createQuery(() => workspacesQueryOptions({ favorites: favoritesOnly }));
	const items = $derived(workspaces.data ?? []);
	const queryClient = useQueryClient();

	// Search, status, and the prebuild toggle all ride one client-side
	// projection: `GET /workspaces` ignores filters (spec 16 only paginates),
	// so they compose in `filterWorkspaces` instead of the query. They live
	// above QueryState on purpose — a filter that empties the table must keep
	// its own controls on screen so the caller can widen the view again.
	const hasPrebuilt = $derived(items.some((ws) => ws.is_prebuild));
	let search = $state('');
	let statusChoice = $state('');
	let hidePrebuilt = $state(false);
	const filterState = $derived({ query: search, status: statusChoice, hidePrebuilt });
	const filtering = $derived(isWorkspaceFilterActive(filterState));
	const statusChoices = $derived(workspaceStatusChoices(items));
	const visibleItems = $derived(filterWorkspaces(items, filterState));

	// Selection is an interaction context for the current filter projection. It
	// is cleared by the filter handlers below, and pruned again on every refetch
	// so a row that becomes denied or disappears cannot remain a hidden target.
	let selectedIds = $state<ReadonlySet<string>>(new Set());
	const selectedWorkspaces = $derived(
		items.filter((ws) => selectedIds.has(ws.id) && canSelectWorkspace(ws))
	);
	const selectionState = $derived(workspaceSelectionState(visibleItems, selectedIds));
	const startTargets = $derived(workspacesForBulkAction(selectedWorkspaces, 'start'));
	const stopTargets = $derived(workspacesForBulkAction(selectedWorkspaces, 'stop'));
	let selectAllCheckbox = $state<HTMLInputElement>();

	$effect(() => {
		const next = pruneWorkspaceSelection(items, selectedIds);
		if (!selectionIdsEqual(next, selectedIds)) selectedIds = next;
	});
	$effect(() => {
		if (selectAllCheckbox) {
			selectAllCheckbox.indeterminate = selectionState.some && !selectionState.all;
		}
	});

	let bulkBusy = $state(false);
	let bulkResults = $state<BulkActionResult<WorkspaceView>[]>([]);
	let lastBulkAction = $state<WorkspaceBulkAction | null>(null);
	let confirmationOpen = $state(false);
	let confirmationAction = $state<WorkspaceBulkAction | null>(null);
	let confirmationTargets = $state<WorkspaceView[]>([]);
	let deleteConfirmation = $state('');
	let deleteConfirmField = $state<HTMLSpanElement>();

	const confirmationTitle = $derived.by(() => {
		const count = confirmationTargets.length;
		const noun = count === 1 ? 'workspace' : 'workspaces';
		if (confirmationAction === 'delete') return `Delete ${count} ${noun}?`;
		if (confirmationAction === 'start') return `Start ${count} ${noun}?`;
		if (confirmationAction === 'stop') return `Stop ${count} ${noun}?`;
		return 'Workspace action';
	});
	const confirmationDescription = $derived.by(() => {
		const count = confirmationTargets.length;
		const noun = count === 1 ? 'workspace' : 'workspaces';
		if (confirmationAction === 'delete') {
			return `Deletion queues a tear-down build for ${count} ${noun}. This cannot be undone from here.`;
		}
		if (confirmationAction === 'start') {
			return `Start ${count} stopped ${noun}? Only the listed workspaces will be started.`;
		}
		if (confirmationAction === 'stop') {
			return `Stop ${count} running ${noun}? Only the listed workspaces will be stopped; running processes and active sessions will be disconnected.`;
		}
		return '';
	});
	const deleteConfirmationValid = $derived(
		bulkDeleteConfirmationMatches(deleteConfirmation, confirmationTargets)
	);
	const bulkSucceeded = $derived(bulkResults.filter((result) => result.ok).length);
	const bulkFailed = $derived(bulkResults.filter((result) => !result.ok).length);
	const bulkActionName = $derived(
		lastBulkAction === 'start'
			? 'Start'
			: lastBulkAction === 'stop'
				? 'Stop'
				: lastBulkAction === 'delete'
					? 'Delete'
					: 'Bulk action'
	);

	function clearSelection(): void {
		selectedIds = new Set();
	}

	function handleFilterChange(): void {
		clearSelection();
		bulkResults = [];
		lastBulkAction = null;
	}

	function clearFilters(): void {
		search = '';
		statusChoice = '';
		hidePrebuilt = false;
		favoritesOnly = false;
		handleFilterChange();
	}

	function toggleRowSelection(ws: WorkspaceView): void {
		if (bulkBusy || !canSelectWorkspace(ws)) return;
		selectedIds = toggleWorkspaceSelection(selectedIds, ws);
		bulkResults = [];
		lastBulkAction = null;
	}

	function toggleAllSelection(): void {
		if (bulkBusy) return;
		selectedIds = toggleSelectAllWorkspaces(visibleItems, selectedIds);
		bulkResults = [];
		lastBulkAction = null;
	}

	async function openBulkConfirmation(action: WorkspaceBulkAction): Promise<void> {
		if (bulkBusy) return;
		const targets = workspacesForBulkAction(selectedWorkspaces, action);
		if (targets.length === 0) return;
		confirmationTargets = targets;
		confirmationAction = action;
		deleteConfirmation = '';
		bulkResults = [];
		confirmationOpen = true;
		await tick();
		if (action === 'delete') deleteConfirmField?.querySelector('input')?.focus();
	}

	function closeBulkConfirmation(): void {
		confirmationOpen = false;
		deleteConfirmation = '';
	}

	async function confirmBulkAction(): Promise<void> {
		const action = confirmationAction;
		const targets = confirmationTargets;
		if (!action || targets.length === 0 || bulkBusy) return;
		if (action === 'delete' && !bulkDeleteConfirmationMatches(deleteConfirmation, targets)) {
			return;
		}

		bulkBusy = true;
		lastBulkAction = action;
		bulkResults = [];
		try {
			const results = await runWorkspaceBulkAction(targets, async (ws) => {
				if (action === 'delete') await deleteWorkspace(ws.id);
				else await createBuild(ws.id, { transition: action });
			});
			bulkResults = results;
			// Successful rows leave the selection; failed rows remain available for
			// a deliberate retry while the per-item report explains what happened.
			selectedIds = new Set(
				results.filter((result) => !result.ok).map((result) => result.workspace.id)
			);
			confirmationOpen = false;
			try {
				await queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
			} catch {
				// The action report is already accurate; a refresh failure must not
				// turn successful or failed mutations into a second batch.
			}
		} catch (error) {
			// The worker normally captures every item error. Keep this outer guard
			// honest if the runner itself fails before producing its report.
			const message = error instanceof Error ? error.message : String(error);
			bulkResults = targets.map((workspace) => ({
				workspace,
				ok: false,
				error: message || 'The request failed.',
			}));
			selectedIds = new Set(targets.map((workspace) => workspace.id));
			confirmationOpen = false;
		} finally {
			bulkBusy = false;
			deleteConfirmation = '';
		}
	}

	// Row stars toggle the server-side flag directly; a refused toggle (403/404)
	// stays visible until the next interaction instead of silently reverting.
	let favoriteBusyId = $state<string | null>(null);
	let favoriteError = $state<string | null>(null);

	async function toggleFavorite(ws: WorkspaceView): Promise<void> {
		if (ws.can_update === false || bulkBusy) return;
		favoriteError = null;
		favoriteBusyId = ws.id;
		try {
			if (ws.favorite) await unfavoriteWorkspace(ws.id);
			else await favoriteWorkspace(ws.id);
			await queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
		} catch (error) {
			favoriteError =
				error instanceof ApiError
					? error.message
					: error instanceof Error
						? error.message
						: String(error);
		} finally {
			favoriteBusyId = null;
		}
	}

	// A 404 on this list route means the workspaces router is not mounted yet
	// (a mounted list answers 200 even when empty), so it reads as the honest
	// control-plane state, not "nothing found".
	// Named away from `state`: a local `state` binding makes the compiler
	// read the `$state` rune as a store subscription to it.
	const presentation = $derived(errorPresentation(workspaces.error, true));
	const unavailable = $derived(presentation.kind === 'unavailable');
	const errorTitle = $derived(unavailable ? CONTROL_PLANE_TITLE : 'Workspaces unavailable');
	const errorDescription = $derived(
		unavailable ? CONTROL_PLANE_DESCRIPTION : presentation.description
	);

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Workspaces</h1>
		<p class="text-content-muted text-sm">Your development environments on this deployment.</p>
	</div>
	<Button onclick={() => void goto(resolve('/(app)/workspaces/new'))}>New workspace</Button>
</div>

{#if items.length > 0 || favoritesOnly}
	<div class="mb-4 flex flex-wrap items-center gap-x-4 gap-y-2">
		<form
			class="flex flex-wrap items-center gap-2"
			onsubmit={(event) => {
				event.preventDefault();
			}}
		>
			<label class="w-64">
				<span class="sr-only">Search workspaces</span>
				<Input
					name="q"
					bind:value={search}
					oninput={handleFilterChange}
					disabled={bulkBusy}
					autocomplete="off"
					placeholder="Search name, owner, template"
				/>
			</label>
			<div class="flex items-center gap-2">
				<span class="text-content-muted text-sm" id="workspace-status-filter-label">Status</span>
				<select
					class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
					name="status"
					aria-labelledby="workspace-status-filter-label"
					bind:value={statusChoice}
					onchange={handleFilterChange}
					disabled={bulkBusy}
				>
					<option value="">All statuses</option>
					{#each statusChoices as choice (choice)}
						<option value={choice}>{choice}</option>
					{/each}
				</select>
			</div>
			{#if hasPrebuilt}
				<label class="text-content-muted flex items-center gap-2 text-sm">
					<input
						type="checkbox"
						class="accent-[var(--ld-action)]"
						bind:checked={hidePrebuilt}
						onchange={handleFilterChange}
						disabled={bulkBusy}
					/>
					Hide prebuilt pool members
				</label>
			{/if}
			<label class="text-content-muted flex items-center gap-2 text-sm">
				<input
					type="checkbox"
					class="accent-[var(--ld-action)]"
					bind:checked={favoritesOnly}
					onchange={handleFilterChange}
					disabled={bulkBusy}
				/>
				Favorites only
			</label>
			{#if filtering || favoritesOnly}
				<Button variant="ghost" size="sm" onclick={clearFilters} disabled={bulkBusy}>
					Clear filters
				</Button>
				<p class="text-content-faint text-xs" role="status">
					{#if favoritesOnly && !filtering}
						Showing favorited workspaces only
					{:else}
						Showing {visibleItems.length} of {items.length}
					{/if}
				</p>
			{/if}
		</form>
	</div>
{/if}

{#if bulkResults.length > 0}
	<section class="border-line mb-4 rounded-md border p-3" aria-label="Bulk action results">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<p
				class={bulkFailed > 0 ? 'text-sm text-[var(--ld-danger)]' : 'text-content text-sm'}
				role={bulkFailed > 0 ? 'alert' : 'status'}
			>
				{bulkActionName} finished: {bulkSucceeded} succeeded, {bulkFailed} failed.
			</p>
			<Button
				variant="ghost"
				size="sm"
				onclick={() => {
					bulkResults = [];
					lastBulkAction = null;
				}}
			>
				Dismiss
			</Button>
		</div>
		<ul class="mt-2 space-y-1 text-sm">
			{#each bulkResults as result (result.workspace.id)}
				<li class="flex flex-wrap gap-x-2">
					<span class="text-content font-medium">{result.workspace.name}</span>
					{#if result.ok}
						<span class="text-[var(--ld-success)]">Succeeded</span>
					{:else}
						<span class="text-[var(--ld-danger)]">
							Failed: {result.error ?? 'The request failed.'}
						</span>
					{/if}
				</li>
			{/each}
		</ul>
	</section>
{/if}

<QueryState
	pending={workspaces.isPending}
	error={workspaces.error}
	hasData={Boolean(workspaces.data)}
	empty={visibleItems.length === 0}
	loadingText="Loading workspaces…"
	loadingVariant="table"
	loadingRows={6}
	onRetry={() => void workspaces.refetch()}
	{errorTitle}
	{errorDescription}
	notFoundTitle={errorTitle}
	notFoundDescription={errorDescription}
	emptyTitle={filtering || favoritesOnly ? 'No matching workspaces' : 'No results'}
	emptyDescription={filtering || favoritesOnly
		? favoritesOnly && !filtering
			? 'No favorited workspaces yet. Star a workspace to pin it here.'
			: 'No workspace matches the current search and filters.'
		: undefined}
	actionHref={filtering || favoritesOnly ? undefined : '/workspaces/new'}
	actionLabel={filtering || favoritesOnly ? undefined : 'New workspace'}
>
	{#if selectedWorkspaces.length > 0}
		<div
			class="border-line mb-4 flex flex-wrap items-center gap-3 rounded-md border p-3"
			role="region"
			aria-label="Bulk workspace actions"
		>
			<p class="text-content-muted text-sm">
				<strong class="text-content">{selectedWorkspaces.length}</strong>
				selected {selectedWorkspaces.length === 1 ? 'workspace' : 'workspaces'}
			</p>
			<div class="flex flex-wrap items-center gap-2">
				<Button
					variant="outline"
					size="sm"
					disabled={bulkBusy || startTargets.length === 0}
					onclick={() => void openBulkConfirmation('start')}
				>
					Start
				</Button>
				<Button
					variant="outline"
					size="sm"
					disabled={bulkBusy || stopTargets.length === 0}
					onclick={() => void openBulkConfirmation('stop')}
				>
					Stop
				</Button>
				<Button
					variant="destructive"
					size="sm"
					disabled={bulkBusy}
					onclick={() => void openBulkConfirmation('delete')}
				>
					Delete…
				</Button>
			</div>
			<Button variant="ghost" size="sm" disabled={bulkBusy} onclick={clearSelection}>
				Clear selection
			</Button>
		</div>
	{/if}
	{#if favoriteError}
		<div class="mb-4 rounded-md border border-[var(--ld-danger)] p-3" role="alert">
			<p class="text-sm font-medium text-[var(--ld-danger)]">Favorite update failed</p>
			<p class="text-content-muted mt-1 text-sm">{favoriteError}</p>
		</div>
	{/if}
	<Table>
		<caption class="sr-only">Your development workspaces</caption>
		<thead>
			<tr>
				<th class={`${thClass} w-10`}>
					<input
						bind:this={selectAllCheckbox}
						type="checkbox"
						class="size-4 accent-[var(--ld-action)] focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
						aria-label="Select all filtered workspaces"
						aria-checked={selectionState.all ? true : selectionState.some ? 'mixed' : false}
						checked={selectionState.all}
						disabled={bulkBusy || selectionState.eligibleCount === 0}
						onchange={toggleAllSelection}
					/>
				</th>
				<th class={thClass}><span class="sr-only">Favorite</span></th>
				<th class={thClass}>Name</th>
				<th class={thClass}>Owner</th>
				<th class={thClass}>Template</th>
				<th class={thClass}>Status</th>
				<th class={thClass}>Updated</th>
			</tr>
		</thead>
		<tbody>
			{#each visibleItems as ws (ws.id)}
				{@const updated = ws.latest_build?.updated_at ?? ws.updated_at}
				{@const updatedTime = formatRelativeTime(updated)}
				<tr>
					<td class={`${tdClass} w-10`}>
						<input
							type="checkbox"
							class="size-4 accent-[var(--ld-action)] focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50"
							aria-label={`Select workspace ${ws.name}`}
							checked={canSelectWorkspace(ws) && selectedIds.has(ws.id)}
							disabled={bulkBusy || !canSelectWorkspace(ws)}
							title={ws.can_update === false
								? 'You do not have permission to update this workspace'
								: !canSelectWorkspace(ws)
									? 'This workspace is transitioning'
									: undefined}
							onchange={() => toggleRowSelection(ws)}
						/>
					</td>
					<td class={`${tdClass} w-8 pr-0`}>
						<button
							type="button"
							class="text-content-faint hover:text-content rounded p-1 leading-none transition-colors focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50"
							aria-pressed={ws.favorite}
							aria-label={ws.favorite ? `Unfavorite ${ws.name}` : `Favorite ${ws.name}`}
							title={ws.can_update === false
								? 'You do not have permission to update this workspace'
								: ws.favorite
									? 'Remove from favorites'
									: 'Add to favorites'}
							disabled={favoriteBusyId === ws.id || ws.can_update === false || bulkBusy}
							onclick={() => void toggleFavorite(ws)}
						>
							{ws.favorite ? '★' : '☆'}
						</button>
					</td>
					<td class={tdClass}>
						<a
							class="text-action font-medium hover:underline"
							href={resolve(workspaceHref({ owner: ws.owner.username, workspace: ws.name }))}
						>
							{ws.name}
						</a>
						{#if ws.is_prebuild}
							<span
								class="text-content-faint border-line ml-2 rounded border px-1.5 py-0.5 text-xs"
							>
								prebuilt
							</span>
						{/if}
					</td>
					<td class={tdClass}>@{ws.owner.username}</td>
					<td class={tdClass}>
						<!-- Workspace rows know the exact template row, so the
						     name-addressed link carries its organization (and
						     id) instead of letting the route re-guess. -->
						<a
							class="text-content-muted hover:text-content"
							href={withTemplateIdentity(
								resolve('/(app)/templates/[name]', { name: ws.template_name }),
								ws.organization_id,
								ws.template_id
							)}
						>
							{ws.template_name}
						</a>
					</td>
					<td class={tdClass}>
						<StatusChip status={ws.status} />
						{#if ws.dormant_at}
							<span class="text-content-faint ml-2 text-xs">dormant</span>
						{:else if ws.deleting_at}
							<span class="text-content-faint ml-2 text-xs">deletion queued</span>
						{/if}
					</td>
					<td class={`${tdClass} text-content-muted`}>
						{#if updatedTime}
							<time datetime={updatedTime.datetime} title={updatedTime.title}>
								{updatedTime.label}
							</time>
						{:else}
							{updated}
						{/if}
					</td>
				</tr>
			{/each}
		</tbody>
	</Table>
</QueryState>

{#if confirmationAction}
	<Dialog
		bind:open={confirmationOpen}
		title={confirmationTitle}
		description={confirmationDescription}
	>
		<ul class="border-line mb-4 max-h-48 space-y-1 overflow-y-auto rounded-md border p-3">
			{#each confirmationTargets as ws (ws.id)}
				<li class="text-content font-medium">{ws.name}</li>
			{/each}
		</ul>
		<form
			onsubmit={(event) => {
				event.preventDefault();
				void confirmBulkAction();
			}}
		>
			{#if confirmationAction === 'delete'}
				<label class="flex flex-col gap-1.5">
					<span class="text-content-muted">
						{#if confirmationTargets.length === 1}
							Type the workspace name <code>{confirmationTargets[0]?.name}</code> to confirm
						{:else}
							Type <strong>{confirmationTargets.length}</strong> to confirm deletion of these workspaces
						{/if}
					</span>
					<span bind:this={deleteConfirmField} class="contents">
						<Input
							name="delete-confirmation"
							bind:value={deleteConfirmation}
							autocomplete="off"
							autocapitalize="none"
							spellcheck="false"
							disabled={bulkBusy}
						/>
					</span>
				</label>
			{/if}
			<div class="mt-6 flex justify-end gap-2">
				<Button type="button" variant="outline" disabled={bulkBusy} onclick={closeBulkConfirmation}>
					Cancel
				</Button>
				<Button
					type="submit"
					variant={confirmationAction === 'delete' ? 'destructive' : 'default'}
					loading={bulkBusy}
					disabled={confirmationAction === 'delete' && !deleteConfirmationValid}
				>
					{confirmationAction === 'delete'
						? `Delete ${confirmationTargets.length} ${confirmationTargets.length === 1 ? 'workspace' : 'workspaces'}`
						: confirmationAction === 'start'
							? 'Start workspaces'
							: 'Stop workspaces'}
				</Button>
			</div>
		</form>
	</Dialog>
{/if}
