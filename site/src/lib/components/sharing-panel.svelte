<!--
Sharing panel: list/add/update/remove user & group ACL grants against
`{GET,PUT,DELETE} /{workspaces|templates}/{id}/permissions` (see
`$lib/api/sharing`). Shared by the workspace settings sharing page and the
template settings permissions page. Editing requires the server's
caller-specific `can_manage` flag; every mutation re-renders from the
fresh `PermissionsView` the API returns, so the list never drifts from
what the server accepted.

Principal discovery is lane-specific: the template lane reads the scoped,
update-gated `GET /templates/{id}/permissions/principals` endpoint (bounded
search/pagination, restricted projection, template-organization scope — no
general user/group directory reads), while the workspace lane keeps the
general user search and organization group list that predate it.
-->
<script lang="ts">
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import { page } from '$app/stores';
	import {
		deletePermissionMutationOptions,
		eligiblePrincipalsQueryOptions,
		permissionsQueryOptions,
		putPermissionMutationOptions,
		type SharingResource
	} from '$lib/api/queries/sharing';
	import { groupsQueryOptions } from '$lib/api/queries/directories';
	import { listUsers } from '$lib/api/users';
	import type { Group, User } from '$lib/api/types.gen';
	import {
		actionLabel,
		grantCovers,
		isAllActions,
		type PermissionGrant,
		type PermissionsView,
		type PrincipalType,
	} from '$lib/api/sharing';
	import Button from '$lib/components/ui/button.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { ApiError } from '$lib/api/client';
	import { reactiveQuery } from '$lib/query.svelte';
	import { SvelteSet } from 'svelte/reactivity';

	interface Props {
		/** Which sharing lane this panel drives. */
		resource: SharingResource;
		/** Resource row id; the panel is inert until it is set. */
		id: string | undefined;
		/** Organization the resource lives in; bounds principal search. */
		organizationId: string | undefined;
		/** Human name shown in messages ("dev", "docker"). */
		resourceName: string;
		/** Noun for the resource, lowercase ("workspace" | "template"). */
		noun: string;
	}

	let { resource, id, organizationId, resourceName, noun }: Props = $props();

	const queryClient = useQueryClient();
	const me = $derived($page.data.me as User | null | undefined);

	const permissions = reactiveQuery(() => permissionsQueryOptions(resource, id));

	// The template lane enumerates grant targets through the scoped
	// eligible-principals endpoint, so the general organization group list
	// stays disabled there: a template permissions page must not depend on
	// directory reads the caller may not hold.
	const usesScopedDiscovery = $derived(resource === 'template');
	const groups = reactiveQuery(() => ({
		...groupsQueryOptions(organizationId),
		enabled: !usesScopedDiscovery && Boolean(organizationId),
	}));

	// ------------------------------------------------------------------ state
	let principalType = $state<PrincipalType>('user');
	let searchTerm = $state('');
	let submittedSearch = $state('');
	let selected = $state<{ type: PrincipalType; id: string; name: string } | null>(null);
	const chosenActions = new SvelteSet<string>();
	let busyGrant = $state<string | null>(null); // "type:id" while a row mutation runs
	let confirmRemove = $state<PermissionGrant | null>(null);
	let removeOpen = $state(false);
	let formError = $state<string | null>(null);

	// Template picker source: one bounded page of the restricted projection.
	// The query stays idle until the view confirms the caller can manage
	// (the picker is hidden otherwise) so discovery never fires unasked.
	const principals = reactiveQuery(() =>
		eligiblePrincipalsQueryOptions({
			templateId: id,
			kind: principalType,
			q: submittedSearch.trim(),
			enabled: usesScopedDiscovery && (permissions.data?.can_manage ?? false),
		})
	);

	const availableActions = $derived(permissions.data?.available_actions ?? []);
	const grants = $derived(permissions.data?.grants ?? []);

	// Workspace-lane user search: server-side (q + organization + active
	// only, mirroring who is actually eligible). The template lane replaces
	// this with the scoped `principals` query above.
	let usersPage = $state<{ items: User[]; loading: boolean; error: string | null }>({
		items: [],
		loading: false,
		error: null,
	});
	$effect(() => {
		const q = submittedSearch.trim();
		const kind = principalType;
		const organization = organizationId;
		if (usesScopedDiscovery || kind !== 'user' || !q || !organization) {
			usersPage = { items: [], loading: false, error: null };
			return;
		}
		let cancelled = false;
		// Never read `usersPage` here: writing state that the same effect
		// reads would re-run it forever (and cancel every in-flight search).
		usersPage = { items: [], loading: true, error: null };
		void listUsers({ q, organization_id: organization, status: 'active', limit: 10 })
			.then((page) => {
				if (!cancelled) usersPage = { items: page.items, loading: false, error: null };
			})
			.catch(() => {
				if (!cancelled) usersPage = { items: [], loading: false, error: 'User search failed.' };
			});
		return () => {
			cancelled = true;
		};
	});

	// One candidate shape feeds the picker in every lane, so the list below
	// renders users and groups uniformly regardless of their source.
	interface Candidate {
		type: PrincipalType;
		id: string;
		name: string;
		display_name: string;
	}
	const userCandidates = $derived<Candidate[]>(
		usersPage.items
			.filter((user) => user.id !== me?.id)
			.map((user) => ({ type: 'user', id: user.id, name: user.username, display_name: user.name }))
	);
	const groupCandidates = $derived<Candidate[]>(
		(groups.data ?? [])
			.filter((group) => {
				const q = submittedSearch.trim().toLowerCase();
				return (
					!q || group.name.toLowerCase().includes(q) || group.display_name.toLowerCase().includes(q)
				);
			})
			.map((group) => ({ type: 'group', id: group.id, name: group.name, display_name: group.display_name }))
	);
	// Every discovery row satisfies the server's grant-eligibility rule;
	// the caller's own user row is skipped like the workspace picker does.
	const discoveryCandidates = $derived<Candidate[]>(
		(principals.data?.items ?? [])
			.filter(
				(principal) =>
					!(principal.principal_type === 'user' && principal.principal_id === me?.id)
			)
			.map((principal) => ({
				type: principal.principal_type,
				id: principal.principal_id,
				name: principal.name,
				display_name: principal.display_name
			}))
	);
	const candidates = $derived<Candidate[]>(
		usesScopedDiscovery
			? discoveryCandidates
			: principalType === 'user'
				? userCandidates
				: groupCandidates
	);
	const grantedIds = $derived(
		new Set(grants.map((grant) => `${grant.principal_type}:${grant.principal_id}`))
	);

	const putMutation = createMutation(() => putPermissionMutationOptions(resource, id, queryClient));
	const deleteMutation = createMutation(() =>
		deletePermissionMutationOptions(resource, id, queryClient)
	);
	const mutationError = $derived(putMutation.error ?? deleteMutation.error ?? null);
	const anyBusy = $derived(putMutation.isPending || deleteMutation.isPending);

	function message(error: unknown): string {
		if (error instanceof ApiError) return error.message;
		return error instanceof Error ? error.message : 'The request failed.';
	}

	function grantKey(grant: PermissionGrant): string {
		return `${grant.principal_type}:${grant.principal_id}`;
	}

	// ------------------------------------------------------------------ adding
	function pick(candidate: { type: PrincipalType; id: string; name: string }) {
		selected = candidate;
		chosenActions.clear();
		formError = null;
	}

	function toggleChosen(action: string) {
		if (chosenActions.has(action)) chosenActions.delete(action);
		else chosenActions.add(action);
	}

	async function submitGrant() {
		formError = null;
		if (!selected) {
			formError = 'Pick a user or group first.';
			return;
		}
		if (chosenActions.size === 0) {
			formError = 'Select at least one action to grant.';
			return;
		}
		try {
			await putMutation.mutateAsync({
				principal_type: selected.type,
				principal_id: selected.id,
				actions: availableActions.filter((action) => chosenActions.has(action)),
			});
			selected = null;
			chosenActions.clear();
			searchTerm = '';
			submittedSearch = '';
		} catch (error) {
			formError = message(error);
		}
	}

	// ------------------------------------------------------------- row updates
	/** Toggle one action on an existing row: add via PUT (replace with the
	 *  union), remove via a targeted DELETE (never requires holding the
	 *  removed action). */
	async function toggleRowAction(grant: PermissionGrant, action: string) {
		const key = grantKey(grant);
		busyGrant = key;
		const current = availableActions.filter((a) => grantCovers(grant.actions, a));
		const has = grantCovers(grant.actions, action);
		try {
			if (has) {
				await deleteMutation.mutateAsync({
					principal_type: grant.principal_type,
					principal_id: grant.principal_id,
					actions: [action],
				});
			} else {
				await putMutation.mutateAsync({
					principal_type: grant.principal_type,
					principal_id: grant.principal_id,
					actions: [...current, action],
				});
			}
		} catch (error) {
			formError = message(error);
		} finally {
			busyGrant = null;
		}
	}

	async function removeGrant(grant: PermissionGrant) {
		const key = grantKey(grant);
		busyGrant = key;
		try {
			await deleteMutation.mutateAsync({
				principal_type: grant.principal_type,
				principal_id: grant.principal_id,
			});
			if (selected?.type === grant.principal_type && selected.id === grant.principal_id) {
				selected = null;
			}
		} catch (error) {
			formError = message(error);
		} finally {
			busyGrant = null;
			confirmRemove = null;
			removeOpen = false;
		}
	}

	function searchInput(event: Event) {
		searchTerm = (event.target as HTMLInputElement).value;
		// Reset the picked candidate when the query changes under it.
		if (submittedSearch !== searchTerm.trim()) submittedSearch = searchTerm.trim();
	}
</script>

{#if permissions.isPending && id}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading sharing…</p>
{:else if permissions.isError}
	<div class="mt-5">
		<EmptyState
			title="Sharing unavailable"
			description={permissions.error?.message ?? `Could not load ${noun} sharing.`}
		/>
	</div>
{:else if permissions.data}
	{@const view = permissions.data satisfies PermissionsView}

	<p class="text-content-muted mt-4 text-sm">
		Who else can act on <span class="font-medium">{resourceName}</span>. The
		{noun} owner always has full control; organization administrators can manage these settings. Grants
		only apply to people inside this organization.
	</p>

	{#if !view.can_manage}
		<p class="border-line bg-canvas text-content-muted mt-4 rounded-md border px-3 py-2 text-sm">
			You can view these permissions but not change them: managing sharing requires the owner of
			this {noun} or a role with the share permission.
		</p>
	{/if}

	{#if mutationError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			{message(mutationError)}
		</p>
	{/if}

	<!-- Existing grants -->
	<section class="mt-5" aria-label="Current permissions">
		{#if grants.length === 0}
			<EmptyState
				title="No shared access yet"
				description="Only the {noun} owner{view.can_manage
					? ' and organization admins'
					: ''} can use it right now."
			/>
		{:else}
			<ul class="flex flex-col gap-3">
				{#each grants as grant (grantKey(grant))}
					{@const alias = isAllActions(grant.actions)}
					<li class="border-line rounded-lg border p-4">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<div class="flex min-w-0 items-center gap-2">
								<span
									class="border-line shrink-0 rounded border px-1.5 py-0.5 text-xs tracking-wide uppercase"
								>
									{grant.principal_type}
								</span>
								<span class="truncate text-sm font-medium">
									{grant.principal_display_name || grant.principal_name}
								</span>
								{#if grant.principal_display_name}
									<span class="text-content-muted truncate text-sm">@{grant.principal_name}</span>
								{/if}
							</div>
							{#if view.can_manage}
								<Button
									variant="ghost"
									size="sm"
									loading={busyGrant === grantKey(grant)}
									disabled={anyBusy}
									onclick={() => {
										confirmRemove = grant;
										removeOpen = true;
									}}
								>
									Remove
								</Button>
							{/if}
						</div>
						{#if alias}
							<p class="text-content-muted mt-2 text-sm">
								All actions (legacy grant). Remove and re-add explicit actions to narrow this entry.
							</p>
						{:else}
							<div class="mt-3 flex flex-wrap gap-x-4 gap-y-2">
								{#each availableActions as action (action)}
									<label
										class="flex items-center gap-1.5 text-sm"
										class:pointer-events-none={!view.can_manage || busyGrant === grantKey(grant)}
									>
										<input
											type="checkbox"
											class="size-4 accent-[var(--ld-action)]"
											checked={grantCovers(grant.actions, action)}
											disabled={!view.can_manage || anyBusy || busyGrant === grantKey(grant)}
											onchange={() => toggleRowAction(grant, action)}
										/>
										{actionLabel(action)}
									</label>
								{/each}
							</div>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</section>

	<!-- Add / update a grant -->
	{#if view.can_manage}
		<section class="border-line mt-6 rounded-lg border p-4" aria-label="Grant access">
			<h3 class="text-content text-sm font-semibold">Grant access</h3>

			<div class="mt-3 flex gap-2" role="group" aria-label="Principal type">
				{#each ['user', 'group'] as kind (kind)}
					<Button
						variant={principalType === kind ? 'default' : 'secondary'}
						size="sm"
						onclick={() => {
							principalType = kind as PrincipalType;
							submittedSearch = '';
							searchTerm = '';
							selected = null;
						}}
					>
						{kind === 'user' ? 'User' : 'Group'}
					</Button>
				{/each}
			</div>

			<form
				class="mt-3"
				onsubmit={(event) => {
					event.preventDefault();
					submittedSearch = searchTerm.trim();
				}}
			>
				<label class="sr-only" for="sharing-search">Search {principalType}s</label>
				<div class="flex gap-2">
					<Input
						id="sharing-search"
						placeholder={principalType === 'user'
							? 'Search people in this organization…'
							: 'Filter organization groups…'}
						value={searchTerm}
						oninput={searchInput}
						autocomplete="off"
					/>
					<Button type="submit" variant="secondary" disabled={!searchTerm.trim()}>Search</Button>
				</div>
			</form>

			{#if usesScopedDiscovery}
				<!-- Template lane: bounded first page from the scoped picker;
				     narrowing happens through the search above. -->
				{#if principals.isPending}
					<p class="text-content-muted mt-3 text-sm" role="status">Searching…</p>
				{:else if principals.isError}
					<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
						{message(principals.error)}
					</p>
				{:else if candidates.length === 0}
					<p class="text-content-muted mt-3 text-sm">
						{principalType === 'user'
							? submittedSearch
								? `No active users in this organization match “${submittedSearch}”.`
								: `This organization has no other active users to share with.`
							: submittedSearch
								? `No groups match “${submittedSearch}”.`
								: 'This organization has no groups yet.'}
					</p>
				{:else}
					<ul class="mt-3 flex flex-col gap-1">
						{#each candidates as candidate (`${candidate.type}:${candidate.id}`)}
							{@const already = grantedIds.has(`${candidate.type}:${candidate.id}`)}
							<li>
								<button
									type="button"
									class="hover:bg-canvas flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-sm disabled:opacity-50"
									disabled={selected?.id === candidate.id && selected.type === candidate.type}
									onclick={() => pick({ type: candidate.type, id: candidate.id, name: candidate.name })}
								>
									<span class="truncate">
										{candidate.display_name || candidate.name}
										<span class="text-content-muted">@{candidate.name}</span>
									</span>
									<span class="text-content-muted shrink-0 text-xs">
										{selected?.id === candidate.id && selected.type === candidate.type
											? 'Selected'
											: already
												? 'Already shared — pick to replace'
												: 'Select'}
									</span>
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			{:else if submittedSearch || principalType === 'group'}
				{#if principalType === 'user' && usersPage.loading}
					<p class="text-content-muted mt-3 text-sm" role="status">Searching…</p>
				{:else if principalType === 'user' && usersPage.error}
					<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{usersPage.error}</p>
				{:else if principalType === 'user' && candidates.length === 0 && submittedSearch}
					<p class="text-content-muted mt-3 text-sm">
						No active users in this organization match “{submittedSearch}”.
					</p>
				{:else if principalType === 'group' && candidates.length === 0}
					<p class="text-content-muted mt-3 text-sm">
						{submittedSearch
							? `No groups match “${submittedSearch}”.`
							: 'This organization has no groups yet.'}
					</p>
				{:else}
					<ul class="mt-3 flex flex-col gap-1">
						{#each candidates as candidate (`${candidate.type}:${candidate.id}`)}
							{@const already = grantedIds.has(`${candidate.type}:${candidate.id}`)}
							<li>
								<button
									type="button"
									class="hover:bg-canvas flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-sm disabled:opacity-50"
									disabled={selected?.id === candidate.id && selected.type === candidate.type}
									onclick={() => pick({ type: candidate.type, id: candidate.id, name: candidate.name })}
								>
									<span class="truncate">
										{candidate.display_name || candidate.name}
										<span class="text-content-muted">@{candidate.name}</span>
									</span>
									<span class="text-content-muted shrink-0 text-xs">
										{selected?.id === candidate.id && selected.type === candidate.type
											? 'Selected'
											: already
												? 'Already shared — pick to replace'
												: 'Select'}
									</span>
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			{/if}

			{#if selected}
				<fieldset class="mt-4">
					<legend class="text-content text-sm font-medium">
						Actions for {selected.name}
					</legend>
					<p class="text-content-muted mt-1 text-xs">
						Selecting replaces this {selected.type}’s current actions when saved.
					</p>
					<div class="mt-2 flex flex-wrap gap-x-4 gap-y-2">
						{#each availableActions as action (action)}
							<label class="flex items-center gap-1.5 text-sm">
								<input
									type="checkbox"
									class="size-4 accent-[var(--ld-action)]"
									checked={chosenActions.has(action)}
									disabled={putMutation.isPending}
									onchange={() => toggleChosen(action)}
								/>
								{actionLabel(action)}
							</label>
						{/each}
					</div>
				</fieldset>
				{#if formError}
					<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
				{/if}
				<div class="mt-4 flex gap-2">
					<Button type="button" loading={putMutation.isPending} onclick={() => void submitGrant()}>
						{grantedIds.has(`${selected.type}:${selected.id}`) ? 'Update access' : 'Grant access'}
					</Button>
					<Button
						type="button"
						variant="ghost"
						disabled={putMutation.isPending}
						onclick={() => {
							selected = null;
							chosenActions.clear();
							formError = null;
						}}
					>
						Cancel
					</Button>
				</div>
			{/if}
		</section>
	{/if}

	<!-- Remove confirmation -->
	<Dialog
		bind:open={removeOpen}
		title="Remove shared access"
		description={`This removes all shared actions for ${confirmRemove?.principal_display_name || confirmRemove?.principal_name || 'this principal'} on ${resourceName}.`}
	>
		{#if confirmRemove}
			<p class="text-sm">
				Remove <span class="font-medium">
					{confirmRemove.principal_display_name || confirmRemove.principal_name}
				</span>
				({confirmRemove.principal_type}) from
				<span class="font-medium">{resourceName}</span>? They will lose:
				{#if isAllActions(confirmRemove.actions)}
					all actions
				{:else}
					{confirmRemove.actions.map(actionLabel).join(', ')}
				{/if}.
			</p>
		{/if}
		{#snippet footer()}
			<Button
				variant="ghost"
				onclick={() => {
					removeOpen = false;
					confirmRemove = null;
				}}
			>
				Cancel
			</Button>
			<Button
				variant="destructive"
				loading={busyGrant === (confirmRemove ? grantKey(confirmRemove) : '')}
				onclick={() => confirmRemove && void removeGrant(confirmRemove)}
			>
				Remove
			</Button>
		{/snippet}
	</Dialog>
{:else if id}
	<div class="mt-5">
		<EmptyState title="Not found" description="No {noun} matched this address." />
	</div>
{/if}
