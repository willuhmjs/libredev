<script lang="ts">
	import { resolve } from '$app/paths';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import {
		organizationsQueryOptions,
		provisionerKeysQueryOptions,
		provisionersQueryOptions,
	} from '$lib/api/queries/directories';
	import { createProvisionerKey, deleteProvisionerKey } from '$lib/api/provisioners';
	import type { ProvisionerKey } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import {
		daemonsAffectedByKeyRevocation,
		provisionerDaemonHref,
		summarizeKeyDaemons,
	} from '$lib/provisioner-associations';
	import { toast } from '$lib/toast';
	import type { HTMLFormAttributes } from 'svelte/elements';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const KEYS_QUERY_KEY = ['provisioner-keys'];
	const PROVISIONERS_QUERY_KEY = ['provisioners'];

	const keys = createQuery(() => provisionerKeysQueryOptions());
	const organizations = createQuery(() => organizationsQueryOptions());
	const daemons = createQuery(() => provisionersQueryOptions());
	const queryClient = useQueryClient();

	const keyList = $derived(keys.data ?? []);
	const orgList = $derived(organizations.data ?? []);
	const daemonList = $derived(daemons.data ?? []);
	const daemonAssociationsReady = $derived(daemons.data !== undefined);
	const daemonAssociationState = $derived(
		daemons.data !== undefined ? 'ready' : daemons.isPending ? 'loading' : 'error'
	);

	let keyName = $state('');
	let keyTags = $state('');
	let selectedOrg = $state('');
	let createdToken = $state<string | null>(null);
	let createdName = $state('');
	let errorMessage = $state<string | null>(null);
	let revokingId = $state<string | null>(null);
	let revokeOpen = $state(false);
	let revocationKey = $state<ProvisionerKey | null>(null);

	const revocationDaemons = $derived(
		revocationKey ? daemonsAffectedByKeyRevocation(revocationKey, daemonList) : []
	);

	function refresh(): void {
		void Promise.all([keys.refetch(), daemons.refetch()]);
	}

	const createKey = createMutation(() => ({
		mutationFn: async () => {
			const organizationId = selectedOrg || orgList[0]?.id;
			if (!organizationId) throw new Error('No organization is available to own the key.');
			const tags = parseTagPairs(keyTags) ?? {};
			return createProvisionerKey(organizationId, { name: keyName.trim(), tags });
		},
	}));

	/** Client-side shape check only; the server owns the authoritative
	 *  validation (reserved names/tags, per-organization uniqueness). */
	function parseTagPairs(raw: string): Record<string, string> | null {
		const trimmed = raw.trim();
		if (!trimmed) return {};
		const tags: Record<string, string> = {};
		for (const pair of trimmed.split(',')) {
			const index = pair.indexOf('=');
			const name = index === -1 ? '' : pair.slice(0, index).trim();
			const value = index === -1 ? '' : pair.slice(index + 1).trim();
			if (!name || !value) return null;
			tags[name] = value;
		}
		return tags;
	}

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		if (!keyName.trim() || createKey.isPending) return;
		errorMessage = null;
		if (keyTags.trim() && parseTagPairs(keyTags) === null) {
			errorMessage = 'Tags must be a comma-separated KEY=VALUE list.';
			return;
		}
		try {
			const created = await createKey.mutateAsync();
			createdToken = created.token;
			createdName = created.key.name;
			keyName = '';
			keyTags = '';
			await queryClient.invalidateQueries({ queryKey: KEYS_QUERY_KEY });
		} catch (err) {
			errorMessage =
				err instanceof ApiError ? err.message : 'Could not create the provisioner key.';
		}
	}

	function requestRevocation(key: ProvisionerKey): void {
		if (revokingId) return;
		revocationKey = key;
		revokeOpen = true;
	}

	async function revoke(): Promise<void> {
		const key = revocationKey;
		if (!key || revokingId || !daemonAssociationsReady) return;
		revokingId = key.id;
		try {
			await deleteProvisionerKey(key.id);
			toast.success(`Key "${key.name}" revoked`);
			revokeOpen = false;
			revocationKey = null;
			void queryClient.invalidateQueries({ queryKey: KEYS_QUERY_KEY });
			void queryClient.invalidateQueries({ queryKey: PROVISIONERS_QUERY_KEY });
		} catch (err) {
			toast.error(err instanceof ApiError ? err.message : 'Could not revoke the key.');
		} finally {
			revokingId = null;
		}
	}

	function copyToken(): void {
		if (!createdToken || !navigator.clipboard) {
			toast.info('Select the token text to copy it manually.');
			return;
		}
		void navigator.clipboard.writeText(createdToken).then(
			() => toast.success('Token copied'),
			() => toast.info('Select the token text to copy it manually.')
		);
	}

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Provisioner keys</h1>
		<p class="text-content-muted text-sm">
			Organization-scoped daemon credentials. Each key restricts its daemons to its organization
			and, optionally, to a fixed tag set.
		</p>
	</div>
	<Button variant="outline" loading={keys.isFetching || daemons.isFetching} onclick={refresh}>
		Refresh
	</Button>
</div>

{#if createdToken}
	<Card class="mb-6 max-w-3xl p-5">
		<h2 class="text-content text-sm font-semibold">Key "{createdName}" created</h2>
		<p class="text-content-muted mt-2 text-sm">
			Copy this token now. It is shown once, stored only as a hash, and cannot be retrieved later —
			re-creating means deleting and minting again.
		</p>
		<div class="mt-3 flex gap-2">
			<input
				class="border-line bg-surface text-content font-code w-full rounded-md border px-3 py-2 text-xs"
				readonly
				value={createdToken}
				onfocus={(event) => event.currentTarget.select()}
			/>
			<Button variant="outline" onclick={copyToken}>Copy</Button>
		</div>
		<div class="mt-4">
			<Button
				variant="outline"
				onclick={() => {
					createdToken = null;
					createdName = '';
				}}
			>
				Done
			</Button>
		</div>
	</Card>
{/if}

<Card class="mb-6 max-w-3xl p-5">
	<form class="flex flex-col gap-4" onsubmit={submit}>
		<div class="flex flex-wrap items-end gap-3">
			<label class="flex min-w-56 flex-1 flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Organization</span>
				<select
					class="border-line bg-surface text-content rounded-md border px-3 py-2 text-sm"
					bind:value={selectedOrg}
				>
					{#each orgList as org (org.id)}
						<option value={org.id}>{org.display_name || org.name}</option>
					{/each}
				</select>
			</label>
			<label class="flex min-w-48 flex-1 flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Key name</span>
				<Input placeholder="tf-prod" bind:value={keyName} autocomplete="off" />
			</label>
		</div>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Fixed tag restrictions (optional)</span>
			<Input placeholder="env=prod,team=core" bind:value={keyTags} autocomplete="off" />
			<span class="text-content-faint text-xs">
				Daemons using this key must declare tags that contain these. <code>scope</code> and
				<code>owner</code> are enforced automatically and cannot be set.
			</span>
		</label>
		{#if errorMessage}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
		{/if}
		<div class="flex justify-end">
			<Button
				type="submit"
				loading={createKey.isPending}
				disabled={!keyName.trim() || orgList.length === 0}
			>
				Create key
			</Button>
		</div>
	</form>
	{#if organizations.isError}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
			Organizations could not be loaded, so keys cannot be created:
			{organizations.error?.message ?? 'unknown error'}.
		</p>
	{/if}
</Card>

{#if keyList.length > 0}
	{#if daemons.isPending && daemons.data === undefined}
		<p class="text-content-muted mb-4 text-sm" role="status">Loading daemon associations…</p>
	{:else if daemons.isError}
		<div
			class="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-md border border-[var(--ld-danger)] p-3"
			role="alert"
		>
			<p class="text-sm text-[var(--ld-danger)]">
				Daemon associations could not be loaded.
				{daemons.data === undefined
					? 'Counts and revocation impact are unavailable until the inventory loads.'
					: 'Showing the last loaded daemon associations.'}
				{daemons.error?.message ?? ''}
			</p>
			<Button size="sm" variant="outline" onclick={() => void daemons.refetch()}>Try again</Button>
		</div>
	{/if}
	{#if keys.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {keys.error?.message ?? 'Could not refresh provisioner keys.'}
		</p>
	{/if}
	<Table>
		<caption class="sr-only">Provisioner keys and their visible daemon associations</caption>
		<thead>
			<tr>
				<th class={thClass}>Name</th>
				<th class={thClass}>Active daemons</th>
				<th class={thClass}>Tags</th>
				<th class={thClass}>Key id</th>
				<th class={thClass}><span class="sr-only">Actions</span></th>
			</tr>
		</thead>
		<tbody>
			{#each keyList as key (key.id)}
				{const summary = $derived(summarizeKeyDaemons(key, daemonList))}
				<tr id={`key-${key.id}`} data-key-id={key.id}>
					<td class={`${tdClass} font-medium`}>{key.name}</td>
					<td class={tdClass}>
						{#if daemonAssociationState === 'loading'}
							<span class="text-content-muted text-sm" role="status">Loading…</span>
						{:else if daemonAssociationState === 'error'}
							<span class="text-content-muted text-sm">Unavailable</span>
						{:else}
							<div class="text-sm">
								{summary.active.length} active daemon{summary.active.length === 1 ? '' : 's'}
							</div>
							{#if summary.active.length > 0}
								<ul class="mt-1 space-y-1">
									{#each summary.active as activeDaemon (activeDaemon.id)}
										<li>
											<a
												class="text-action text-sm hover:underline"
												href={resolve(provisionerDaemonHref(activeDaemon.id))}
											>
												{activeDaemon.name}
											</a>
										</li>
									{/each}
								</ul>
							{:else if summary.associated.length > 0}
								<p class="text-content-muted mt-1 text-xs">
									No active daemons; {summary.inactive.length} offline or unknown-status daemon{summary
										.inactive.length === 1
										? ''
										: 's'}.
								</p>
							{:else}
								<span class="text-content-muted text-sm">Unused in visible inventory</span>
								<p class="text-content-faint mt-1 text-xs">No visible associated daemons.</p>
							{/if}
						{/if}
					</td>
					<td class={`${tdClass} font-code text-content-muted text-xs`}>
						{Object.entries(key.tags)
							.map(([name, value]) => `${name}=${value}`)
							.join(', ') || 'None'}
					</td>
					<td class={`${tdClass} font-code max-w-64 truncate text-xs`}>{key.id}</td>
					<td class={`${tdClass} text-right`}>
						<Button
							variant="outline"
							size="sm"
							loading={revokingId === key.id}
							onclick={() => requestRevocation(key)}
						>
							Revoke
						</Button>
					</td>
				</tr>
			{/each}
		</tbody>
	</Table>
	<p class="text-content-muted mt-3 text-xs">
		Active means idle or busy. Counts, names, unused labels, and revocation lists include only
		daemon rows visible to your role.
	</p>
{:else if keys.isPending}
	<p class="text-content-muted text-sm" role="status">Loading provisioner keys…</p>
{:else if keys.isError}
	<EmptyState
		title="Provisioner keys unavailable"
		description={keys.error?.message ?? 'Could not load provisioner keys.'}
	>
		<Button variant="outline" onclick={() => void keys.refetch()}>Try again</Button>
	</EmptyState>
{:else}
	<EmptyState
		title="No provisioner keys"
		description="No scoped provisioner credentials have been created. Create one above to let a daemon register with fixed organization and tag scope."
	/>
{/if}

<Dialog
	bind:open={revokeOpen}
	title={revocationKey ? `Revoke key "${revocationKey.name}"?` : 'Revoke provisioner key'}
	description="Revoking a key stops its daemons from authenticating. Review the visible impact list before continuing."
>
	{#if revocationKey}
		<p>
			Key <strong>{revocationKey.name}</strong> will be revoked. This cannot be undone; create a new key
			and update its daemons before revoking if continuity is required.
		</p>
		{#if daemons.isPending && daemons.data === undefined}
			<p class="text-content-muted mt-3 text-sm" role="status">Loading affected daemons…</p>
		{:else if daemons.isError && daemons.data === undefined}
			<div class="mt-3" role="alert">
				<p class="text-sm text-[var(--ld-danger)]">
					The daemon inventory is unavailable, so the affected daemon list is unknown.
				</p>
				<Button class="mt-2" size="sm" variant="outline" onclick={() => void daemons.refetch()}>
					Try again
				</Button>
			</div>
		{:else if revocationDaemons.length > 0}
			<div class="mt-3">
				<p class="text-content text-sm font-medium">
					Visible affected daemons ({revocationDaemons.length})
				</p>
				<ul class="mt-2 space-y-2">
					{#each revocationDaemons as affectedDaemon (affectedDaemon.id)}
						<li class="flex flex-wrap items-center gap-2 text-sm">
							<a
								class="text-action hover:underline"
								href={resolve(provisionerDaemonHref(affectedDaemon.id))}
								onclick={() => (revokeOpen = false)}
							>
								{affectedDaemon.name}
							</a>
							<span class="text-content-muted text-xs">
								{affectedDaemon.status ?? 'unknown'}
							</span>
						</li>
					{/each}
				</ul>
				<p class="text-content-muted mt-3 text-xs">
					Active daemons will lose authentication. Offline daemons must not be able to reconnect
					with this key.
				</p>
			</div>
		{:else}
			<p class="text-content-muted mt-3 text-sm">
				No visible daemons are associated with this key. Daemons hidden by your role's filtering may
				still exist.
			</p>
		{/if}
		{#if daemons.isError && daemons.data !== undefined}
			<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
				The daemon inventory refresh failed; this impact list may be incomplete.
			</p>
		{/if}
	{/if}
	{#snippet footer()}
		<Button variant="outline" disabled={revokingId !== null} onclick={() => (revokeOpen = false)}>
			Cancel
		</Button>
		<Button
			variant="destructive"
			loading={revokingId !== null}
			disabled={!revocationKey || !daemonAssociationsReady}
			onclick={() => void revoke()}
		>
			Revoke key
		</Button>
	{/snippet}
</Dialog>
