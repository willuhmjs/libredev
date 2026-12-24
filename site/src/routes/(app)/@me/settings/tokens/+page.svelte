<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { resolve } from '$app/paths';
	import {
		createTokenMutationOptions,
		deleteTokenMutationOptions,
		tokensQueryOptions,
	} from '$lib/api/queries/directories';
	import { ApiError } from '$lib/api/client';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { toast } from '$lib/toast';

	const TOKENS_QUERY_KEY = ['tokens'];

	let search = $state('');
	let hideExpired = $state(false);
	let showAllUsers = $state(false);

	const filters = $derived({
		...(hideExpired ? { include_expired: false } : {}),
		...(showAllUsers ? { include_all: true } : {}),
	});

	const tokens = createQuery(() => tokensQueryOptions(filters));
	const queryClient = useQueryClient();
	const mint = createMutation(() => createTokenMutationOptions());
	const revoke = createMutation(() => deleteTokenMutationOptions());

	const visibleTokens = $derived.by(() => {
		const rows = tokens.data ?? [];
		const needle = search.trim().toLowerCase();
		if (!needle) return rows;
		return rows.filter(
			(token) =>
				token.name.toLowerCase().includes(needle) ||
				(token.username ?? '').toLowerCase().includes(needle) ||
				token.scopes.some((scope) => scope.toLowerCase().includes(needle))
		);
	});

	let createOpen = $state(false);
	let tokenName = $state('');
	let createdSecret = $state<string | null>(null);
	let formError = $state<string | null>(null);
	let revokingId = $state<string | null>(null);

	async function mintToken(event: SubmitEvent) {
		event.preventDefault();
		if (!tokenName.trim() || mint.isPending) return;
		formError = null;
		try {
			const created = await mint.mutateAsync({ name: tokenName.trim(), scopes: ['read'] });
			createdSecret = created.token;
			tokenName = '';
			await queryClient.invalidateQueries({ queryKey: TOKENS_QUERY_KEY });
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Could not create the token.';
		}
	}

	function closeCreateDialog(): void {
		createOpen = false;
		createdSecret = null;
		formError = null;
		tokenName = '';
	}

	async function revokeToken(id: string) {
		revokingId = id;
		try {
			await revoke.mutateAsync(id);
			await queryClient.invalidateQueries({ queryKey: TOKENS_QUERY_KEY });
			toast.success('Token revoked');
		} catch (err) {
			toast.error(err instanceof ApiError ? err.message : 'Could not revoke the token.');
		} finally {
			revokingId = null;
		}
	}

	function copySecret(): void {
		if (!createdSecret || !navigator.clipboard) {
			toast.info('Select the token text to copy it manually.');
			return;
		}
		void navigator.clipboard.writeText(createdSecret).then(
			() => toast.success('Token copied'),
			() => toast.info('Select the token text to copy it manually.')
		);
	}
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">API tokens</h1>
		<p class="text-content-muted text-sm">Scoped tokens for the CLI and automation.</p>
	</div>
	<Button onclick={() => (createOpen = true)}>Create token</Button>
</div>

<div class="mb-4 flex flex-wrap items-center gap-4 text-sm">
	<label class="flex items-center gap-2">
		<span class="sr-only">Filter tokens</span>
		<Input
			placeholder="Filter by name, scope, or owner"
			bind:value={search}
			autocomplete="off"
			class="w-64"
		/>
	</label>
	<label class="text-content-muted flex items-center gap-2">
		<input type="checkbox" class="accent-[var(--ld-accent)]" bind:checked={hideExpired} />
		Hide expired
	</label>
	<label class="text-content-muted flex items-center gap-2">
		<input type="checkbox" class="accent-[var(--ld-accent)]" bind:checked={showAllUsers} />
		All users (requires fleet read)
	</label>
</div>

{#if tokens.data && tokens.data.length > 0}
	{#if tokens.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {tokens.error?.message ?? 'Could not refresh tokens.'}
		</p>
	{/if}
	{#if visibleTokens.length === 0}
		<EmptyState
			title="No matching tokens"
			description="Adjust the filter above to see more of this page."
		/>
	{:else}
		<Card class="divide-y divide-[var(--ld-border)]">
			{#each visibleTokens as token (token.id)}
				<div class="flex flex-wrap items-center justify-between gap-4 p-4 text-sm">
					<span class="text-content font-medium">
						{token.name}{#if token.username}<span class="text-content-muted font-normal">
								· {token.username}
							</span>{/if}
					</span>
					<span class="font-code text-content-muted text-xs">{token.scopes.join(' ')}</span>
					{#if token.allowed_resources?.length}
						<span
							class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs"
							title={token.allowed_resources.join('\n')}
						>
							{token.allowed_resources.length} resource
							{token.allowed_resources.length === 1 ? '' : 's'}
						</span>
					{/if}
					<span class="text-content-muted">
						expires {token.revoked_at ? 'revoked' : token.expires_at}
					</span>
					<span class="text-content-muted">last used {token.last_used_at ?? 'never'}</span>
					{#if !token.revoked_at}
						<Button
							variant="outline"
							loading={revokingId === token.id}
							onclick={() => void revokeToken(token.id)}
						>
							Revoke
						</Button>
					{:else}
						<span class="text-content-faint text-xs">revoked</span>
					{/if}
				</div>
			{/each}
		</Card>
	{/if}
{:else if tokens.isPending}
	<p class="text-content-muted text-sm" role="status">Loading tokens…</p>
{:else if tokens.isError}
	<EmptyState
		title="Tokens unavailable"
		description={tokens.error?.message ?? 'Could not load tokens.'}
	/>
{:else}
	<EmptyState
		title="No tokens yet"
		description="Tokens look like ldv_pat_<id>_<secret>. Simple creation explicitly grants read-only access; advanced options are available for reviewed scope and resource choices."
	/>
{/if}

<Dialog bind:open={createOpen} title={createdSecret ? 'Token created' : 'Create API token'}>
	{#if createdSecret}
		<p class="text-content-muted text-sm">
			Copy this token now. It is shown once and cannot be retrieved later.
		</p>
		<div class="mt-3 flex gap-2">
			<input
				class="border-line bg-surface text-content font-code w-full rounded-md border px-3 py-2 text-xs"
				readonly
				value={createdSecret}
				onfocus={(event) => event.currentTarget.select()}
			/>
			<Button variant="outline" onclick={copySecret}>Copy</Button>
		</div>
	{:else}
		<form class="flex flex-col gap-4" onsubmit={mintToken}>
			<p class="text-content-muted text-sm">
				This form creates a read-only token with the explicit <code>read</code> scope. Use advanced creation
				options to review other scopes or resource allow-lists.
			</p>
			<label class="flex flex-col gap-1.5">
				<span class="text-content-muted">Token name</span>
				<Input placeholder="ci-pipeline" bind:value={tokenName} required autocomplete="off" />
			</label>
			{#if formError}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
			{/if}
			<div class="flex justify-end gap-2">
				<Button type="button" variant="outline" onclick={closeCreateDialog}>Close</Button>
				<Button type="submit" loading={mint.isPending}>Create</Button>
			</div>
		</form>
	{/if}
</Dialog>

<a
	class="text-action mt-5 inline-block text-sm hover:underline"
	href={resolve('/(app)/@me/settings/tokens/new')}
>
	Advanced creation options
</a>
