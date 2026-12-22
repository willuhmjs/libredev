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

	const tokens = createQuery(() => tokensQueryOptions());
	const queryClient = useQueryClient();
	const mint = createMutation(() => createTokenMutationOptions());
	const revoke = createMutation(() => deleteTokenMutationOptions());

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
			const created = await mint.mutateAsync({ name: tokenName.trim() });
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

{#if tokens.data && tokens.data.length > 0}
	{#if tokens.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {tokens.error?.message ?? 'Could not refresh tokens.'}
		</p>
	{/if}
	<Card class="divide-y divide-[var(--ld-border)]">
		{#each tokens.data as token (token.id)}
			<div class="flex flex-wrap items-center justify-between gap-4 p-4 text-sm">
				<span class="text-content font-medium">{token.name}</span>
				<span class="font-code text-content-muted text-xs">{token.scopes.join(' ')}</span>
				<span class="text-content-muted">
					expires {token.revoked_at ? 'revoked' : token.expires_at}
				</span>
				<span class="text-content-muted">last used {token.last_used_at ?? 'never'}</span>
				{#if !token.revoked_at}
					<Button
						variant="outline"
						loading={revokingId === token.id}
						onclick={() => void revokeToken(token.id)}>Revoke</Button
					>
				{:else}
					<span class="text-content-faint text-xs">revoked</span>
				{/if}
			</div>
		{/each}
	</Card>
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
		description="Tokens look like ldv_pat_<id>_<secret>, default to read scope, and expire after one week."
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
	href={resolve('/(app)/@me/settings/tokens/new')}>Advanced creation options</a
>
