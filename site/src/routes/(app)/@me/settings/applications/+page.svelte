<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import {
		oauth2GrantsQueryOptions,
		revokeAllOAuth2GrantsMutationOptions,
		revokeOAuth2GrantMutationOptions,
	} from '$lib/api/queries/oauth2-apps';
	import type { OAuth2Grant } from '$lib/api/oauth2-apps';
	import { ApiError } from '$lib/api/client';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { toast } from '$lib/toast';

	const grants = createQuery(() => oauth2GrantsQueryOptions());
	const queryClient = useQueryClient();
	const revokeApp = createMutation(() => revokeOAuth2GrantMutationOptions());
	const revokeAll = createMutation(() => revokeAllOAuth2GrantsMutationOptions());

	// Revoking a grant also revokes the `oauth_app` credentials behind it,
	// which the API tokens page lists; keep both views honest.
	const REFRESH_KEYS = [['oauth2-apps'], ['tokens']];
	function refresh(): Promise<unknown> {
		return Promise.all(REFRESH_KEYS.map((queryKey) => queryClient.invalidateQueries({ queryKey })));
	}

	let revoking: OAuth2Grant | null = $state(null);
	let revokeOpen = $state(false);
	let revokeAllOpen = $state(false);
	let actionError = $state<string | null>(null);

	function errorMessage(err: unknown, fallback: string): string {
		return err instanceof ApiError ? err.message : fallback;
	}

	function openRevoke(grant: OAuth2Grant): void {
		actionError = null;
		revoking = grant;
		revokeOpen = true;
	}

	function closeRevoke(): void {
		revokeOpen = false;
		revoking = null;
	}

	async function confirmRevoke(): Promise<void> {
		if (!revoking || revokeApp.isPending) return;
		actionError = null;
		const target = revoking;
		try {
			const summary = await revokeApp.mutateAsync(target.client_id);
			await refresh();
			toast.success(
				summary.revoked > 0
					? `Disconnected ${target.name || target.client_id}`
					: `${target.name || target.client_id} had nothing left to revoke`
			);
			closeRevoke();
		} catch (err) {
			actionError = errorMessage(err, 'Could not revoke the application.');
		}
	}

	async function confirmRevokeAll(): Promise<void> {
		if (revokeAll.isPending) return;
		actionError = null;
		try {
			const summary = await revokeAll.mutateAsync();
			await refresh();
			toast.success(`Disconnected ${summary.revoked} application(s)`);
			revokeAllOpen = false;
		} catch (err) {
			actionError = errorMessage(err, 'Could not revoke your authorizations.');
		}
	}

	function formatWhen(value: string | null): string {
		if (!value) return 'never';
		const date = new Date(value);
		return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
	}
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Authorized applications</h1>
		<p class="text-content-muted text-sm">
			OAuth2 applications you have signed in to. Revoking removes that application's tokens and
			outstanding codes — other applications keep working.
		</p>
	</div>
	{#if (grants.data?.length ?? 0) > 0}
		<Button
			variant="outline"
			onclick={() => {
				actionError = null;
				revokeAllOpen = true;
			}}
		>
			Disconnect all
		</Button>
	{/if}
</div>

<QueryState
	pending={grants.isPending}
	error={grants.error}
	hasData={grants.data !== undefined}
	empty={(grants.data?.length ?? 0) === 0}
	loadingText="Loading authorized applications…"
	errorTitle="Authorized applications unavailable"
	onRetry={() => void grants.refetch()}
	emptyTitle="No authorized applications"
	emptyDescription="Applications appear here after you approve them on the OAuth2 consent screen."
>
	<Card class="divide-y divide-[var(--ld-border)]">
		{#each grants.data ?? [] as grant (grant.client_id)}
			<div class="flex flex-wrap items-center justify-between gap-4 p-4 text-sm">
				<div class="min-w-0">
					<span class="text-content font-medium">{grant.name || grant.client_id}</span>
					<p class="text-content-muted mt-0.5 text-xs">
						{grant.client_id} · {grant.client_type}
					</p>
				</div>
				<span class="font-code text-content-muted text-xs">{grant.scopes.join(' ')}</span>
				<span class="text-content-muted">authorized {formatWhen(grant.granted_at)}</span>
				<span class="text-content-muted">last used {formatWhen(grant.last_used_at)}</span>
				{#if grant.pending_codes > 0}
					<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs">
						{grant.pending_codes} pending
						{grant.pending_codes === 1 ? 'code' : 'codes'}
					</span>
				{/if}
				<Button
					variant="outline"
					loading={revokeApp.isPending && revoking?.client_id === grant.client_id}
					onclick={() => openRevoke(grant)}
				>
					Revoke
				</Button>
			</div>
		{/each}
	</Card>
</QueryState>

<Dialog
	bind:open={revokeOpen}
	title="Disconnect this application?"
	description="Revocation removes this application's access and refresh tokens, outstanding authorization codes, and the credentials backing them. You will need to re-authorize next time."
>
	{#if revoking}
		<p class="text-content text-sm font-medium">{revoking.name || revoking.client_id}</p>
		<p class="text-content-muted mt-1 text-sm">
			Scope: {revoking.scopes.join(' ') || 'none'} · Last used
			{formatWhen(revoking.last_used_at)}
		</p>
	{/if}
	{#if actionError}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{actionError}</p>
	{/if}
	{#snippet footer()}
		<div class="flex justify-end gap-2">
			<Button variant="outline" onclick={closeRevoke}>Cancel</Button>
			<Button loading={revokeApp.isPending} onclick={() => void confirmRevoke()}>Disconnect</Button>
		</div>
	{/snippet}
</Dialog>

<Dialog
	bind:open={revokeAllOpen}
	title="Disconnect every application?"
	description="This revokes all of your OAuth2 grants across every application, including outstanding authorization codes. Personal API tokens are not affected."
>
	{#if actionError && revokeAllOpen}
		<p class="text-sm text-[var(--ld-danger)]" role="alert">{actionError}</p>
	{/if}
	{#snippet footer()}
		<div class="flex justify-end gap-2">
			<Button variant="outline" onclick={() => (revokeAllOpen = false)}>Cancel</Button>
			<Button loading={revokeAll.isPending} onclick={() => void confirmRevokeAll()}>
				Disconnect all
			</Button>
		</div>
	{/snippet}
</Dialog>
