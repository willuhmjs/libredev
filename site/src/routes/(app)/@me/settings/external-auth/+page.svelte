<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { page } from '$app/stores';
	import { ApiError } from '$lib/api/client';
	import {
		authorizeRedirectUrl,
		parseCallbackParams,
		unlinkExternalAuth,
		type ExternalAuthProvider,
	} from '$lib/api/external-auth';
	import { externalAuthKeys, externalAuthListQueryOptions } from '$lib/api/queries/external-auth';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import ExternalAuthInstallations from '$lib/components/external-auth-installations.svelte';
	import { toast } from '$lib/toast';

	const queryClient = useQueryClient();
	const links = createQuery(externalAuthListQueryOptions);
	const callback = $derived(parseCallbackParams($page.url.searchParams));
	const linkFor = (providerId: string) =>
		links.data?.links.find((link) => link.provider_id === providerId);
	const configuredIds = $derived(new Set((links.data?.providers ?? []).map((p) => p.id)));
	const staleLinks = $derived(
		(links.data?.links ?? []).filter((link) => !configuredIds.has(link.provider_id))
	);

	let unlinkingId = $state<string | null>(null);

	const BANNERS: Record<string, { kind: 'success' | 'info' | 'error'; text: string }> = {
		linked: { kind: 'success', text: 'Git provider connected. It is ready for template builds.' },
		denied: { kind: 'info', text: 'Connection cancelled. Nothing was linked.' },
		error: {
			kind: 'error',
			text: 'The Git provider rejected the connection. Start again or try later.',
		},
	};

	function bannerText(outcome: string): string {
		return BANNERS[outcome]?.text ?? '';
	}

	function providerLabel(providerId: string): string {
		const provider = links.data?.providers.find((p) => p.id === providerId);
		return provider?.display_name || providerId || 'Git provider';
	}

	function errorMessage(error: unknown, fallback: string): string {
		return error instanceof ApiError && error.message ? error.message : fallback;
	}

	async function unlink(providerId: string): Promise<void> {
		unlinkingId = providerId;
		try {
			const result = await unlinkExternalAuth(providerId);
			toast.success(
				result.token_revoked
					? 'Git connection removed and the provider token revoked.'
					: 'Git connection removed. The provider token could not be revoked upstream; revoke it in the provider settings if needed.'
			);
			await queryClient.invalidateQueries({ queryKey: externalAuthKeys.all });
		} catch (error) {
			toast.error(errorMessage(error, 'Could not remove this Git connection.'));
		} finally {
			unlinkingId = null;
		}
	}

	function statusText(provider: ExternalAuthProvider): string {
		const link = linkFor(provider.id);
		if (!link) return 'Not connected';
		if (link.authenticated) {
			return link.provider_username ? `Connected as ${link.provider_username}` : 'Connected';
		}
		return link.validate_error || 'Needs reconnection';
	}
</script>

<h1 class="text-content text-lg font-semibold">Git connections</h1>
<p class="text-content-muted mt-1 text-sm">
	Link a Git account so workspaces can clone private repositories. Tokens are encrypted at rest and
	are never shown in this browser.
</p>

{#if callback}
	<div
		class="mt-4 rounded-md border px-4 py-3 text-sm {callback.outcome === 'linked'
			? 'text-content border-[var(--ld-success)]'
			: callback.outcome === 'error'
				? 'text-content border-[var(--ld-danger)]'
				: 'border-line text-content-muted'}"
		role="status"
	>
		{bannerText(callback.outcome)}{callback.providerId
			? ` Provider: ${providerLabel(callback.providerId)}.`
			: ''}
	</div>
{/if}

{#if links.isPending}
	<p class="text-content-muted mt-6 text-sm">Loading Git providers…</p>
{:else if links.isError}
	<Card class="mt-6 p-5">
		<EmptyState
			title="Could not load Git providers"
			description={errorMessage(links.error, 'External Git authentication status is unavailable.')}
		/>
	</Card>
{:else}
	<div class="mt-6 flex flex-col gap-4">
		{#each (links.data.providers ?? []).map( (provider) => ({ provider, link: linkFor(provider.id) }) ) as { provider, link } (provider.id)}
			<Card class="flex flex-wrap items-center justify-between gap-4 p-5">
				<div class="min-w-0">
					<h2 class="text-content text-sm font-semibold">{provider.display_name}</h2>
					<p class="text-content-muted mt-1 text-sm" title={statusText(provider)}>
						{statusText(provider)}
					</p>
					{#if link?.expires_at}
						<p class="text-content-muted mt-1 text-xs">
							Access token expires {new Date(link.expires_at).toLocaleString()}. It refreshes
							automatically while the connection stays valid.
						</p>
					{/if}
					<ExternalAuthInstallations
						providerId={provider.id}
						{provider}
						authenticated={Boolean(link?.authenticated)}
					/>
				</div>
				<div class="flex items-center gap-2">
					<!-- eslint-disable svelte/no-navigation-without-resolve -- authorize is a server API route, not a SvelteKit page -->
					<a href={authorizeRedirectUrl(provider.id)} class="contents">
						<Button variant={link ? 'outline' : 'default'}>
							{link ? (link.authenticated ? 'Reconnect' : 'Reconnect (required)') : 'Connect'}
						</Button>
					</a>
					<!-- eslint-enable svelte/no-navigation-without-resolve -->
					{#if link}
						<Button
							variant="destructive"
							loading={unlinkingId === provider.id}
							disabled={unlinkingId !== null}
							onclick={() => unlink(provider.id)}
						>
							Unlink
						</Button>
					{/if}
				</div>
			</Card>
		{/each}

		{#each staleLinks as link (link.provider_id)}
			<Card class="flex flex-wrap items-center justify-between gap-4 p-5">
				<div class="min-w-0">
					<h2 class="text-content text-sm font-semibold">{link.provider_id}</h2>
					<p class="text-content-muted mt-1 text-sm">
						This provider is no longer configured on the deployment. The stored link can only be
						removed.
					</p>
				</div>
				<Button
					variant="destructive"
					loading={unlinkingId === link.provider_id}
					disabled={unlinkingId !== null}
					onclick={() => unlink(link.provider_id)}
				>
					Unlink
				</Button>
			</Card>
		{/each}

		{#if links.data.providers.length === 0 && staleLinks.length === 0}
			<Card class="p-5">
				<EmptyState
					title="No Git providers configured"
					description="Ask an administrator to configure external Git authentication for this deployment. Provider setup lives in the server deployment configuration, not in these settings."
				/>
			</Card>
		{/if}
	</div>
{/if}
