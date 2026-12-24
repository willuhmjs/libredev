<!--
	App-installation status for one external Git provider.

	Renders the bounded installation view of the per-provider status read:
	loading / error / empty / list states, the private-repository warning
	for accounts whose installation is missing or unconfigured, and the
	operator-provided install/configure link (rendered only when it passes
	the http(s) guard — never a `javascript:` or credential-shaped target).
	The status DTO is metadata-only; no token ever reaches this component.
-->
<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import { safeAppInstallUrl, type ExternalAuthProvider } from '$lib/api/external-auth';
	import { externalAuthInstallationsQueryOptions } from '$lib/api/queries/external-auth';

	let {
		providerId,
		provider = null,
		authenticated = false
	}: {
		/** Provider id whose status carries the installation view. */
		providerId: string;
		/** Provider metadata, when the caller already has it (settings). */
		provider?: ExternalAuthProvider | null;
		/** Whether the caller's link for this provider is authenticated. */
		authenticated?: boolean;
	} = $props();

	// With metadata we fetch only for install-gated, connected providers;
	// the standalone read (e.g. the post-link landing page) is always worth
	// one request because the status response itself carries the flags.
	const fetchStatus = $derived(provider ? provider.app_installable && authenticated : true);
	const status = createQuery(() => externalAuthInstallationsQueryOptions(providerId, fetchStatus));

	const appInstallable = $derived(
		provider?.app_installable ?? status.data?.app_installable ?? false
	);
	const installUrl = $derived(
		safeAppInstallUrl(provider?.app_install_url || status.data?.app_install_url || '')
	);
	const isLinked = $derived(provider ? authenticated : (status.data?.authenticated ?? false));
	const installations = $derived(status.data?.installations ?? []);
	const needsInstall = $derived(
		appInstallable && isLinked && !installations.some((entry) => entry.configured)
	);

	function errorText(error: unknown): string {
		return error instanceof ApiError && error.message
			? error.message
			: 'App installations could not be verified.';
	}
</script>

{#if appInstallable || fetchStatus}
	<section class="mt-3 flex flex-col gap-2" data-testid="external-auth-installations">
		{#if installUrl}
			<a
				class="text-action w-fit text-sm hover:underline"
				href={installUrl}
				target="_blank"
				rel="noopener noreferrer"
			>
				Install or configure the app
			</a>
		{/if}

		{#if !isLinked}
			<p class="text-content-muted text-xs">
				Connect this Git provider to see which app installations your token can reach.
			</p>
		{:else if fetchStatus && status.isPending}
			<p class="text-content-muted text-xs" role="status">Checking app installations…</p>
		{:else if fetchStatus && status.isError}
			<p
				class="text-content rounded-md border border-[var(--ld-danger)] px-3 py-2 text-xs"
				role="alert"
			>
				{errorText(status.error)}
			</p>
		{:else if fetchStatus}
			{#if status.data?.installations_error}
				<p
					class="text-content rounded-md border border-[var(--ld-danger)] px-3 py-2 text-xs"
					role="alert"
				>
					{status.data.installations_error}
				</p>
			{/if}
			{#if installations.length === 0}
				<p class="text-content-muted text-xs">
					No app installations are visible to your token.
				</p>
			{:else}
				<ul class="flex flex-col gap-1 text-xs">
					{#each installations as installation (installation.id)}
						<li class="text-content flex flex-wrap items-center gap-2">
							<span class="font-medium">{installation.display_name || installation.slug}</span>
							{#if installation.configured}
								<span class="text-content-muted">app configured</span>
							{:else}
								<span class="text-content" title="The app is suspended or not configured on this account">
									needs configuration
								</span>
							{/if}
						</li>
					{/each}
				</ul>
				{#if status.data?.installations_truncated}
					<p class="text-content-muted text-xs">
						Only the first {installations.length} installations are listed.
					</p>
				{/if}
			{/if}
			{#if needsInstall}
				<p class="text-content rounded-md border border-[var(--ld-danger)] px-3 py-2 text-xs">
					Private-repository warning: workspaces will fail to clone private repositories of
					accounts that have not installed and configured the app. Install it on every account
					whose repositories templates need.
				</p>
			{/if}
		{/if}
	</section>
{/if}
