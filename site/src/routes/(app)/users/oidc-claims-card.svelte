<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import { formatOidcClaims } from '$lib/api/oidc-claims';
	import { userOidcClaimsQueryOptions } from '$lib/api/queries/oidc-claims';
	import Card from '$lib/components/ui/card.svelte';

	let { userId, username }: { userId: string; username: string } = $props();

	const claims = createQuery(() => userOidcClaimsQueryOptions(userId));

	type ClaimsErrorState = 'non-oidc' | 'forbidden' | 'error';

	function getErrorState(error: unknown): ClaimsErrorState {
		if (error instanceof ApiError) {
			if (error.status === 400) return 'non-oidc';
			if (error.status === 403) return 'forbidden';
		}
		return 'error';
	}

	const errorState = $derived(getErrorState(claims.error));
	const errorStatus = $derived(
		claims.error instanceof ApiError ? claims.error.status : null
	);
	const claimsEmpty = $derived(
		claims.data !== undefined && Object.keys(claims.data).length === 0
	);
	const formattedClaims = $derived(
		claims.data === undefined ? null : formatOidcClaims(claims.data)
	);
	const titleId = $derived(`admin-oidc-claims-title-${userId}`);
	const helpId = $derived(`admin-oidc-claims-help-${userId}`);
</script>

<Card class="p-5" aria-labelledby={titleId}>
	<div class="flex items-center justify-between gap-3">
		<h2 id={titleId} class="text-content text-sm font-semibold">
			OIDC claims for @{username}
		</h2>
		<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs">
			read-only
		</span>
	</div>
	<p id={helpId} class="text-content-muted mt-2 text-sm">
		These merged claims are read-only troubleshooting data for group, role, and organization
		mapping, not editable configuration.
	</p>
	<p class="text-content-faint mt-2 text-xs">
		Access tokens, refresh tokens, client secrets, and credential fields are redacted before
		display.
	</p>

	{#if claims.isPending}
		<p class="text-content-muted mt-4 text-sm" role="status">Loading OIDC claims…</p>
	{:else if claims.isError}
		{#if errorState === 'non-oidc'}
			<div role="alert">
				<p class="text-sm font-medium text-[var(--ld-danger)]">No linked OIDC identity</p>
				<p class="text-content-muted mt-1 text-sm">
					This target account does not have linked single sign-on claims, so there are no claims
					to inspect.
				</p>
			</div>
		{:else if errorState === 'forbidden'}
			<div role="alert">
				<p class="text-sm font-medium text-[var(--ld-danger)]">Claims access is forbidden</p>
				<p class="text-content-muted mt-1 text-sm">
					You do not have deployment-read permission to inspect this user’s OIDC claims. Contact
					an administrator if you expected access.
				</p>
			</div>
		{:else}
			<div role="alert">
				<p class="text-sm font-medium text-[var(--ld-danger)]">Could not load OIDC claims</p>
				<p class="text-content-muted mt-1 text-sm">
					The claims request failed{errorStatus === null ? '' : ` (HTTP ${errorStatus})`}. Try
					again later.
				</p>
			</div>
		{/if}
	{:else if claimsEmpty}
		<div role="status">
			<p class="text-content text-sm font-medium">No OIDC claims stored</p>
			<p class="text-content-muted mt-1 text-sm">
				The linked identity returned an empty claims object: <code>{'{}'}</code>.
			</p>
		</div>
	{:else if claims.data}
		<pre
			aria-label={`Merged OIDC claims for @${username}`}
			aria-describedby={helpId}
			class="border-line bg-canvas text-content font-code mt-4 max-h-96 overflow-auto rounded-md border p-4 text-xs break-words whitespace-pre-wrap">{formattedClaims}</pre>
	{/if}
</Card>
