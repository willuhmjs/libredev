<script lang="ts">
	import { page } from '$app/stores';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Wordmark from '$lib/components/wordmark.svelte';
	import {
		loadOAuth2Consent,
		oauth2LoginHref,
		submitOAuth2Decision,
		type OAuth2ConsentPayload,
		type OAuth2Decision,
	} from '$lib/oauth2-consent';

	let payload = $state<OAuth2ConsentPayload | null>(null);
	let loading = $state(true);
	let busy = $state(false);
	let errorMessage = $state('');
	let attempt = $state(0);

	const search = $derived($page.url.search);

	$effect(() => {
		const currentSearch = search;
		const currentAttempt = attempt;
		let active = true;
		loading = true;
		payload = null;
		errorMessage = '';

		void loadOAuth2Consent(currentSearch)
			.then((result) => {
				if (!active || currentAttempt !== attempt) return;
				payload = result;
				loading = false;
			})
			.catch((error: unknown) => {
				if (!active || currentAttempt !== attempt) return;
				errorMessage =
					error instanceof Error ? error.message : 'The consent request could not be loaded.';
				loading = false;
			});

		return () => {
			active = false;
		};
	});

	async function decide(decision: OAuth2Decision): Promise<void> {
		if (busy) return;
		busy = true;
		errorMessage = '';
		try {
			const destination = await submitOAuth2Decision(search, decision);
			// The destination is a registered callback validated by the server.
			window.location.assign(destination);
		} catch (error) {
			errorMessage =
				error instanceof Error ? error.message : 'The consent decision could not be saved.';
		} finally {
			busy = false;
		}
	}
</script>

<div class="bg-canvas flex min-h-full flex-col items-center justify-center gap-6 p-6">
	<Wordmark href="/login" />
	<div class="w-full max-w-md">
		<Card class="p-6 sm:p-8" data-testid="oauth2-consent">
			{#if loading}
				<h1 class="text-content text-base font-semibold">Authorize application</h1>
				<p class="text-content-muted mt-3 text-sm" role="status">Loading the consent request…</p>
			{:else if !payload}
				<h1 class="text-content text-base font-semibold">Consent unavailable</h1>
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
					{errorMessage || 'The consent request could not be loaded.'}
				</p>
				<p class="text-content-muted mt-3 text-sm">
					Sign in again to continue, or try loading this request once more.
				</p>
				<div class="mt-6 flex flex-wrap gap-3">
					<!-- eslint-disable svelte/no-navigation-without-resolve -- local login URL with an opaque return query -->
					<a class="text-action text-sm hover:underline" href={oauth2LoginHref(search)}>
						Sign in again
					</a>
					<!-- eslint-enable svelte/no-navigation-without-resolve -->
					<Button variant="outline" onclick={() => (attempt += 1)}>Try again</Button>
				</div>
			{:else}
				<h1 class="text-content text-base font-semibold">
					Authorize {payload.consent.client_name}
				</h1>
				<p class="text-content-muted mt-2 text-sm">
					Signed in as <span class="text-content font-medium">{payload.subject.username}</span>
					({payload.subject.email})
				</p>
				<p class="text-content mt-5 text-sm">
					{payload.consent.client_name} is requesting access to your LibreDev account with these permissions:
				</p>
				<ul class="text-content-muted mt-3 flex flex-col gap-2 text-sm" role="list">
					{#each payload.consent.requested_scopes as scope, index (index)}
						<li class="font-code border-line rounded-md border px-3 py-2" role="listitem">
							{scope}
						</li>
					{/each}
				</ul>
				<p class="text-content-faint mt-3 text-xs">
					These are technical permission names. Grant them only to an application you trust.
				</p>
				<p class="text-content-muted mt-5 text-xs break-all">
					Callback: <span class="font-code">{payload.consent.redirect_uri}</span>
				</p>
				{#if errorMessage}
					<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
				{/if}
				<div class="mt-6 flex flex-wrap justify-end gap-3">
					<Button variant="outline" disabled={busy} onclick={() => decide('deny')}>Deny</Button>
					<Button loading={busy} onclick={() => decide('approve')}>Allow</Button>
				</div>
			{/if}
		</Card>
	</div>
</div>
