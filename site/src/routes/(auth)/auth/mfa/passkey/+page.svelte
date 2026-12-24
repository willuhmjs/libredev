<script lang="ts">
	import { goto, invalidateAll } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { beginPendingPasskeyMfa, finishPendingPasskeyMfa } from '$lib/api/mfa';
	import { ApiError } from '$lib/api/client';
	import { loginRedirectTarget } from '$lib/guard';
	import { runPasskeyAssertion, WebauthnError } from '$lib/webauthn/adapter';
	import { recordFactorProof } from '$lib/stores/session.svelte';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';

	let busy = $state(false);
	let errorMessage = $state<string | null>(null);
	let done = $state(false);

	const target = $derived(loginRedirectTarget($page.url.searchParams));

	async function usePasskey() {
		if (busy) return;
		busy = true;
		errorMessage = null;
		try {
			const ceremony = await beginPendingPasskeyMfa();
			const credential = await runPasskeyAssertion(ceremony.challenge);
			await finishPendingPasskeyMfa({ ceremony_id: ceremony.ceremony_id, credential });
			done = true;
			recordFactorProof('webauthn', 'mfa');
			await invalidateAll();
			await goto(resolve(target));
		} catch (err) {
			if (err instanceof ApiError && err.status === 410) {
				// Single-use challenges (spec 10): an expired ceremony restarts.
				errorMessage = 'That challenge expired or was already used. Try again.';
			} else if (err instanceof WebauthnError || err instanceof ApiError) {
				errorMessage = err.message;
			} else {
				errorMessage = 'The passkey request failed.';
			}
		} finally {
			busy = false;
		}
	}
</script>

<Card class="p-8">
	<h1 class="text-content text-base font-semibold">Confirm with a passkey</h1>
	{#if done}
		<p class="text-content-muted mt-1 text-sm" role="status">Verified. Continuing…</p>
	{:else}
		<p class="text-content-muted mt-1 text-sm">
			Approve the browser prompt with the passkey on this account.
		</p>

		{#if errorMessage}
			<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
		{/if}

		<div class="mt-6">
			<Button class="w-full" loading={busy} onclick={usePasskey}>
				{errorMessage ? 'Try the passkey again' : 'Use a passkey'}
			</Button>
		</div>

		<ul class="text-content-muted mt-6 flex flex-col gap-2 text-sm">
			<li>
				<!-- eslint-disable svelte/no-navigation-without-resolve -- resolved path with appended query string -->
				<a
					class="text-action hover:underline"
					href={`${resolve('/(auth)/auth/mfa')}?redirect_uri=${encodeURIComponent(target)}`}
				>
					Use an authenticator code instead
				</a>
				<!-- eslint-enable svelte/no-navigation-without-resolve -->
			</li>
			<li>
				<a class="text-content-muted hover:underline" href={resolve('/(auth)/login')}>Start over</a>
			</li>
		</ul>
	{/if}
</Card>
