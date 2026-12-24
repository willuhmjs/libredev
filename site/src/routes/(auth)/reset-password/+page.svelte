<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { resolve } from '$app/paths';
	import { authMethodsQueryOptions } from '$lib/api/queries/auth';
	import { requestOneTimePasscode } from '$lib/api/authn';
	import { ApiError } from '$lib/api/client';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';

	let email = $state('');
	let busy = $state(false);
	let requested = $state(false);
	let errorMessage = $state<string | null>(null);

	const methods = createQuery(() => authMethodsQueryOptions());

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		if (!email.trim() || (methods.data && !methods.data.password)) return;
		busy = true;
		errorMessage = null;
		try {
			await requestOneTimePasscode(email.trim());
			// The endpoint answers 204 for unknown addresses too; the copy
			// must not reveal whether the account exists.
			requested = true;
		} catch (err) {
			errorMessage = err instanceof ApiError ? err.message : 'Could not request a passcode.';
		} finally {
			busy = false;
		}
	}
</script>

<Card class="p-6">
	<h1 class="text-content text-base font-semibold">Reset password</h1>

	{#if methods.data && !methods.data.password}
		<p class="text-content-muted mt-4 text-sm">
			Password authentication is disabled for this deployment. Contact an administrator for account
			recovery.
		</p>
	{:else if requested}
		<p class="text-content-muted mt-4 text-sm" role="status">
			If the address matches an account, a one-time passcode has been sent. Enter it with your new
			password to finish recovery.
		</p>
		<!-- eslint-disable svelte/no-navigation-without-resolve -- resolved path with appended query string -->
		<a
			class="text-action mt-6 inline-block text-sm hover:underline"
			href={`${resolve('/(auth)/reset-password/change')}?email=${encodeURIComponent(email)}`}
		>
			Enter the passcode
		</a>
		<!-- eslint-enable svelte/no-navigation-without-resolve -->
	{:else}
		<form class="mt-4 flex flex-col gap-4" onsubmit={submit}>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Email</span>
				<Input
					type="email"
					name="email"
					bind:value={email}
					required
					autocomplete="email"
					disabled={methods.isPending}
				/>
			</label>
			{#if errorMessage}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
			{/if}
			<div>
				<Button type="submit" loading={busy} disabled={methods.isPending}>Request passcode</Button>
			</div>
		</form>
	{/if}

	<a class="text-action mt-6 inline-block text-sm hover:underline" href={resolve('/login')}>
		Back to sign in
	</a>
</Card>
