<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/stores';
	import { resolve } from '$app/paths';
	import { createQuery } from '@tanstack/svelte-query';
	import { authMethodsQueryOptions } from '$lib/api/queries/auth';
	import { redeemOneTimePasscode } from '$lib/api/authn';
	import { ApiError } from '$lib/api/client';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { toast } from '$lib/toast';

	let email = $state($page.url.searchParams.get('email') ?? '');
	let otp = $state('');
	let password = $state('');
	let confirm = $state('');
	let busy = $state(false);
	let errorMessage = $state<string | null>(null);

	// Redemption is a password-based recovery path: while the deployment sets
	// `disable_password_auth` the server refuses it (403), so the form shows
	// the same honest disabled posture as the request page.
	const methods = createQuery(() => authMethodsQueryOptions());
	const disabled = $derived(methods.data && !methods.data.password);

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		if (disabled || !email.trim() || !otp.trim() || !password || !confirm || busy) return;
		if (password !== confirm) {
			errorMessage = 'Passwords do not match.';
			return;
		}
		busy = true;
		errorMessage = null;
		try {
			await redeemOneTimePasscode({ email: email.trim(), otp: otp.trim(), password });
			toast.success('Password updated', 'Sign in with your new password.');
			await goto(resolve('/(auth)/login'));
		} catch (err) {
			if (err instanceof ApiError) {
				const validation = err.validations?.[0];
				errorMessage = validation ? `${err.message}: ${validation.detail}` : err.message;
			} else {
				errorMessage = 'Could not change the password.';
			}
		} finally {
			busy = false;
		}
	}
</script>

<Card class="p-6">
	<h1 class="text-content text-base font-semibold">Choose a new password</h1>

	{#if disabled}
		<p class="text-content-muted mt-4 text-sm" role="status">
			Password authentication is disabled for this deployment. Contact an administrator for account
			recovery.
		</p>
	{:else}
	<form class="mt-4 flex flex-col gap-4" onsubmit={submit}>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Email</span>
			<Input type="email" name="email" bind:value={email} required autocomplete="email" />
		</label>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">One-time passcode</span>
			<Input
				name="otp"
				bind:value={otp}
				required
				inputmode="numeric"
				autocomplete="one-time-code"
			/>
		</label>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">New password</span>
			<Input
				type="password"
				name="password"
				bind:value={password}
				required
				autocomplete="new-password"
			/>
		</label>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Confirm new password</span>
			<Input
				type="password"
				name="confirm"
				bind:value={confirm}
				required
				autocomplete="new-password"
			/>
		</label>
		{#if errorMessage}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
		{/if}
		<div>
			<Button type="submit" loading={busy}>Change password</Button>
		</div>
	</form>
	{/if}

	<a class="text-action mt-6 inline-block text-sm hover:underline" href={resolve('/login')}>
		Back to sign in
	</a>
</Card>
