<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { goto, invalidateAll } from '$app/navigation';
	import { resolve } from '$app/paths';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import { bootstrap, setupStatusQueryOptions } from '$lib/api/queries/auth';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { toast } from '$lib/toast';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const setup = createQuery(() => setupStatusQueryOptions());

	// First-run bootstrap only: no seeded admin ships (decision F7). The
	// endpoint is single-use; once an admin exists the server returns 403/409.
	// The server refuses bootstrap without the applicable setup token
	// (decision C11), so the operator pastes it here: it is either the
	// configured value or the one-time line printed on the server console.
	let setupToken = $state('');
	let email = $state('');
	let username = $state('');
	let password = $state('');
	let confirm = $state('');
	let submitting = $state(false);
	let errorMessage = $state<string | null>(null);

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		if (password !== confirm) {
			errorMessage = 'Passwords do not match';
			return;
		}
		if (password.length < 8) {
			errorMessage = 'Password must be at least 8 characters';
			return;
		}
		submitting = true;
		errorMessage = null;
		try {
			await bootstrap({
				email,
				username,
				password,
				...(setup.data?.setup_token_required ? { setup_token: setupToken } : {}),
			});
			toast.success('Admin account created', 'You are signed in.');
			// The next visit must not reuse the pre-bootstrap setup projection.
			void setup.refetch();
			await invalidateAll();
			await goto(resolve('/(app)/templates'));
		} catch (err) {
			if (err instanceof ApiError) {
				errorMessage = err.validations?.[0]?.detail
					? `${err.message}: ${err.validations[0].detail}`
					: err.message;
			} else {
				errorMessage = 'Could not create the account';
			}
		} finally {
			submitting = false;
		}
	}
</script>

<Card class="p-8">
	<h1 class="text-content text-base font-semibold">Account setup</h1>

	{#if setup.isPending}
		<p class="text-content-muted mt-1 text-sm" role="status">Checking initial setup…</p>
	{:else if setup.error || !setup.data}
		<p class="text-content-muted mt-1 text-sm" role="alert">
			Initial setup status unavailable. We could not determine whether an admin exists.
		</p>
	{:else if setup.data.has_first_user}
		<p class="text-content-muted mt-1 text-sm">
			Initial setup is already complete. The first account cannot be created again.
		</p>
	{:else if !setup.data.password_enabled}
		<p class="text-content-muted mt-1 text-sm">
			Password-based initial setup is disabled on this deployment.
		</p>
	{:else}
		<p class="text-content-muted mt-1 text-sm">
			{#if setup.data.setup_token_required}
				A setup token is required. Use the configured token or the one-time token printed on the
				server console. If neither is available, contact the operator; bootstrap will refuse without
				an applicable token.
			{:else}
				No setup token is required for this setup.
			{/if}
			The account you create here owns the instance bootstrap; it cannot be repeated.
		</p>

		<form class="mt-6 flex flex-col gap-4" onsubmit={submit}>
			{#if setup.data.setup_token_required}
				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Setup token</span>
					<Input
						type="password"
						name="setup_token"
						bind:value={setupToken}
						required
						autocomplete="one-time-code"
					/>
					<span class="text-content-muted text-xs">
						Printed on the server console at first boot, or set via LIBREDEV_SETUP_TOKEN.
					</span>
				</label>
			{/if}
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Email</span>
				<Input type="email" name="email" bind:value={email} required autocomplete="email" />
			</label>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Username</span>
				<Input
					name="username"
					bind:value={username}
					required
					pattern="[a-z0-9-]+"
					autocomplete="username"
				/>
			</label>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Password</span>
				<Input
					type="password"
					name="password"
					bind:value={password}
					required
					autocomplete="new-password"
				/>
			</label>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Confirm password</span>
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

			<Button type="submit" class="mt-2 w-full" loading={submitting}>Create admin account</Button>
		</form>
	{/if}

	<p class="text-content-muted mt-6 text-center text-xs">
		<a class="text-action hover:underline" href={resolve('/(auth)/login')}>Back to sign in</a>
	</p>
</Card>
