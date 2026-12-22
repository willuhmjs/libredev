<script lang="ts">
	import { goto, invalidateAll } from '$app/navigation';
	import { resolve } from '$app/paths';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import { bootstrap } from '$lib/api/queries/auth';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { toast } from '$lib/toast';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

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
			await bootstrap({ email, username, password, setup_token: setupToken });
			toast.success('Admin account created', 'You are signed in.');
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
	<h1 class="text-content text-base font-semibold">Create the first account</h1>
	<p class="text-content-muted mt-1 text-sm">
		This deployment has no admin yet. The account you create here owns the instance bootstrap; it
		cannot be repeated.
	</p>

	<form class="mt-6 flex flex-col gap-4" onsubmit={submit}>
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

	<p class="text-content-muted mt-6 text-center text-xs">
		Already bootstrapped? <a class="text-action hover:underline" href={resolve('/(auth)/login')}
			>Sign in</a
		>
	</p>
</Card>
