<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import { createMutation } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import { createTokenMutationOptions } from '$lib/api/queries/directories';
	import Button from '$lib/components/ui/button.svelte';

	const mint = createMutation(() => createTokenMutationOptions());
	let token = $state<string | null>(null);
	let error = $state<string | null>(null);
	let copied = $state(false);

	onMount(() => {
		void mintToken();
	});

	async function mintToken(): Promise<void> {
		if (token || mint.isPending) return;
		error = null;
		copied = false;
		try {
			const created = await mint.mutateAsync({ name: `cli-auth-${new Date().toISOString()}` });
			token = created.token;
		} catch (cause) {
			error = cause instanceof ApiError ? cause.message : 'Could not create the CLI token.';
		}
	}

	async function copyToken(): Promise<void> {
		if (!token) return;
		try {
			await navigator.clipboard.writeText(token);
			copied = true;
		} catch {
			error = 'Copy failed. Select the token text and copy it manually.';
		}
	}
</script>

<svelte:head>
	<title>CLI authentication · LibreDev</title>
	<meta name="robots" content="noindex,nofollow,noarchive" />
</svelte:head>

<div class="flex flex-col gap-4 text-center">
	<div>
		<h1 class="text-content text-lg font-semibold">Session token</h1>
		<p class="text-content-muted mt-2 text-sm">
			Copy the token below and paste it in your terminal.
		</p>
	</div>

	{#if token}
		<div class="flex gap-2">
			<input
				class="border-line bg-surface text-content font-code w-full rounded-md border px-3 py-2 text-xs"
				readonly
				value={token}
				aria-label="Session token"
				autocomplete="off"
				spellcheck="false"
				onfocus={(event) => event.currentTarget.select()}
			/>
			<Button variant="outline" onclick={copyToken}>{copied ? 'Copied' : 'Copy token'}</Button>
		</div>
		<p class="text-content-muted text-xs">
			This token is shown once. You can revoke it from
			<a class="text-action hover:underline" href={resolve('/(app)/@me/settings/tokens')}>
				API tokens
			</a>.
		</p>
	{:else if error}
		<p class="text-sm text-[var(--ld-danger)]" role="alert">{error}</p>
		<Button variant="outline" onclick={() => void mintToken()}>Try again</Button>
	{:else}
		<p class="text-content-muted text-sm" role="status">Creating your CLI token…</p>
	{/if}
</div>
