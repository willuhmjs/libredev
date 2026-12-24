<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { goto, invalidateAll } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { verifyMfaCode } from '$lib/api/mfa';
	import { ApiError } from '$lib/api/client';
	import { mfaKeys, mfaStatusQueryOptions } from '$lib/api/queries/mfa';
	import { loginRedirectTarget } from '$lib/guard';
	import { normalizeRecoveryCode, recoveryOutcomeAfterUse } from '$lib/auth/mfa-flow';
	import { recordFactorProof } from '$lib/stores/session.svelte';
	import { downloadTextFile } from '$lib/utils';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const status = createQuery(() => mfaStatusQueryOptions());
	const queryClient = useQueryClient();

	let code = $state('');
	let busy = $state(false);
	let errorMessage = $state<string | null>(null);

	/** Spent-code result: remaining count, plus a fresh set if one was minted. */
	let outcome = $state<{ remaining: number; freshlyIssued: string[] | null } | null>(null);

	const target = $derived(loginRedirectTarget($page.url.searchParams));

	async function finishSignIn() {
		await queryClient.invalidateQueries({ queryKey: mfaKeys.all });
		recordFactorProof('otp');
		await invalidateAll();
		await goto(resolve(target));
	}

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		const normalized = normalizeRecoveryCode(code);
		if (!normalized) {
			errorMessage = 'Recovery codes look like XXXXX-XXXXX-XXXXX.';
			return;
		}
		busy = true;
		errorMessage = null;
		try {
			const response = await verifyMfaCode(normalized);
			// The server consumed exactly this code and set the session cookie;
			// spending a code on a staged enrollment mints a brand-new set.
			outcome = recoveryOutcomeAfterUse(status.data?.recovery_codes_remaining ?? 0, response);
			code = '';
		} catch (err) {
			errorMessage = err instanceof ApiError ? err.message : 'The verification request failed.';
		} finally {
			busy = false;
		}
	}

	function downloadCodes() {
		if (!outcome?.freshlyIssued) return;
		downloadTextFile(
			'libredev-recovery-codes.txt',
			[
				'libredev recovery codes (each works once):',
				'',
				...outcome.freshlyIssued,
				'',
				'Store these somewhere safe. Losing them means an administrator must reset your access.',
			].join('\n')
		);
	}
</script>

<Card class="p-8">
	{#if outcome}
		<h1 class="text-content text-base font-semibold">Recovery code used</h1>
		<p class="text-content-muted mt-1 text-sm" role="status">
			{#if outcome.freshlyIssued}
				That code completed a pending authenticator setup, so a fresh set of
				{outcome.freshlyIssued.length} codes replaces the old ones. Recovery codes left after this sign-in:
				{outcome.remaining}.
			{:else}
				That code is spent. Recovery codes left: {outcome.remaining}.
			{/if}
		</p>

		{#if outcome.freshlyIssued}
			<p class="text-content-muted mt-4 text-sm">
				These codes are shown once and cannot be retrieved later.
			</p>
			<ul
				class="border-line bg-canvas text-content font-code mt-3 grid gap-1 rounded-md border p-4 text-xs"
			>
				{#each outcome.freshlyIssued as issued (issued)}
					<li>{issued}</li>
				{/each}
			</ul>
			<div class="mt-3">
				<Button variant="outline" size="sm" onclick={downloadCodes}>Download codes</Button>
			</div>
		{/if}

		<div class="mt-6">
			<Button onclick={() => void finishSignIn()}>Continue to sign in</Button>
		</div>
	{:else}
		<h1 class="text-content text-base font-semibold">Use a recovery code</h1>
		<p class="text-content-muted mt-1 text-sm">
			Each recovery code works once and finishes this sign-in.
			{#if status.data}
				{status.data.recovery_codes_remaining} left on this account.
			{/if}
		</p>

		<form class="mt-6 flex flex-col gap-4" onsubmit={submit}>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Recovery code</span>
				<Input
					name="recovery-code"
					autocomplete="one-time-code"
					autofocus
					spellcheck="false"
					placeholder="XXXXX-XXXXX-XXXXX"
					bind:value={code}
					required
				/>
			</label>

			{#if errorMessage}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
			{/if}

			<Button type="submit" class="w-full" loading={busy} disabled={!code.trim()}>
				Use recovery code
			</Button>
		</form>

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
