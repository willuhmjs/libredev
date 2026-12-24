<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { goto, invalidateAll } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { enrollTotp, verifyMfaCode } from '$lib/api/mfa';
	import { ApiError } from '$lib/api/client';
	import { mfaKeys, mfaStatusQueryOptions } from '$lib/api/queries/mfa';
	import type { TotpEnrollment } from '$lib/api/types.gen';
	import { loginRedirectTarget } from '$lib/guard';
	import { normalizeTotpCode, pendingFactorChoices } from '$lib/auth/mfa-flow';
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

	// The delivered gate lets a pending session enroll TOTP (handlers.rs
	// `mfa_enroll` step-up note: a `--require-mfa=totp` signup enrolls inside
	// its own pending gate), so an account with no factor is not stuck.
	let enrollDraft = $state<TotpEnrollment | null>(null);
	// Set once a verification completed the sign-in; the codes ride the same
	// response and are shown once before continuing (handlers.rs
	// `finish_pending` mints them on first confirmation).
	let completionCodes = $state<string[] | null>(null);

	const target = $derived(loginRedirectTarget($page.url.searchParams));
	const choices = $derived(pendingFactorChoices(status.data));
	const noFactor = $derived(
		!status.isPending && !status.isError && choices.length === 0 && !completionCodes
	);

	// The pending gate is carried only by its 5-minute cookie; a 401 means it
	// expired or was completed elsewhere, so starting over is the only truth.
	const expired = $derived(
		status.isError &&
			status.error instanceof ApiError &&
			(status.error.status === 401 || status.error.status === 403)
	);

	async function finishSignIn(): Promise<void> {
		// The pending cookie is cleared and the real session cookie is set by
		// the server on success; refresh `me` and continue to the destination.
		await queryClient.invalidateQueries({ queryKey: mfaKeys.all });
		recordFactorProof('otp');
		await invalidateAll();
		await goto(resolve(target));
	}

	async function startEnroll(): Promise<void> {
		if (busy) return;
		busy = true;
		errorMessage = null;
		try {
			enrollDraft = await enrollTotp();
		} catch (err) {
			if (err instanceof ApiError && err.status === 409) {
				// An enrollment landed elsewhere (or raced); re-read the gate.
				enrollDraft = null;
				await queryClient.invalidateQueries({ queryKey: mfaKeys.status() });
				errorMessage = err.message;
			} else {
				errorMessage = err instanceof ApiError ? err.message : 'Could not start setup.';
			}
		} finally {
			busy = false;
		}
	}

	async function confirmEnroll(event: FormSubmitEvent) {
		event.preventDefault();
		const normalized = normalizeTotpCode(code);
		if (!normalized) {
			errorMessage = 'Enter the six-digit code from your authenticator app.';
			return;
		}
		busy = true;
		errorMessage = null;
		try {
			const response = await verifyMfaCode(normalized);
			if (!response.session_token) {
				errorMessage = 'The code was accepted, but this sign-in step did not complete.';
				return;
			}
			if (response.recovery_codes && response.recovery_codes.length > 0) {
				// The session cookie is already set; hold here only long
				// enough to show the one-time recovery codes, then continue.
				completionCodes = response.recovery_codes;
				enrollDraft = null;
				code = '';
				return;
			}
			await finishSignIn();
		} catch (err) {
			errorMessage = err instanceof ApiError ? err.message : 'The verification request failed.';
		} finally {
			busy = false;
		}
	}

	function downloadCodes() {
		if (!completionCodes) return;
		downloadTextFile(
			'libredev-recovery-codes.txt',
			[
				'libredev recovery codes (each works once):',
				'',
				...completionCodes,
				'',
				'Store these somewhere safe. Losing them means an administrator must reset your access.',
			].join('\n')
		);
	}
</script>

<Card class="p-8">
	{#if expired}
		<h1 class="text-content text-base font-semibold">Sign-in step expired</h1>
		<p class="text-content-muted mt-1 text-sm">
			This second-factor step lasts five minutes. Sign in again to start a new one.
		</p>
		<a
			class="text-action mt-6 inline-block text-sm hover:underline"
			href={resolve('/(auth)/login')}
		>
			Back to sign in
		</a>
	{:else if completionCodes}
		<h1 class="text-content text-base font-semibold">Authenticator enrolled</h1>
		<p class="text-content-muted mt-1 text-sm" role="status">
			Your sign-in is complete. Save these {completionCodes.length} recovery codes; each one works once
			if you lose the authenticator. They are shown now and cannot be retrieved later.
		</p>
		<ul
			class="border-line bg-canvas text-content font-code mt-3 grid gap-1 rounded-md border p-4 text-xs"
		>
			{#each completionCodes as issued (issued)}
				<li>{issued}</li>
			{/each}
		</ul>
		<div class="mt-4 flex gap-2">
			<Button variant="outline" size="sm" onclick={downloadCodes}>Download codes</Button>
			<Button size="sm" onclick={() => void finishSignIn()}>Continue</Button>
		</div>
	{:else}
		<h1 class="text-content text-base font-semibold">Confirm it's you</h1>
		<p class="text-content-muted mt-1 text-sm">
			Enter the six-digit code from your authenticator app to finish signing in.
		</p>

		{#if enrollDraft}
			<p class="text-content-muted mt-4 text-sm">
				Enter this setup key in your authenticator app, then confirm with the code it shows.
				Confirming finishes this sign-in and issues your recovery codes.
			</p>
			<label class="mt-3 flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Setup key</span>
				<input
					class="border-line bg-surface text-content font-code w-full rounded-md border px-3 py-2 text-xs"
					readonly
					value={enrollDraft.secret}
					onfocus={(event) => event.currentTarget.select()}
				/>
			</label>
			<p class="text-content-faint mt-2 text-xs">
				Setup URL for apps that accept a link:
				<span class="font-code break-all">{enrollDraft.otpauth_url}</span>
			</p>
		{:else}
			{#if errorMessage}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
			{/if}
		{/if}

		{#if !noFactor || enrollDraft}
			<form class="mt-6 flex flex-col gap-4" onsubmit={confirmEnroll}>
				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Authenticator code</span>
					<Input
						name="totp"
						inputmode="numeric"
						autocomplete="one-time-code"
						autofocus
						maxlength={8}
						spellcheck="false"
						placeholder="123456"
						bind:value={code}
						required
					/>
					<span class="text-content-faint text-xs">
						Codes change every 30 seconds. If this code was just rejected, wait for the next one and
						submit again; each code works once.
					</span>
				</label>

				{#if errorMessage && enrollDraft}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
				{/if}

				<Button type="submit" class="w-full" loading={busy} disabled={!code.trim()}>
					{enrollDraft ? 'Confirm and finish signing in' : 'Verify'}
				</Button>
			</form>
		{:else}
			<div class="mt-6">
				<p class="text-content-muted text-sm">
					This deployment requires multi-factor authentication, but this account has no
					authenticator, passkey, or recovery code yet. You can enroll an authenticator now; the
					setup completes this sign-in.
				</p>
				<div class="mt-3">
					<Button loading={busy} onclick={() => void startEnroll()}>Set up authenticator</Button>
				</div>
			</div>
		{/if}

		{#if !status.isPending && !status.isError && choices.length > 0}
			<ul class="text-content-muted mt-6 flex flex-col gap-2 text-sm">
				{#if choices.includes('recovery')}
					<li>
						<!-- eslint-disable svelte/no-navigation-without-resolve -- resolved path with appended query string -->
						<a
							class="text-action hover:underline"
							href={`${resolve('/(auth)/auth/mfa/recovery')}?redirect_uri=${encodeURIComponent(target)}`}
						>
							Use a recovery code
						</a>
						<!-- eslint-enable svelte/no-navigation-without-resolve -->
					</li>
				{/if}
				{#if choices.includes('passkey')}
					<li>
						<!-- eslint-disable svelte/no-navigation-without-resolve -- resolved path with appended query string -->
						<a
							class="text-action hover:underline"
							href={`${resolve('/(auth)/auth/mfa/passkey')}?redirect_uri=${encodeURIComponent(target)}`}
						>
							Use a passkey instead
						</a>
						<!-- eslint-enable svelte/no-navigation-without-resolve -->
					</li>
				{/if}
				<li>
					<a class="text-content-muted hover:underline" href={resolve('/(auth)/login')}>
						Start over
					</a>
				</li>
			</ul>
		{:else if noFactor || enrollDraft}
			<p class="text-content-muted mt-6">
				<a class="text-content-muted hover:underline" href={resolve('/(auth)/login')}>Start over</a>
			</p>
		{/if}
	{/if}
</Card>
