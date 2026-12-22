<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { beginPasskeyLogin, finishPasskeyLogin } from '$lib/api/mfa';
	import { ApiError } from '$lib/api/client';
	import { runPasskeyAssertion, WebauthnError } from '$lib/webauthn/adapter';
	import { login } from '$lib/api/queries/auth';
	import { oidcSignInHref, stepUpPasswordOutcome } from '$lib/auth/mfa-flow';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import Button from '$lib/components/ui/button.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import {
		cancelStepUp,
		completeStepUp,
		recordFactorProof,
		recordSignIn,
		stepUpChallenge,
	} from '$lib/stores/session.svelte';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	/** Email of the signed-in user, for password re-entry. */
	let { email }: { email: string } = $props();

	const challenge = $derived($stepUpChallenge);

	// Bind through `Dialog`'s bindable so Esc/backdrop closes cancel the
	// waiting action instead of leaving it hung on a closed modal.
	let open = $state(false);
	$effect(() => {
		if (challenge) open = true;
	});
	$effect(() => {
		if (!open) cancelStepUp();
	});

	const REASON_COPY: Record<string, string> = {
		passkey_enrollment: 'Confirm your identity before registering a passkey.',
		factor_enrollment: 'Confirm your identity before adding a second factor.',
		factor_removal: 'Confirm your identity before removing a factor.',
	};

	const intro = $derived(
		challenge
			? (REASON_COPY[challenge.reason] ??
					'Your last sign-in is too old for this action. Prove your identity again.')
			: ''
	);

	const offerPassword = $derived(challenge?.methods.includes('password') ?? false);
	const offerPasskey = $derived(challenge?.methods.includes('passkey') ?? false);
	const offerOidc = $derived(challenge?.methods.includes('oidc') ?? false);
	const hasActionableOption = $derived(
		(offerPassword && Boolean(email)) || offerPasskey || offerOidc
	);

	let password = $state('');
	let busy = $state(false);
	let errorMessage = $state<string | null>(null);

	const returnPath = $derived(`${$page.url.pathname}${$page.url.search}`);

	async function submitPassword(event: FormSubmitEvent) {
		event.preventDefault();
		if (busy || !email || !password) return;
		busy = true;
		errorMessage = null;
		try {
			// A successful sign-in mints a session whose `amr` carries `pwd`
			// (spec 10 step-up: password re-entry inside the 10-minute window).
			const response = await login(email, password);
			const outcome = stepUpPasswordOutcome(response, returnPath);
			password = '';
			if (outcome.kind === 'pending-mfa') {
				// The deployment gates every password login behind a second
				// factor: this is a pending sign-in, not a completed step-up.
				// Cancel the waiting action and route through the pending-MFA
				// screen, which returns here with a rotated session.
				cancelStepUp();
				// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with appended query string
				await goto(`${resolve('/(auth)/auth/mfa')}${outcome.search}`);
				return;
			}
			recordFactorProof('pwd');
			completeStepUp();
		} catch (err) {
			errorMessage = err instanceof ApiError ? err.message : 'Could not confirm your password.';
		} finally {
			busy = false;
		}
	}

	async function usePasskey() {
		if (busy) return;
		busy = true;
		errorMessage = null;
		try {
			const ceremony = await beginPasskeyLogin();
			const credential = await runPasskeyAssertion(ceremony.challenge);
			await finishPasskeyLogin({ ceremony_id: ceremony.ceremony_id, credential });
			recordSignIn('passkey', ['webauthn', 'mfa']);
			completeStepUp();
		} catch (err) {
			errorMessage =
				err instanceof WebauthnError || err instanceof ApiError
					? err.message
					: 'The passkey request failed.';
		} finally {
			busy = false;
		}
	}

	function backToSignIn() {
		// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with appended query string
		void goto(`${resolve('/(auth)/login')}?redirect_uri=${encodeURIComponent(returnPath)}`);
	}
</script>

{#if challenge}
	<Dialog bind:open title="Confirm it's you">
		<p>{intro}</p>

		{#if errorMessage}
			<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
		{/if}

		{#if offerPassword && email}
			<form class="mt-4 flex flex-col gap-3" onsubmit={submitPassword}>
				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Password for {email}</span>
					<Input
						type="password"
						name="step-up-password"
						bind:value={password}
						required
						autocomplete="current-password"
					/>
				</label>
				<div>
					<Button type="submit" size="sm" loading={busy} disabled={!password}>
						Confirm password
					</Button>
				</div>
			</form>
		{/if}

		{#if offerPasskey}
			<div class={offerPassword && email ? 'mt-4' : 'mt-4'}>
				<Button variant="outline" size="sm" onclick={usePasskey} disabled={busy}>
					Use a passkey
				</Button>
			</div>
		{/if}

		{#if offerOidc}
			<div class="mt-4">
				<!-- eslint-disable svelte/no-navigation-without-resolve -- OIDC entry point is a server route, not a SvelteKit page -->
				<a
					class="text-action text-sm hover:underline"
					href={oidcSignInHref(returnPath)}
					onclick={cancelStepUp}
					data-sveltekit-reload
				>
					Sign in with your identity provider, then run this action again
				</a>
				<!-- eslint-enable svelte/no-navigation-without-resolve -->
			</div>
		{/if}

		{#if !hasActionableOption}
			<p class="mt-4">
				This deployment cannot re-confirm the factor from here. Sign out, sign in again, and run
				this action within 10 minutes.
			</p>
			<div class="mt-3">
				<Button variant="outline" size="sm" onclick={backToSignIn}>Go to sign-in</Button>
			</div>
		{/if}

		{#snippet footer()}
			<Button variant="ghost" size="sm" onclick={cancelStepUp}>Cancel</Button>
		{/snippet}
	</Dialog>
{/if}
