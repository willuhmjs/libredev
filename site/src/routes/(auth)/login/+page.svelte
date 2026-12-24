<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { goto, invalidateAll } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import {
		authMethodsQueryOptions,
		login,
		loginWithOneTimeCode,
		setupStatusQueryOptions,
	} from '$lib/api/queries/auth';
	import { beginPasskeyLogin, finishPasskeyLogin } from '$lib/api/mfa';
	import { loginRequiresMfa, oidcSignInHref, showOidcSignIn } from '$lib/auth/mfa-flow';
	import { githubSignInHref, showGithubSignIn } from '$lib/github-signin';
	import { loginRedirectTarget } from '$lib/guard';
	import { runPasskeyAssertion, WebauthnError } from '$lib/webauthn/adapter';
	import { recordSignIn } from '$lib/stores/session.svelte';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { toast } from '$lib/toast';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const methods = createQuery(() => authMethodsQueryOptions());
	const setup = createQuery(() => setupStatusQueryOptions());

	let email = $state('');
	let password = $state('');
	let code = $state('');
	let codeMode = $state(false);
	let submitting = $state(false);
	let errorMessage = $state<string | null>(null);

	const target = $derived(loginRedirectTarget($page.url.searchParams));

	/**
	 * One place for every credential path (password, one-time code, passkey)
	 * to land: either a usable session or the pending-MFA screen with the
	 * final destination preserved (spec 10 gate).
	 */
	async function afterSignIn(mfaRequired: boolean): Promise<void> {
		if (mfaRequired) {
			toast.info('Second factor required', 'Finish signing in with your authenticator.');
			// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with appended query string
			await goto(`${resolve('/(auth)/auth/mfa')}?redirect_uri=${encodeURIComponent(target)}`);
			return;
		}
		toast.success('Signed in');
		await invalidateAll();
		await goto(resolve(target));
	}

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		submitting = true;
		errorMessage = null;
		try {
			const response = await login(email, password);
			recordSignIn('password', ['pwd']);
			await afterSignIn(loginRequiresMfa(response));
		} catch (err) {
			// Uniform server prose covers unknown account, wrong password, and
			// passkey-only refusals; render the envelope message verbatim.
			errorMessage = err instanceof ApiError ? err.message : 'Login failed';
		} finally {
			submitting = false;
		}
	}

	async function submitCode(event: FormSubmitEvent) {
		event.preventDefault();
		submitting = true;
		errorMessage = null;
		try {
			// One-time login codes are single-use `ldv_ot_` tokens from the
			// server CLI or an administrator reset; they claim no `amr` bits,
			// so step-up will still ask for a fresh proof.
			const response = await loginWithOneTimeCode(code.trim());
			recordSignIn('password', []);
			await afterSignIn(loginRequiresMfa(response));
		} catch (err) {
			errorMessage = err instanceof ApiError ? err.message : 'The code was not accepted.';
		} finally {
			submitting = false;
		}
	}

	async function signInWithPasskey() {
		submitting = true;
		errorMessage = null;
		try {
			const ceremony = await beginPasskeyLogin();
			const credential = await runPasskeyAssertion(ceremony.challenge);
			await finishPasskeyLogin({ ceremony_id: ceremony.ceremony_id, credential });
			recordSignIn('passkey', ['webauthn', 'mfa']);
			await afterSignIn(false);
		} catch (err) {
			errorMessage =
				err instanceof WebauthnError || err instanceof ApiError
					? err.message
					: 'Passkey sign-in failed.';
		} finally {
			submitting = false;
		}
	}
</script>

<Card class="p-8">
	<h1 class="text-content text-base font-semibold">Sign in</h1>
	<p class="text-content-muted mt-1 text-sm">Access your development environments.</p>

	{#if codeMode}
		<form class="mt-6 flex flex-col gap-4" onsubmit={submitCode}>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">One-time login code</span>
				<Input
					name="one-time-code"
					bind:value={code}
					required
					autocomplete="one-time-code"
					spellcheck="false"
					placeholder="ldv_ot_..."
				/>
				<span class="text-content-faint text-xs">
					A single-use code from your administrator or the server CLI. It signs in once; set a
					password under Settings afterwards.
				</span>
			</label>

			{#if errorMessage}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
			{/if}

			<Button type="submit" class="mt-2 w-full" loading={submitting} disabled={!code.trim()}>
				Use code
			</Button>
			<button
				type="button"
				class="text-content-muted text-sm hover:underline"
				onclick={() => {
					codeMode = false;
					errorMessage = null;
				}}
			>
				Sign in with a password instead
			</button>
		</form>
	{:else}
		<form class="mt-6 flex flex-col gap-4" onsubmit={submit}>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Email</span>
				<Input type="email" name="email" bind:value={email} required autocomplete="username" />
			</label>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Password</span>
				<Input
					type="password"
					name="password"
					bind:value={password}
					required
					autocomplete="current-password"
				/>
			</label>

			{#if errorMessage}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
			{/if}

			<QueryState
				pending={methods.isPending}
				error={methods.error}
				hasData={Boolean(methods.data)}
				loadingText="Checking sign-in methods…"
				errorTitle="Sign-in methods unavailable"
			>
				{#if methods.data && !methods.data.password}
					<p class="text-content-muted text-sm" role="status">
						Password sign-in is disabled on this deployment; use the configured identity provider.
					</p>
				{/if}
			</QueryState>

			<Button
				type="submit"
				class="mt-2 w-full"
				loading={submitting}
				disabled={methods.isSuccess && !methods.data.password}
			>
				Sign in
			</Button>
		</form>

		{#if showOidcSignIn(methods.data)}
			<!-- eslint-disable svelte/no-navigation-without-resolve -- OIDC entry point is a server route, not a SvelteKit page -->
			<a
				class="border-line bg-surface text-content hover:bg-canvas mt-4 inline-flex h-9 w-full items-center justify-center rounded-md border text-sm font-medium transition-colors"
				href={oidcSignInHref(target)}
				data-sveltekit-reload
			>
				Continue with single sign-on
			</a>
			<!-- eslint-enable svelte/no-navigation-without-resolve -->
		{/if}

		{#if showGithubSignIn(methods.data)}
			<!-- eslint-disable svelte/no-navigation-without-resolve -- GitHub sign-in entry point is a server route, not a SvelteKit page -->
			<a
				class="border-line bg-surface text-content hover:bg-canvas mt-2 inline-flex h-9 w-full items-center justify-center rounded-md border text-sm font-medium transition-colors"
				href={githubSignInHref(target)}
				data-sveltekit-reload
			>
				Continue with GitHub
			</a>
			<!-- eslint-enable svelte/no-navigation-without-resolve -->
		{/if}

		{#if methods.data?.mfa}
			<Button
				variant="outline"
				class="mt-2 w-full"
				onclick={signInWithPasskey}
				disabled={submitting}
			>
				Sign in with a passkey
			</Button>
		{/if}

		{#if methods.data?.password}
			<button
				type="button"
				class="text-content-muted mt-4 text-xs hover:underline"
				onclick={() => {
					codeMode = true;
					errorMessage = null;
				}}
			>
				Have a one-time login code?
			</button>
		{/if}
	{/if}

	{#if setup.isPending}
		<p class="text-content-muted mt-6 text-center text-xs" role="status">Checking initial setup…</p>
	{:else if setup.error}
		<p class="text-content-muted mt-6 text-center text-xs" role="alert">
			Initial setup status unavailable. You can still sign in.
		</p>
	{:else if setup.data && !setup.data.has_first_user && setup.data.password_enabled}
		<p class="text-content-muted mt-6 text-center text-xs">
			First run?
			<a class="text-action hover:underline" href={resolve('/(auth)/create-user')}>
				Create the admin account
			</a>
		</p>
	{:else if setup.data && setup.data.has_first_user}
		<p class="text-content-muted mt-6 text-center text-xs">Initial setup is complete.</p>
	{:else if setup.data && !setup.data.password_enabled}
		<p class="text-content-muted mt-6 text-center text-xs">
			Password-based initial setup is disabled.
		</p>
	{:else}
		<p class="text-content-muted mt-6 text-center text-xs" role="alert">
			Initial setup status unavailable.
		</p>
	{/if}
</Card>
