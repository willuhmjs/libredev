<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { authMethodsQueryOptions } from '$lib/api/queries/auth';
	import { myOidcClaimsQueryOptions } from '$lib/api/queries/oidc-claims';
	import { formatOidcClaims } from '$lib/api/oidc-claims';
	import { beginGithubConversion, beginOidcConversion, changePassword } from '$lib/api/authn';
	import { showGithubSignIn } from '$lib/github-signin';
	import {
		beginPasskeyRegistration,
		deletePasskey,
		disableTotp,
		enrollTotp,
		finishPasskeyRegistration,
		verifyMfaCode,
	} from '$lib/api/mfa';
	import { ApiError } from '$lib/api/client';
	import { mfaKeys, mfaStatusQueryOptions, passkeysQueryOptions } from '$lib/api/queries/mfa';
	import type { TotpEnrollment } from '$lib/api/types.gen';
	import { credentialTransports, runPasskeyCreation, WebauthnError } from '$lib/webauthn/adapter';
	import { clearSession, withStepUpRetry } from '$lib/stores/session.svelte';
	import { downloadTextFile } from '$lib/utils';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { toast } from '$lib/toast';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const queryClient = useQueryClient();
	const methods = createQuery(() => authMethodsQueryOptions());
	const mfaEnabled = $derived(methods.data?.mfa === true);
	// Gated on the capability flag so a deployment without the MFA module is
	// never probed; the screens stay on their honest "not enabled" copy.
	const status = createQuery(() => ({
		...mfaStatusQueryOptions(),
		enabled: mfaEnabled,
	}));
	const passkeys = createQuery(() => ({
		...passkeysQueryOptions(),
		enabled: mfaEnabled,
	}));
	const oidcClaims = createQuery(() => ({
		...myOidcClaimsQueryOptions(methods.data?.oidc === true),
	}));

	function refreshSecurity() {
		void queryClient.invalidateQueries({ queryKey: mfaKeys.all });
	}

	function apiMessage(err: unknown, fallback: string): string {
		return err instanceof ApiError || err instanceof WebauthnError ? err.message : fallback;
	}

	function formatDate(value: string | null): string {
		if (!value) return 'never';
		const parsed = new Date(value);
		return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
	}

	type OidcClaimsErrorState = 'not-linked' | 'forbidden' | 'error';

	function getOidcClaimsErrorState(error: unknown): OidcClaimsErrorState {
		if (error instanceof ApiError) {
			if (error.status === 400) return 'not-linked';
			if (error.status === 403) return 'forbidden';
		}
		return 'error';
	}

	const claimsErrorState = $derived(getOidcClaimsErrorState(oidcClaims.error));
	const claimsErrorStatus = $derived(
		oidcClaims.error instanceof ApiError ? oidcClaims.error.status : null
	);
	const claimsEmpty = $derived(
		oidcClaims.data !== undefined && Object.keys(oidcClaims.data).length === 0
	);
	const formattedClaims = $derived(
		oidcClaims.data === undefined ? null : formatOidcClaims(oidcClaims.data)
	);

	// --- Change password -------------------------------------------------------

	let current = $state('');
	let next = $state('');
	let busy = $state(false);
	let errorMessage = $state<string | null>(null);

	async function changePasswordSubmit(event: FormSubmitEvent) {
		event.preventDefault();
		busy = true;
		errorMessage = null;
		try {
			// A successful change revokes every session server-side (and gains a
			// step-up gate once the wiring commit lands), so the sign-in page is
			// the only honest next stop.
			await withStepUpRetry(() => changePassword(current, next));
			current = '';
			next = '';
			clearSession();
			toast.success('Password updated', 'Sign in again to continue.');
			await goto(resolve('/(auth)/login'));
		} catch (err) {
			if (err instanceof ApiError) {
				const validation = err.validations?.[0];
				errorMessage = validation ? `${err.message}: ${validation.detail}` : err.message;
			} else {
				errorMessage = 'Could not update the password.';
			}
		} finally {
			busy = false;
		}
	}

	// --- OIDC account linking --------------------------------------------------

	let oidcPassword = $state('');
	let oidcBusy = $state(false);
	let oidcError = $state<string | null>(null);

	async function startOidcConversion(event: FormSubmitEvent) {
		event.preventDefault();
		if (oidcBusy || !oidcPassword) return;
		oidcBusy = true;
		oidcError = null;
		try {
			const response = await beginOidcConversion(oidcPassword, window.location.pathname);
			oidcPassword = '';
			// This is a full navigation, not an API fetch: the IdP must receive
			// the conversion state and the browser must retain the HttpOnly
			// conversion cookie through the callback.
			window.location.assign(response.login_url);
		} catch (err) {
			oidcError = apiMessage(err, 'Could not start single sign-on linking.');
		} finally {
			oidcBusy = false;
		}
	}

	// --- GitHub account linking ------------------------------------------------

	let githubPassword = $state('');
	let githubBusy = $state(false);
	let githubError = $state<string | null>(null);

	async function startGithubConversion(event: FormSubmitEvent) {
		event.preventDefault();
		if (githubBusy || !githubPassword) return;
		githubBusy = true;
		githubError = null;
		try {
			const response = await beginGithubConversion(githubPassword, window.location.pathname);
			githubPassword = '';
			// Keep both HttpOnly cookies in the browser across the GitHub
			// authorization redirect and the server callback.
			window.location.assign(response.login_url);
		} catch (err) {
			githubError = apiMessage(err, 'Could not start GitHub linking.');
		} finally {
			githubBusy = false;
		}
	}

	// --- TOTP enrollment -------------------------------------------------------

	let enrollDraft = $state<TotpEnrollment | null>(null);
	let totpCode = $state('');
	let issuedCodes = $state<string[] | null>(null);
	let totpBusy = $state(false);
	let totpError = $state<string | null>(null);

	async function startEnroll() {
		if (totpBusy) return;
		totpBusy = true;
		totpError = null;
		try {
			// Enrollment requires a first factor at most 10 minutes old; a stale
			// session raises the step-up modal and the call replays after proof.
			enrollDraft = await withStepUpRetry(() => enrollTotp());
		} catch (err) {
			totpError = apiMessage(err, 'Could not start authenticator setup.');
		} finally {
			totpBusy = false;
		}
	}

	async function confirmEnroll(event: FormSubmitEvent) {
		event.preventDefault();
		if (totpBusy || !totpCode.trim()) return;
		totpBusy = true;
		totpError = null;
		try {
			const response = await verifyMfaCode(totpCode.trim());
			issuedCodes = response.recovery_codes ?? [];
			enrollDraft = null;
			totpCode = '';
			refreshSecurity();
		} catch (err) {
			totpError = apiMessage(err, 'That code was not accepted.');
		} finally {
			totpBusy = false;
		}
	}

	async function disableFactor() {
		if (totpBusy) return;
		totpBusy = true;
		totpError = null;
		try {
			// Factor removal steps up like enrollment (handlers.rs `mfa_disable`
			// requires a fresh first factor), so a stale session answers 428 and
			// replays through the central modal.
			await withStepUpRetry(() => disableTotp());
			issuedCodes = null;
			refreshSecurity();
		} catch (err) {
			totpError = apiMessage(err, 'Could not remove the authenticator.');
		} finally {
			totpBusy = false;
		}
	}

	function downloadRecoveryCodes() {
		if (!issuedCodes) return;
		downloadTextFile(
			'libredev-recovery-codes.txt',
			[
				'libredev recovery codes (each works once):',
				'',
				...issuedCodes,
				'',
				'Store these somewhere safe. Losing them means an administrator must reset your access.',
			].join('\n')
		);
	}

	// --- Passkeys ---------------------------------------------------------------

	let nickname = $state('');
	let addBusy = $state(false);
	let addError = $state<string | null>(null);
	let deleteBusyId = $state<string | null>(null);

	async function addPasskey(event: FormSubmitEvent) {
		event.preventDefault();
		if (addBusy || !nickname.trim()) return;
		addBusy = true;
		addError = null;
		try {
			const name = nickname.trim();
			await withStepUpRetry(async () => {
				const ceremony = await beginPasskeyRegistration();
				const credential = await runPasskeyCreation(ceremony.challenge);
				await finishPasskeyRegistration({
					ceremony_id: ceremony.ceremony_id,
					credential,
					nickname: name,
					transports: credentialTransports(credential),
				});
			});
			nickname = '';
			toast.success('Passkey added');
			refreshSecurity();
		} catch (err) {
			addError = apiMessage(err, 'Could not add the passkey.');
		} finally {
			addBusy = false;
		}
	}

	async function removePasskey(id: string) {
		if (deleteBusyId) return;
		deleteBusyId = id;
		try {
			// Passkey removal steps up like enrollment and TOTP disable
			// (handlers.rs `delete_passkey` demands the same fresh primary
			// proof), so a stale session answers 428 and the delete replays
			// through the central modal once the factor is proven. The
			// refused attempt never touched the row.
			await withStepUpRetry(() => deletePasskey(id));
			refreshSecurity();
		} catch (err) {
			toast.error(apiMessage(err, 'Could not remove the passkey.'));
		} finally {
			deleteBusyId = null;
		}
	}
</script>

<h1 class="text-content text-lg font-semibold">Security</h1>
<p class="text-content-muted mt-1 text-sm">Password, second factors, and active sessions.</p>

<div class="mt-6 grid gap-6 lg:grid-cols-2">
	<div class="flex flex-col gap-6">
		<Card class="p-5">
			<h2 class="text-content text-sm font-semibold">Change password</h2>
			<form class="mt-3 flex flex-col gap-4" onsubmit={changePasswordSubmit}>
				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Current password</span>
					<Input
						type="password"
						name="current"
						bind:value={current}
						autocomplete="current-password"
						required
					/>
				</label>
				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">New password</span>
					<Input
						type="password"
						name="next"
						bind:value={next}
						autocomplete="new-password"
						required
					/>
				</label>
				{#if errorMessage}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
				{/if}
				<div>
					<Button type="submit" loading={busy} disabled={!current || !next}>Update password</Button>
				</div>
			</form>
			<p class="text-content-faint mt-3 text-xs">
				Changing your password signs out every active session.
			</p>
		</Card>

		{#if methods.data?.oidc}
			<Card class="p-5">
				<h2 class="text-content text-sm font-semibold">Link single sign-on</h2>
				<p class="text-content-muted mt-2 text-sm">
					Prove your current password, then sign in with your identity provider. The link is
					completed only after the provider verifies an email matching this account.
				</p>
				<form class="mt-4 flex flex-col gap-4" onsubmit={startOidcConversion}>
					<label class="flex flex-col gap-1.5 text-sm">
						<span class="text-content-muted">Current password</span>
						<Input
							type="password"
							name="oidc-current"
							bind:value={oidcPassword}
							autocomplete="current-password"
							required
						/>
					</label>
					{#if oidcError}
						<p class="text-sm text-[var(--ld-danger)]" role="alert">{oidcError}</p>
					{/if}
					<div>
						<Button type="submit" loading={oidcBusy} disabled={!oidcPassword}>
							Continue to identity provider
						</Button>
					</div>
				</form>
				<p class="text-content-faint mt-3 text-xs">
					The secure linking window lasts five minutes. Your existing sessions are replaced after a
					successful link.
				</p>
			</Card>
		{/if}

		{#if showGithubSignIn(methods.data)}
			<Card class="p-5">
				<h2 class="text-content text-sm font-semibold">Link GitHub</h2>
				<p class="text-content-muted mt-2 text-sm">
					Prove your current password, then authorize GitHub. The link completes only when GitHub
					verifies the primary email matching this account.
				</p>
				<form class="mt-4 flex flex-col gap-4" onsubmit={startGithubConversion}>
					<label class="flex flex-col gap-1.5 text-sm">
						<span class="text-content-muted">Current password</span>
						<Input
							type="password"
							name="github-current"
							bind:value={githubPassword}
							autocomplete="current-password"
							required
						/>
					</label>
					{#if githubError}
						<p class="text-sm text-[var(--ld-danger)]" role="alert">{githubError}</p>
					{/if}
					<div>
						<Button type="submit" loading={githubBusy} disabled={!githubPassword}>
							Continue to GitHub
						</Button>
					</div>
				</form>
				<p class="text-content-faint mt-3 text-xs">
					The secure linking window lasts five minutes. Your existing interactive sessions are
					replaced after a successful link.
				</p>
			</Card>
		{/if}

		{#if methods.data?.oidc}
			<Card class="p-5" aria-labelledby="oidc-claims-title">
				<div class="flex items-center justify-between gap-3">
					<h2 id="oidc-claims-title" class="text-content text-sm font-semibold">
						OIDC claims troubleshooting
					</h2>
					<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs">
						read-only
					</span>
				</div>
				<p id="oidc-claims-help" class="text-content-muted mt-2 text-sm">
					These merged claims are used for group, role, and organization mapping. They are read-only
					troubleshooting data, not editable configuration.
				</p>
				<p class="text-content-faint mt-2 text-xs">
					Access tokens, refresh tokens, client secrets, and credential fields are omitted.
				</p>

				{#if oidcClaims.isPending}
					<p class="text-content-muted mt-4 text-sm" role="status">Loading OIDC claims…</p>
				{:else if oidcClaims.isError}
					{#if claimsErrorState === 'not-linked'}
						<div role="alert">
							<p class="text-sm font-medium text-[var(--ld-danger)]">No linked OIDC identity</p>
							<p class="text-content-muted mt-1 text-sm">
								This account does not have linked single sign-on claims. Use
								<strong>Link single sign-on</strong> above to create the identity link.
							</p>
						</div>
					{:else if claimsErrorState === 'forbidden'}
						<div role="alert">
							<p class="text-sm font-medium text-[var(--ld-danger)]">Claims access is forbidden</p>
							<p class="text-content-muted mt-1 text-sm">
								You do not have permission to read your personal OIDC claims. Contact an
								administrator if you expected access.
							</p>
						</div>
					{:else}
						<div role="alert">
							<p class="text-sm font-medium text-[var(--ld-danger)]">Could not load OIDC claims</p>
							<p class="text-content-muted mt-1 text-sm">
								The claims request failed{claimsErrorStatus === null
									? ''
									: ` (HTTP ${claimsErrorStatus})`}. Try again.
							</p>
							<div class="mt-3">
								<Button variant="outline" size="sm" onclick={() => void oidcClaims.refetch()}>
									Try again
								</Button>
							</div>
						</div>
					{/if}
				{:else if claimsEmpty}
					<div role="status">
						<p class="text-content text-sm font-medium">No OIDC claims stored</p>
						<p class="text-content-muted mt-1 text-sm">
							The linked identity returned an empty claims object: <code>{'{}'}</code>.
						</p>
					</div>
				{:else if oidcClaims.data}
					<pre
						id="oidc-claims-output"
						aria-label="Merged OIDC claims"
						aria-describedby="oidc-claims-help"
						class="border-line bg-canvas text-content font-code mt-4 max-h-96 overflow-auto rounded-md border p-4 text-xs break-words whitespace-pre-wrap">{formattedClaims}</pre>
				{/if}
			</Card>
		{/if}

		{#if issuedCodes && issuedCodes.length > 0}
			<Card class="p-5">
				<h2 class="text-content text-sm font-semibold">Recovery codes</h2>
				<p class="text-content-muted mt-2 text-sm">
					These {issuedCodes.length} codes are shown once and cannot be retrieved later. Each one finishes
					a sign-in when you cannot reach your authenticator.
				</p>
				<ul
					class="border-line bg-canvas text-content font-code mt-3 grid gap-1 rounded-md border p-4 text-xs"
				>
					{#each issuedCodes as issued (issued)}
						<li>{issued}</li>
					{/each}
				</ul>
				<div class="mt-3">
					<Button variant="outline" size="sm" onclick={downloadRecoveryCodes}>
						Download codes
					</Button>
				</div>
			</Card>
		{/if}
	</div>

	<div class="flex flex-col gap-6">
		<Card class="p-5">
			<div class="flex items-center justify-between">
				<h2 class="text-content text-sm font-semibold">Authenticator app (TOTP)</h2>
				{#if mfaEnabled}
					<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs">
						{status.data?.totp_enabled ? 'on' : status.data?.totp_staged ? 'awaiting setup' : 'off'}
					</span>
				{:else}
					<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs">
						off
					</span>
				{/if}
			</div>

			{#if !mfaEnabled}
				<p class="text-content-muted mt-2 text-sm">
					Multi-factor authentication is not enabled on this deployment. No authenticator has been
					registered.
				</p>
			{:else if status.isPending}
				<p class="text-content-muted mt-2 text-sm" role="status">Checking authenticator state…</p>
			{:else if status.isError && !status.data}
				<p class="mt-2 text-sm text-[var(--ld-danger)]" role="alert">
					The authenticator service did not answer: {apiMessage(status.error, 'unknown error')}
				</p>
			{:else if issuedCodes && issuedCodes.length > 0}
				<p class="text-content-muted mt-2 text-sm" role="status">
					Authenticator enrolled. Keep your recovery codes safe.
				</p>
			{:else if enrollDraft}
				<p class="text-content-muted mt-2 text-sm">
					Enter this setup key in your authenticator app, then confirm with the code it shows.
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
				<form class="mt-4 flex flex-col gap-3" onsubmit={confirmEnroll}>
					<label class="flex flex-col gap-1.5 text-sm">
						<span class="text-content-muted">Code from your app</span>
						<Input
							name="totp-confirm"
							inputmode="numeric"
							autocomplete="one-time-code"
							maxlength={8}
							placeholder="123456"
							bind:value={totpCode}
							required
						/>
					</label>
					<div>
						<Button type="submit" loading={totpBusy} disabled={!totpCode.trim()}>
							Confirm and get recovery codes
						</Button>
					</div>
				</form>
			{:else if status.data?.totp_enabled}
				<p class="text-content-muted mt-2 text-sm">
					Your account requires a code from this authenticator when signing in from a new session
					that needs a fresh proof.
				</p>
				<p class="text-content-muted mt-2 text-sm">
					Recovery codes left: {status.data.recovery_codes_remaining}. Codes are hashed at rest, so
					they cannot be shown again. Removing the authenticator burns every code; confirming a
					fresh enrollment issues a new set (codes spent during a sign-in are only replaced when
					that sign-in completes a pending enrollment).
				</p>
				<div class="mt-3">
					<Button variant="destructive" size="sm" loading={totpBusy} onclick={disableFactor}>
						Remove authenticator
					</Button>
				</div>
				<p class="text-content-faint mt-2 text-xs">
					Removing also deletes every recovery code on this account.
				</p>
			{:else if status.data?.totp_staged}
				<p class="text-content-muted mt-2 text-sm">
					An authenticator setup is waiting for confirmation. Generate a new setup key to replace
					it, or remove and re-add to start over.
				</p>
				<div class="mt-3">
					<Button variant="outline" size="sm" loading={totpBusy} onclick={startEnroll}>
						Generate a new setup key
					</Button>
				</div>
			{:else}
				<p class="text-content-muted mt-2 text-sm">
					Protect this account with a time-based code from an authenticator app. Registration asks
					for your password again if your last sign-in is older than 10 minutes.
				</p>
				<div class="mt-3">
					<Button size="sm" loading={totpBusy} onclick={startEnroll}>Set up authenticator</Button>
				</div>
			{/if}
			{#if totpError}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{totpError}</p>
			{/if}
		</Card>

		<Card class="p-5">
			<div class="flex items-center justify-between">
				<h2 class="text-content text-sm font-semibold">Passkeys</h2>
				{#if mfaEnabled && passkeys.data}
					<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs">
						{passkeys.data.length}/10
					</span>
				{/if}
			</div>

			{#if !mfaEnabled}
				<p class="text-content-muted mt-2 text-sm">
					Passkeys are not enabled on this deployment. No passkey has been registered.
				</p>
			{:else if passkeys.isPending}
				<p class="text-content-muted mt-2 text-sm" role="status">Loading passkeys…</p>
			{:else if passkeys.isError && !passkeys.data}
				<p class="mt-2 text-sm text-[var(--ld-danger)]" role="alert">
					The passkey service did not answer: {apiMessage(passkeys.error, 'unknown error')}
				</p>
			{:else}
				{#if passkeys.data && passkeys.data.length === 0}
					<div class="mt-3">
						<EmptyState
							title="No passkeys registered"
							description="A passkey lets you sign in without a password on this device or security key."
						/>
					</div>
				{:else}
					<ul class="mt-3 flex flex-col gap-2">
						{#each passkeys.data ?? [] as key (key.id)}
							<li
								class="border-line flex items-center justify-between gap-3 rounded-md border px-3 py-2 text-sm"
							>
								<div class="min-w-0">
									<p class="text-content truncate font-medium">{key.nickname}</p>
									<p class="text-content-faint text-xs">
										{key.transports.length ? key.transports.join(', ') : 'unknown transport'}
										· added {formatDate(key.created_at)} · last used {formatDate(key.last_used_at)}
									</p>
								</div>
								<Button
									variant="ghost"
									size="sm"
									class="text-[var(--ld-danger)]"
									loading={deleteBusyId === key.id}
									onclick={() => void removePasskey(key.id)}
								>
									Remove
								</Button>
							</li>
						{/each}
					</ul>
				{/if}

				<form class="mt-4 flex flex-col gap-3" onsubmit={addPasskey}>
					<label class="flex flex-col gap-1.5 text-sm">
						<span class="text-content-muted">Nickname for the new passkey</span>
						<Input
							name="passkey-nickname"
							bind:value={nickname}
							placeholder="MacBook touch ID"
							maxlength={64}
							required
							autocomplete="off"
						/>
						<span class="text-content-faint text-xs">
							Up to 10 keys per account. Adding one may ask for your password again if your last
							sign-in is older than 10 minutes.
						</span>
					</label>
					<div>
						<Button
							type="submit"
							variant="outline"
							size="sm"
							loading={addBusy}
							disabled={!nickname.trim()}
						>
							Add passkey
						</Button>
					</div>
				</form>
			{/if}
			{#if addError}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{addError}</p>
			{/if}
		</Card>
	</div>
</div>
