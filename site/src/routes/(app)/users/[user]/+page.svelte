<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { authMethodsQueryOptions, authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import {
		activateUserMutationOptions,
		assignableRolesQueryOptions,
		createUserTokenMutationOptions,
		deleteUserMutationOptions,
		suspendUserMutationOptions,
		updateUserMutationOptions,
		updateUserPasswordMutationOptions,
		updateUserRolesMutationOptions,
		userKeys,
		userOrganizationsQueryOptions,
		userQueryOptions,
	} from '$lib/api/queries/users';
	import type { User } from '$lib/api/types.gen';
	import type { CreateTokenInput } from '$lib/api/tokens';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { toast } from '$lib/toast';
	import {
		accountLabel,
		adminActionError,
		canActivate,
		canDelete,
		canSuspend,
		holdsSiteOwnerRole,
		generateInitialPassword,
		heldSiteRoleNames,
		isSelf,
		siteRoles,
		userDisplayName,
		validateDisplayName,
		validateEmail,
		validateNewPassword,
		validatePasswordConfirm,
		validateUsername,
	} from '$lib/user-admin';
	import { CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';
	import RolePicker from '../role-picker.svelte';
	import OidcClaimsCard from '../oidc-claims-card.svelte';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const me = $derived($page.data.me as User | null | undefined);
	const userParam = $derived($page.params.user ?? '');
	const user = reactiveQuery(() => userQueryOptions(userParam));
	const organizations = reactiveQuery(() =>
		userOrganizationsQueryOptions(user.data?.id ?? userParam)
	);
	const queryClient = useQueryClient();
	// Deployment sign-in posture (GET /auth/methods). The password dialog
	// stays available while `disable_password_auth` is set — the reset is an
	// RBAC-gated break-glass credential action — but it must say honestly
	// that the stored password cannot sign anyone in until the deployment
	// re-enables password authentication.
	const methods = reactiveQuery(() => authMethodsQueryOptions());
	const passwordSignInDisabled = $derived(methods.data?.password === false);

	const profile = $derived(user.data);
	const self = $derived(isSelf(me, profile));

	// The server is the RBAC authority; these checks only shape the affordances.
	// A self-viewer always keeps the profile form (PATCH /users/{user} admits
	// self-edits without a permission), everything else follows the checks.
	const targetId = $derived(profile?.id ?? '');
	const updatePermission = createQuery(() =>
		authorizationCheckQueryOptions(
			{ action: 'update', resource: 'user', resourceId: targetId },
			Boolean(targetId)
		)
	);
	const deletePermission = createQuery(() =>
		authorizationCheckQueryOptions(
			{ action: 'delete', resource: 'user', resourceId: targetId },
			Boolean(targetId)
		)
	);
	const assignPermission = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'assign', resource: 'assign_role' })
	);
	const canUpdate = $derived(updatePermission.data?.allowed !== false);
	const canEditProfile = $derived(self || canUpdate);
	const canAssignRoles = $derived(assignPermission.data?.allowed !== false);
	const canRemove = $derived(canDelete(me, profile) && deletePermission.data?.allowed !== false);

	const roles = reactiveQuery(() => assignableRolesQueryOptions(canAssignRoles));
	const roleOptions = $derived(siteRoles(roles.data));

	const failure = $derived(errorPresentation(user.error, false));

	async function refreshUser(): Promise<void> {
		await queryClient.invalidateQueries({ queryKey: userKeys.all });
	}

	// ---------------------------------------------------------------------
	// Profile form (PATCH /users/{user}).
	// ---------------------------------------------------------------------
	const profileEdit = createMutation(() => updateUserMutationOptions());
	let profileUsername = $state('');
	let profileName = $state('');
	let profileEmail = $state('');
	let profileAvatar = $state('');
	let profileError = $state<string | null>(null);
	let profileSaved = $state(false);
	let profileLoadedFor: string | null = null;

	$effect(() => {
		if (!profile || profile.id === profileLoadedFor) return;
		profileLoadedFor = profile.id;
		profileUsername = profile.username;
		profileName = profile.name;
		profileEmail = profile.email;
		profileAvatar = profile.avatar_url;
		profileSaved = false;
	});

	const profileFieldErrors = $derived({
		username: validateUsername(profileUsername),
		email: validateEmail(profileEmail),
		name: validateDisplayName(profileName),
	});
	const profileDirty = $derived(
		profile
			? profileUsername.trim() !== profile.username ||
					profileName.trim() !== profile.name ||
					profileEmail.trim() !== profile.email ||
					profileAvatar !== profile.avatar_url
			: false
	);

	async function saveProfile(event: FormSubmitEvent) {
		event.preventDefault();
		if (!profile || !canEditProfile) return;
		profileError = null;
		profileSaved = false;
		const usernameError = validateUsername(profileUsername);
		const emailError = validateEmail(profileEmail);
		const nameError = validateDisplayName(profileName);
		if (usernameError || emailError || nameError) {
			profileError = usernameError ?? emailError ?? nameError ?? null;
			return;
		}
		const username = profileUsername.trim();
		const email = profileEmail.trim();
		const name = profileName.trim();
		// Send only what changed; the server COALESCEs per field, and an empty
		// avatar string is the documented "clear the avatar" signal.
		const request = {
			...(username !== profile.username ? { username } : {}),
			...(email !== profile.email ? { email } : {}),
			...(name !== profile.name ? { name } : {}),
			...(profileAvatar !== profile.avatar_url ? { avatar_url: profileAvatar } : {}),
		};
		if (Object.keys(request).length === 0) return;
		try {
			const updated = await profileEdit.mutateAsync({ identifier: profile.id, request });
			await refreshUser();
			// Re-seed the fields from the served row (the username may have changed).
			profileLoadedFor = updated.id;
			profileUsername = updated.username;
			profileName = updated.name;
			profileEmail = updated.email;
			profileAvatar = updated.avatar_url;
			profileSaved = true;
			toast.success('Profile saved.');
		} catch (error) {
			profileError = adminActionError(error, 'Could not save the profile.');
		}
	}

	// ---------------------------------------------------------------------
	// Site roles (PUT /users/{user}/roles).
	// ---------------------------------------------------------------------
	const rolesEdit = createMutation(() => updateUserRolesMutationOptions());
	let selectedRoles = $state<string[]>([]);
	let rolesLoadedFor: string | null = null;
	let rolesError = $state<string | null>(null);
	let rolesSaved = $state(false);

	$effect(() => {
		if (!profile || profile.id === rolesLoadedFor) return;
		rolesLoadedFor = profile.id;
		selectedRoles = heldSiteRoleNames(profile);
		rolesSaved = false;
	});

	const currentSiteRoles = $derived(heldSiteRoleNames(profile));
	const rolesDirty = $derived(
		currentSiteRoles.length !== selectedRoles.length ||
			currentSiteRoles.some((role) => !selectedRoles.includes(role))
	);
	const droppingOwnRoles = $derived(self && rolesDirty);

	async function saveRoles(): Promise<void> {
		if (!profile || !canAssignRoles || !rolesDirty || rolesEdit.isPending) return;
		rolesError = null;
		rolesSaved = false;
		try {
			await rolesEdit.mutateAsync({ identifier: profile.id, roles: selectedRoles });
			await refreshUser();
			rolesLoadedFor = null;
			if (self) await queryClient.invalidateQueries({ queryKey: ['auth'] });
			rolesSaved = true;
			toast.success('Site roles updated.');
		} catch (error) {
			rolesError = adminActionError(error, 'Could not update the roles.');
		}
	}

	// ---------------------------------------------------------------------
	// Status transitions (PUT /users/{user}/status/*) behind confirmations.
	// ---------------------------------------------------------------------
	const activate = createMutation(() => activateUserMutationOptions());
	const suspend = createMutation(() => suspendUserMutationOptions());
	let activateDialog = $state(false);
	let suspendDialog = $state(false);

	async function confirmStatusChange(action: 'activate' | 'suspend'): Promise<void> {
		if (!profile) return;
		try {
			if (action === 'activate') {
				await activate.mutateAsync(profile.id);
				activateDialog = false;
				toast.success(`@${profile.username} activated.`);
			} else {
				await suspend.mutateAsync(profile.id);
				suspendDialog = false;
				toast.success(`@${profile.username} suspended; all their sessions were revoked.`);
			}
			await refreshUser();
		} catch (error) {
			// Keep the dialog open so the denial reason stays on screen.
			const fallback =
				action === 'activate' ? 'Could not activate the user.' : 'Could not suspend the user.';
			toast.error(adminActionError(error, fallback));
		}
	}

	// ---------------------------------------------------------------------
	// Password reset (PUT /users/{user}/password).
	// ---------------------------------------------------------------------
	const passwordReset = createMutation(() => updateUserPasswordMutationOptions());
	let passwordDialog = $state(false);
	let newPassword = $state('');
	let confirmPassword = $state('');
	let currentPassword = $state('');
	let generatedPassword = $state<string | null>(null);
	let passwordError = $state<string | null>(null);
	let passwordDone = $state(false);

	function openPasswordDialog(): void {
		newPassword = '';
		confirmPassword = '';
		currentPassword = '';
		generatedPassword = null;
		passwordError = null;
		passwordDone = false;
		passwordDialog = true;
	}

	function generatePassword(): void {
		generatedPassword = generateInitialPassword();
		newPassword = generatedPassword;
		confirmPassword = generatedPassword;
		passwordError = null;
	}

	function copyGeneratedPassword(): void {
		if (!generatedPassword || !navigator.clipboard) {
			toast.info('Select the password text to copy it manually.');
			return;
		}
		void navigator.clipboard.writeText(generatedPassword).then(
			() => toast.success('Password copied.'),
			() => toast.info('Select the password text to copy it manually.')
		);
	}

	async function submitPasswordReset(): Promise<void> {
		if (!profile || passwordReset.isPending) return;
		passwordError = null;
		const passwordIssue =
			validateNewPassword(newPassword) ?? validatePasswordConfirm(newPassword, confirmPassword);
		if (passwordIssue) {
			passwordError = passwordIssue;
			return;
		}
		if (self && !currentPassword) {
			passwordError = 'Changing your own password requires your current password.';
			return;
		}
		try {
			await passwordReset.mutateAsync({
				identifier: profile.id,
				request: {
					...(self ? { old_password: currentPassword } : {}),
					password: newPassword,
				},
			});
			passwordDone = true;
			newPassword = '';
			confirmPassword = '';
			currentPassword = '';
			toast.success(`Password updated; every active session for @${profile.username} was revoked.`);
		} catch (error) {
			passwordError = adminActionError(error, 'Could not update the password.');
		}
	}

	// ---------------------------------------------------------------------
	// Service-account API token issuance (POST /users/{user}/tokens).
	// ---------------------------------------------------------------------
	const tokenCreate = createMutation(() => createUserTokenMutationOptions());
	let tokenName = $state('automation');
	let tokenScopes = $state('read');
	let issuedToken = $state<string | null>(null);
	let tokenError = $state<string | null>(null);

	async function createServiceToken(event: FormSubmitEvent): Promise<void> {
		event.preventDefault();
		if (!profile || !profile.is_service_account || tokenCreate.isPending) return;
		tokenError = null;
		issuedToken = null;
		const input: CreateTokenInput = {
			name: tokenName.trim() || 'automation',
			scopes: tokenScopes
				.split(/[\s,]+/)
				.map((scope) => scope.trim())
				.filter(Boolean),
		};
		try {
			const created = await tokenCreate.mutateAsync({ identifier: profile.id, input });
			issuedToken = created.token;
			toast.success(`API token created for service account @${profile.username}.`);
		} catch (error) {
			tokenError = adminActionError(error, 'Could not create the API token.');
		}
	}

	async function copyIssuedToken(): Promise<void> {
		if (!issuedToken || !navigator.clipboard) return;
		try {
			await navigator.clipboard.writeText(issuedToken);
			toast.success('API token copied.');
		} catch {
			toast.info('Select the token text to copy it manually.');
		}
	}

	// ---------------------------------------------------------------------
	// Delete (DELETE /users/{user}) behind a type-the-username confirmation.
	// ---------------------------------------------------------------------
	const removeUser = createMutation(() => deleteUserMutationOptions());
	let deleteDialog = $state(false);
	let deleteConfirmText = $state('');
	let deleteError = $state<string | null>(null);

	function openDeleteDialog(): void {
		deleteConfirmText = '';
		deleteError = null;
		deleteDialog = true;
	}

	async function confirmDelete(): Promise<void> {
		if (!profile || removeUser.isPending) return;
		if (deleteConfirmText !== profile.username) return;
		deleteError = null;
		try {
			const result = await removeUser.mutateAsync(profile.id);
			await queryClient.invalidateQueries({ queryKey: userKeys.all });
			toast.success(`User @${result.username} deleted.`);
			await goto(resolve('/(app)/users'));
		} catch (error) {
			// Keep the dialog open: a 409 (owns workspaces) or 403 needs to be
			// readable before the admin decides what to do next.
			deleteError = adminActionError(error, 'Could not delete the user.');
		}
	}

	const orgItems = $derived(organizations.data ?? []);
	const ownerProtectionNote = $derived(
		profile && !profile.is_service_account && holdsSiteOwnerRole(profile) && !self
			? 'This user holds the site owner role, so the server refuses to suspend them.'
			: null
	);
</script>

<QueryState
	pending={Boolean(userParam) && user.isPending}
	error={user.error}
	hasData={Boolean(user.data)}
	notFound={!userParam || (!user.data && !user.isPending && !user.isError)}
	loadingText="Loading user…"
	errorTitle={failure.kind === 'unavailable' ? CONTROL_PLANE_TITLE : 'User unavailable'}
	errorDescription={failure.description}
	notFoundTitle="User not found"
	notFoundDescription="No user matches this username or id, or the account is hidden from you."
	actionHref="/users"
	actionLabel="Back to users"
>
	{#if profile}
		<div class="mb-6 flex flex-wrap items-center justify-between gap-4">
			<div>
				<h1 class="text-content text-lg font-semibold">@{profile.username}</h1>
				<p class="text-content-muted text-sm">
					{userDisplayName(profile)} — {accountLabel(profile)} details and access
					{#if profile.is_service_account}
						Machine principals use scoped API tokens; password and interactive login are disabled.
					{/if}
					{#if self}(this is you){/if}
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				{#if canActivate(profile)}
					{#if canUpdate}
						<Button
							variant="outline"
							loading={activate.isPending}
							onclick={() => (activateDialog = true)}
						>
							Activate
						</Button>
					{:else}
						<Button variant="outline" disabled title="Your role does not allow activating users.">
							Activate
						</Button>
					{/if}
				{/if}
				{#if canSuspend(me, profile)}
					{#if canUpdate}
						<Button
							variant="outline"
							loading={suspend.isPending}
							onclick={() => (suspendDialog = true)}
						>
							{profile.is_service_account ? 'Disable' : 'Suspend'}
						</Button>
					{:else}
						<Button variant="outline" disabled title="Your role does not allow suspending users.">
							{profile.is_service_account ? 'Disable' : 'Suspend'}
						</Button>
					{/if}
				{:else if ownerProtectionNote}
					<Button variant="outline" disabled title={ownerProtectionNote}>Suspend</Button>
				{/if}
				{#if canRemove}
					<Button variant="destructive" onclick={openDeleteDialog}>Delete</Button>
				{:else if canDelete(me, profile)}
					<Button variant="destructive" disabled title="Your role does not allow deleting users.">
						Delete
					</Button>
				{/if}
			</div>
		</div>
		{#if user.isError}
			<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
				Refresh failed: {user.error?.message ?? 'Could not refresh this user.'}
			</p>
		{/if}

		<div class="grid gap-6 xl:grid-cols-2">
			<Card class="p-5">
				<h2 class="text-content text-sm font-semibold">Details</h2>
				<dl class="mt-3 space-y-3 text-sm">
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Status</dt>
						<dd>
							<span
								class={profile.status === 'suspended'
									? 'text-[var(--ld-danger)]'
									: 'text-[var(--ld-success)]'}
							>
								{profile.status}
							</span>
						</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Principal type</dt>
						<dd>{accountLabel(profile)}</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Login type</dt>
						<dd>{profile.login_type}</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Last seen</dt>
						<dd>{profile.last_seen_at ?? 'Never'}</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Roles</dt>
						<dd>
							{profile.roles.map((role) => role.display_name || role.name).join(', ') || 'None'}
						</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Organizations</dt>
						<dd>
							{#if organizations.isError}
								<span class="text-[var(--ld-danger)]">
									{organizations.error?.message ?? 'Could not load organizations.'}
								</span>
							{:else if orgItems.length === 0}
								None
							{:else}
								{orgItems
									.map((organization) => organization.display_name || organization.name)
									.join(', ')}
							{/if}
						</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Created</dt>
						<dd>{profile.created_at}</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">User id</dt>
						<dd class="font-code max-w-64 truncate text-xs">{profile.id}</dd>
					</div>
				</dl>
			</Card>

			<Card class="p-5">
				<h2 class="text-content text-sm font-semibold">Profile</h2>
				{#if !canEditProfile}
					<p class="text-content-muted mt-2 text-sm" role="status">
						Your role does not allow editing this profile, and it is not your own account.
					</p>
				{:else}
					<form class="mt-3 flex flex-col gap-4" onsubmit={saveProfile} novalidate>
						<label class="flex flex-col gap-1.5 text-sm">
							<span class="text-content-muted">Username</span>
							<Input name="username" bind:value={profileUsername} autocomplete="off" />
							{#if profileFieldErrors.username}
								<span class="text-xs text-[var(--ld-danger)]" role="alert">
									{profileFieldErrors.username}
								</span>
							{/if}
						</label>
						<label class="flex flex-col gap-1.5 text-sm">
							<span class="text-content-muted">Full name</span>
							<Input name="name" bind:value={profileName} autocomplete="name" />
							{#if profileFieldErrors.name}
								<span class="text-xs text-[var(--ld-danger)]" role="alert">
									{profileFieldErrors.name}
								</span>
							{/if}
						</label>
						<label class="flex flex-col gap-1.5 text-sm">
							<span class="text-content-muted">Email</span>
							<Input name="email" type="email" bind:value={profileEmail} autocomplete="off" />
							{#if profileFieldErrors.email}
								<span class="text-xs text-[var(--ld-danger)]" role="alert">
									{profileFieldErrors.email}
								</span>
							{/if}
						</label>
						<label class="flex flex-col gap-1.5 text-sm">
							<span class="text-content-muted">Avatar URL</span>
							<Input name="avatar_url" bind:value={profileAvatar} autocomplete="off" />
							<span class="text-content-faint text-xs">Clear the field to remove the avatar.</span>
						</label>
						{#if profileError}
							<p class="text-sm text-[var(--ld-danger)]" role="alert">{profileError}</p>
						{/if}
						<div class="flex items-center justify-end gap-3">
							{#if profileSaved && !profileDirty}
								<span class="text-sm text-[var(--ld-success)]" role="status">Saved</span>
							{/if}
							<Button
								type="submit"
								loading={profileEdit.isPending}
								disabled={!profileDirty || profileEdit.isPending}
							>
								Save profile
							</Button>
						</div>
					</form>
				{/if}
			</Card>

			<Card class="p-5">
				<h2 class="text-content text-sm font-semibold">Site roles</h2>
				{#if !canAssignRoles}
					<p class="text-content-muted mt-2 text-sm" role="status">
						Your role cannot assign roles. Ask an administrator with the role-assignment permission
						to change this user's site roles.
					</p>
				{:else}
					{#if roles.isPending}
						<p class="text-content-muted mt-2 text-sm" role="status">Loading roles…</p>
					{:else if roles.isError}
						<p class="mt-2 text-sm text-[var(--ld-danger)]" role="alert">
							The role catalog could not be loaded:
							{roles.error?.message ?? 'unknown error'}.
						</p>
					{:else}
						<p class="text-content-muted mt-2 text-sm">
							Site-scope roles replace the user's whole site role set on save. Organization roles
							are managed per organization.
						</p>
						{#if droppingOwnRoles}
							<p class="mt-2 text-sm text-[var(--ld-warning)]" role="status">
								You are editing your own roles. Removing an administrative role can lock you out of
								this page.
							</p>
						{/if}
						<div class="mt-3">
							<RolePicker roles={roleOptions} bind:selected={selectedRoles} />
						</div>
						{#if rolesError}
							<p class="mt-2 text-sm text-[var(--ld-danger)]" role="alert">{rolesError}</p>
						{/if}
						<div class="mt-4 flex items-center justify-end gap-3">
							{#if rolesSaved && !rolesDirty}
								<span class="text-sm text-[var(--ld-success)]" role="status">Saved</span>
							{/if}
							<Button
								loading={rolesEdit.isPending}
								disabled={!rolesDirty || rolesEdit.isPending}
								onclick={() => void saveRoles()}
							>
								Save roles
							</Button>
						</div>
					{/if}
				{/if}
			</Card>

			{#if profile.is_service_account}
				<Card class="p-5">
					<h2 class="text-content text-sm font-semibold">API tokens</h2>
					<p class="text-content-muted mt-2 text-sm">
						Issue a scoped token for this machine principal. It cannot create an interactive
						session.
					</p>
					{#if issuedToken}
						<div class="mt-4 flex flex-col gap-2">
							<p class="text-sm text-[var(--ld-warning)]" role="status">
								Copy this token now; the server will not show it again.
							</p>
							<input
								class="border-line bg-surface text-content font-code w-full rounded-md border px-3 py-2 text-xs"
								readonly
								value={issuedToken}
								aria-label="New service account API token"
							/>
							<div class="flex justify-end">
								<Button variant="outline" onclick={() => void copyIssuedToken()}>Copy token</Button>
							</div>
						</div>
					{:else}
						<form
							class="mt-4 flex flex-col gap-3"
							onsubmit={(event) => void createServiceToken(event)}
						>
							<label class="flex flex-col gap-1.5 text-sm">
								<span class="text-content-muted">Token name</span>
								<Input name="token_name" bind:value={tokenName} autocomplete="off" required />
							</label>
							<label class="flex flex-col gap-1.5 text-sm">
								<span class="text-content-muted">Scopes (comma or space separated)</span>
								<Input name="token_scopes" bind:value={tokenScopes} autocomplete="off" />
							</label>
							{#if tokenError}
								<p class="text-sm text-[var(--ld-danger)]" role="alert">{tokenError}</p>
							{/if}
							<div class="flex justify-end">
								<Button type="submit" loading={tokenCreate.isPending}>Create API token</Button>
							</div>
						</form>
					{/if}
				</Card>
			{:else}
				<Card class="p-5">
					<h2 class="text-content text-sm font-semibold">Password</h2>
					<p class="text-content-muted mt-2 text-sm">
						{self
							? 'Changing your own password requires the current one. The reset revokes every active session.'
							: 'Resetting this user’s password revokes every active session for them.'}
					</p>
					{#if canUpdate || self}
						<div class="mt-4">
							<Button variant="outline" onclick={openPasswordDialog}>
								{self ? 'Change password' : 'Reset password'}
							</Button>
						</div>
					{:else}
						<p class="text-content-muted mt-3 text-sm" role="status">
							Your role does not allow resetting this user’s password.
						</p>
					{/if}
				</Card>
			{/if}
		</div>

		<div class="mt-6">
			<OidcClaimsCard userId={profile.id} username={profile.username} />
		</div>

		<a class="text-action mt-5 inline-block text-sm hover:underline" href={resolve('/(app)/users')}>
			Back to users
		</a>

		<!-- Status confirmations -->
		<Dialog
			bind:open={activateDialog}
			title="Activate user"
			description={'@' + profile.username + ' will be able to sign in and run workspaces again.'}
		>
			{#snippet footer()}
				<Button variant="outline" onclick={() => (activateDialog = false)}>Cancel</Button>
				<Button loading={activate.isPending} onclick={() => void confirmStatusChange('activate')}>
					Activate
				</Button>
			{/snippet}
		</Dialog>
		<Dialog
			bind:open={suspendDialog}
			title={profile.is_service_account ? 'Disable service account' : 'Suspend user'}
			description={'@' +
				profile.username +
				' will be signed out immediately: suspension revokes every session and API key.'}
		>
			{#snippet footer()}
				<Button variant="outline" onclick={() => (suspendDialog = false)}>Cancel</Button>
				<Button
					variant="destructive"
					loading={suspend.isPending}
					onclick={() => void confirmStatusChange('suspend')}
				>
					{profile.is_service_account ? 'Disable' : 'Suspend'}
				</Button>
			{/snippet}
		</Dialog>

		<!-- Password reset -->
		<Dialog
			bind:open={passwordDialog}
			title={self ? 'Change your password' : `Reset password for @${profile.username}`}
			description={passwordDone
				? 'The password was updated and every active session was revoked.'
				: 'The new password is checked against the server password policy; all sessions are revoked on success.'}
		>
			{#if passwordDone && generatedPassword}
				<div class="flex flex-col gap-3">
					<p class="text-content">
						Share this generated password over a secure channel. It is not stored anywhere and will
						not be shown again after this dialog closes.
					</p>
					<div class="flex gap-2">
						<input
							class="border-line bg-surface text-content font-code w-full rounded-md border px-3 py-2 text-xs"
							readonly
							value={generatedPassword}
							onfocus={(event) => event.currentTarget.select()}
						/>
						<Button variant="outline" onclick={copyGeneratedPassword}>Copy</Button>
					</div>
					<div class="flex justify-end">
						<Button onclick={() => (passwordDialog = false)}>Done</Button>
					</div>
				</div>
			{:else if passwordDone}
				<div class="flex justify-end">
					<Button onclick={() => (passwordDialog = false)}>Done</Button>
				</div>
			{:else}
				<form
					class="flex flex-col gap-4"
					onsubmit={(event) => {
						event.preventDefault();
						void submitPasswordReset();
					}}
					novalidate
				>
					{#if passwordSignInDisabled}
						<p
							class="border-[var(--ld-danger)] text-content-muted rounded-md border p-3 text-sm"
							role="status"
						>
							Password sign-in is disabled on this deployment (<code>disable_password_auth</code>).
							Saving a password here is break-glass credential management: it is stored and audited,
							but it cannot be used to sign in until an administrator re-enables password
							authentication.
						</p>
					{/if}
					{#if self}
						<label class="flex flex-col gap-1.5 text-sm">
							<span class="text-content-muted">Current password</span>
							<Input
								name="old_password"
								type="password"
								bind:value={currentPassword}
								autocomplete="current-password"
								required
							/>
						</label>
					{/if}
					<label class="flex flex-col gap-1.5 text-sm">
						<span class="text-content-muted">New password</span>
						<Input
							name="password"
							type="password"
							bind:value={newPassword}
							autocomplete="new-password"
						/>
					</label>
					<label class="flex flex-col gap-1.5 text-sm">
						<span class="text-content-muted">Confirm new password</span>
						<Input
							name="confirm_password"
							type="password"
							bind:value={confirmPassword}
							autocomplete="new-password"
						/>
					</label>
					{#if passwordError}
						<p class="text-sm text-[var(--ld-danger)]" role="alert">{passwordError}</p>
					{/if}
					<div class="flex items-center justify-between gap-2">
						<Button variant="outline" onclick={generatePassword}>Generate</Button>
						<div class="flex gap-2">
							<Button variant="outline" onclick={() => (passwordDialog = false)}>Cancel</Button>
							<Button type="submit" loading={passwordReset.isPending}>
								{self ? 'Change password' : 'Reset password'}
							</Button>
						</div>
					</div>
				</form>
			{/if}
		</Dialog>

		<!-- Delete confirmation -->
		<Dialog
			bind:open={deleteDialog}
			title={profile.is_service_account ? 'Delete service account' : 'Delete user'}
			description="The account is deleted and every session revoked; role assignments and group memberships are removed."
		>
			{#if deleteDialog}
				<div class="flex flex-col gap-3">
					<p class="text-content">
						Type <span class="font-code">{profile.username}</span> to confirm. Users who still own workspaces
						cannot be deleted until those workspaces are removed.
					</p>
					<Input
						name="confirm_username"
						bind:value={deleteConfirmText}
						autocomplete="off"
						placeholder={profile.username}
					/>
					{#if deleteError}
						<p class="text-sm text-[var(--ld-danger)]" role="alert">{deleteError}</p>
					{/if}
				</div>
			{/if}
			{#snippet footer()}
				<Button variant="outline" onclick={() => (deleteDialog = false)}>Cancel</Button>
				<Button
					variant="destructive"
					loading={removeUser.isPending}
					disabled={deleteConfirmText !== profile.username || removeUser.isPending}
					onclick={() => void confirmDelete()}
				>
					{profile.is_service_account ? 'Delete service account' : 'Delete user'}
				</Button>
			{/snippet}
		</Dialog>
	{/if}
</QueryState>
