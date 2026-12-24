<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import { authMethodsQueryOptions, authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import { organizationsQueryOptions } from '$lib/api/queries/directories';
	import {
		assignableRolesQueryOptions,
		createUserMutationOptions,
		updateUserRolesMutationOptions,
		userKeys,
	} from '$lib/api/queries/users';
	import type { CreateUserRequest } from '$lib/api/users';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { toast } from '$lib/toast';
	import {
		adminActionError,
		siteRoles,
		validateDisplayName,
		validateEmail,
		validateNewPassword,
		validateUsername,
	} from '$lib/user-admin';
	import RolePicker from '../role-picker.svelte';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const creation = createMutation(() => createUserMutationOptions());
	const roleAssignment = createMutation(() => updateUserRolesMutationOptions());
	const queryClient = useQueryClient();

	const organizations = reactiveQuery(organizationsQueryOptions);
	const organizationItems = $derived(organizations.data ?? []);

	const assignPermission = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'assign', resource: 'assign_role' })
	);
	const canPickRoles = $derived(assignPermission.data?.allowed !== false);
	const roles = reactiveQuery(() => assignableRolesQueryOptions(canPickRoles));
	// Deployment sign-in posture: while `disable_password_auth` is set the
	// server refuses password provisioning at create, so the field is disabled
	// and says so honestly rather than letting the submit fail.
	const methods = reactiveQuery(() => authMethodsQueryOptions());
	const passwordDisabled = $derived(methods.data?.password === false);
	const roleOptions = $derived(siteRoles(roles.data));

	let username = $state('');
	let fullName = $state('');
	let email = $state('');
	let password = $state('');
	let serviceAccount = $state($page.url.searchParams.get('service_account') === 'true');
	let setActive = $state(false);
	let organizationId = $state('');
	let selectedRoles = $state<string[]>([]);
	let submissionError = $state<string | null>(null);

	// Prefer an organization the signed-in admin belongs to; leaving the
	// choice empty lets the server place the user in the default organization.
	$effect(() => {
		if (organizationItems.some((organization) => organization.id === organizationId)) return;
		const memberIds = $page.data.me?.organization_ids ?? [];
		organizationId =
			organizationItems.find((organization) => memberIds.includes(organization.id))?.id ?? '';
	});

	// Client-side mirror of the server validators; the form stays submittable
	// for server-only rules (uniqueness, entropy floor) so honest 409/400
	// envelopes can surface below.
	const fieldErrors = $derived({
		username: username ? validateUsername(username) : null,
		email: !serviceAccount && email ? validateEmail(email) : null,
		name: fullName ? validateDisplayName(fullName) : null,
		password: !serviceAccount && password ? validateNewPassword(password) : null,
	});
	const canSubmit = $derived(
		Boolean(username.trim() && (serviceAccount || email.trim())) &&
			!Object.values(fieldErrors).some(Boolean) &&
			!creation.isPending &&
			!roleAssignment.isPending
	);

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		if (!canSubmit) return;
		submissionError = null;
		const usernameError = validateUsername(username);
		const emailError = serviceAccount ? null : validateEmail(email);
		const nameError = validateDisplayName(fullName);
		// Human accounts may be created without a password. Machine accounts
		// always omit both credentials and use login_type=none.
		const passwordError = !serviceAccount && password ? validateNewPassword(password) : null;
		if (usernameError || emailError || nameError || passwordError) {
			submissionError = usernameError ?? emailError ?? nameError ?? passwordError ?? null;
			return;
		}

		const request: CreateUserRequest = serviceAccount
			? {
					username: username.trim(),
					...(fullName.trim() ? { name: fullName.trim() } : {}),
					...(organizationId ? { organization_ids: [organizationId] } : {}),
					service_account: true,
					login_type: 'none',
					status: 'active',
				}
			: {
					username: username.trim(),
					email: email.trim(),
					...(fullName.trim() ? { name: fullName.trim() } : {}),
					...(password ? { password } : {}),
					...(organizationId ? { organization_ids: [organizationId] } : {}),
					...(setActive ? { status: 'active' as const } : {}),
				};
		try {
			const created = await creation.mutateAsync(request);
			if (selectedRoles.length > 0) {
				try {
					await roleAssignment.mutateAsync({ identifier: created.id, roles: selectedRoles });
					toast.success(
						`${serviceAccount ? 'Service account' : 'User'} @${created.username} created with the selected roles.`
					);
				} catch (error) {
					// The account exists; say so and point at the role editor
					// instead of pretending the whole create failed.
					toast.info(
						`${serviceAccount ? 'Service account' : 'User'} @${created.username} was created, but role assignment failed.`,
						adminActionError(error, 'Retry the roles from the user page.')
					);
				}
			} else {
				toast.success(
					`${serviceAccount ? 'Service account' : 'User'} @${created.username} created.`
				);
			}
			await queryClient.invalidateQueries({ queryKey: userKeys.all });
			await goto(resolve('/(app)/users/[user]', { user: created.username }));
		} catch (error) {
			if (error instanceof ApiError && error.status === 403) {
				submissionError = error.message || 'Your role does not allow creating users.';
			} else {
				submissionError = adminActionError(error, 'Could not create the user.');
			}
		}
	}
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">
		{serviceAccount ? 'Create service account' : 'Create user'}
	</h1>
	<p class="text-content-muted text-sm">
		{serviceAccount
			? 'Machine principals authenticate only with scoped API tokens. Password and interactive OIDC login are disabled.'
			: 'Add a user and assign initial access. Accounts start dormant unless activated, and a user created without a password cannot sign in until an administrator sets one.'}
	</p>
</div>

<Card class="max-w-2xl p-5">
	<form class="flex flex-col gap-4" onsubmit={submit} novalidate>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Username</span>
			<Input name="username" bind:value={username} autocomplete="off" required />
			<span class="text-content-faint text-xs">
				1-64 characters of letters, digits, "_" or "-".
			</span>
			{#if fieldErrors.username}
				<span class="text-xs text-[var(--ld-danger)]" role="alert">{fieldErrors.username}</span>
			{/if}
		</label>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Full name (optional)</span>
			<Input name="name" bind:value={fullName} autocomplete="name" />
			{#if fieldErrors.name}
				<span class="text-xs text-[var(--ld-danger)]" role="alert">{fieldErrors.name}</span>
			{/if}
		</label>
		<label class="flex items-center gap-2 text-sm">
			<input type="checkbox" name="service_account" bind:checked={serviceAccount} />
			<span>Service account (non-interactive machine principal)</span>
		</label>
		{#if !serviceAccount}
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Email</span>
				<Input name="email" type="email" bind:value={email} autocomplete="off" required />
				{#if fieldErrors.email}
					<span class="text-xs text-[var(--ld-danger)]" role="alert">{fieldErrors.email}</span>
				{/if}
			</label>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Initial password (optional)</span>
				<Input
					name="password"
					type="password"
					bind:value={password}
					autocomplete="new-password"
					disabled={passwordDisabled}
				/>
				{#if passwordDisabled}
					<span class="text-content-faint text-xs" role="status">
						Password sign-in is disabled on this deployment, so password provisioning is unavailable.
						The account can still be created without a credential.
					</span>
				{:else}
					<span class="text-content-faint text-xs">
						Left empty, the account has no password credential until an admin resets it. Strength is
						checked server-side.
					</span>
				{/if}
				{#if fieldErrors.password}
					<span class="text-xs text-[var(--ld-danger)]" role="alert">{fieldErrors.password}</span>
				{/if}
			</label>
		{:else}
			<p class="text-content-muted border-line rounded-md border p-3 text-sm">
				No email or password will be stored. Use the API-token card on the service account page to
				issue scoped credentials.
			</p>
		{/if}
		{#if !serviceAccount}
			<label class="flex items-center gap-2 text-sm">
				<input type="checkbox" name="active" bind:checked={setActive} />
				<span>Activate immediately (otherwise the account is dormant)</span>
			</label>
		{/if}
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Organization</span>
			<select
				class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm"
				name="organization"
				bind:value={organizationId}
			>
				<option value="">Default organization</option>
				{#each organizationItems as organization (organization.id)}
					<option value={organization.id}>
						{organization.display_name || organization.name}
					</option>
				{/each}
			</select>
		</label>

		{#if canPickRoles}
			{#if roles.isError}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">
					The role catalog could not be loaded, so roles cannot be assigned during creation:
					{roles.error?.message ?? 'unknown error'}.
				</p>
			{:else}
				<RolePicker roles={roleOptions} bind:selected={selectedRoles} disabled={roles.isPending} />
				{#if roles.isPending}
					<p class="text-content-muted text-sm" role="status">Loading roles…</p>
				{/if}
			{/if}
		{:else}
			<p class="text-content-muted text-sm">
				Your role cannot assign roles, so the new user will start with no site roles. A role
				administrator can assign them later from the user page.
			</p>
		{/if}

		{#if submissionError}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{submissionError}</p>
		{/if}

		<div class="flex items-center justify-end gap-2">
			<a
				class="text-content-muted text-sm hover:underline"
				href={resolve('/(app)/users')}
				role="button"
			>
				Cancel
			</a>
			<Button
				type="submit"
				loading={creation.isPending || roleAssignment.isPending}
				disabled={!canSubmit}
			>
				{serviceAccount ? 'Create service account' : 'Create user'}
			</Button>
		</div>
	</form>
</Card>

{#if organizations.isError}
	<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
		Organizations could not be loaded; the server will place the user in the default organization.
	</p>
{/if}
