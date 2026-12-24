<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import type { User } from '$lib/api/types.gen';
	import { ApiError } from '$lib/api/client';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import { organizationsQueryOptions } from '$lib/api/queries/directories';
	import {
		deleteOrganizationMutationOptions,
		memberRolesQueryOptions,
		organizationDetailQueryOptions,
		updateOrganizationMutationOptions,
	} from '$lib/api/queries/organizations';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { useOrganizationContext } from '$lib/organization-context.svelte';
	import { selectOrganization } from '$lib/stores/organization.svelte';
	import { toast } from '$lib/toast';

	const context = useOrganizationContext($page.data.me as User | null | undefined);
	const organizationId = $derived(context.organizationId);

	const queryClient = useQueryClient();
	const detail = createQuery(() => organizationDetailQueryOptions(organizationId));
	const organizations = createQuery(() => organizationsQueryOptions());

	// Type-set checks only shape the UI; the server gates per organization.
	const canUpdate = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'update', resource: 'organization' })
	);
	const canDelete = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'delete', resource: 'organization' })
	);

	const update = createMutation(() => updateOrganizationMutationOptions());
	const remove = createMutation(() => deleteOrganizationMutationOptions());

	let name = $state('');
	let displayName = $state('');
	let description = $state('');
	let icon = $state('');
	let formError = $state<string | null>(null);

	// Default member roles editor. The stored list drives the checkboxes;
	// names are lowercased on seed because the server normalizes on save and
	// the resolver matches case-insensitively anyway.
	const memberRoles = createQuery(() => memberRolesQueryOptions(organizationId));
	let defaultRoles = $state<string[]>([]);
	let defaultsError = $state<string | null>(null);
	let defaultsSaved = $state(false);

	// Seed the form when the detail row for a (re)selected organization
	// arrives. Keying on the row id means background refetches of the same
	// organization never roll back edits in progress.
	let seededFor = '';
	$effect(() => {
		const org = detail.data;
		if (!org || org.id === seededFor) return;
		seededFor = org.id;
		name = org.name;
		displayName = org.display_name;
		description = org.description;
		icon = org.icon;
		defaultRoles = org.default_member_roles.map((role) => role.trim().toLowerCase());
		formError = null;
		defaultsError = null;
		defaultsSaved = false;
	});

	const ORG_NAME_PATTERN = /^[a-z0-9_-]{1,64}$/;
	const nameError = $derived(
		name && !ORG_NAME_PATTERN.test(name.trim())
			? '1–64 lowercase letters, digits, "-" or "_".'
			: null
	);
	const dirty = $derived(
		Boolean(detail.data) &&
			(name.trim() !== detail.data?.name ||
				displayName !== detail.data?.display_name ||
				description !== detail.data?.description ||
				icon !== detail.data?.icon)
	);

	const canEditOrg = $derived(canUpdate.data?.allowed !== false);
	const liveRoleNames = $derived(new Set((memberRoles.data ?? []).map((role) => role.name)));
	// Stored defaults whose role row was deleted afterwards: surface them so
	// they are visible and can be unchecked — saving one back would be a 400.
	const missingDefaultNames = $derived(defaultRoles.filter((role) => !liveRoleNames.has(role)));
	const defaultsDirty = $derived(
		Boolean(detail.data) &&
			(defaultRoles.length !== (detail.data?.default_member_roles.length ?? 0) ||
				defaultRoles.some((role) => !(detail.data?.default_member_roles ?? []).includes(role)))
	);

	function touchDefaults(): void {
		defaultsSaved = false;
		defaultsError = null;
	}

	function errorMessage(error: unknown, fallback: string): string {
		if (error instanceof ApiError) {
			const validation = error.validations?.[0];
			return validation ? `${error.message}: ${validation.detail}` : error.message;
		}
		return error instanceof Error && error.message ? error.message : fallback;
	}

	async function submit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		const orgId = organizationId;
		const org = detail.data;
		if (!orgId || !org || update.isPending || nameError) return;
		formError = null;
		const trimmedName = name.trim();
		try {
			await update.mutateAsync({
				organizationId: orgId,
				request: {
					...(trimmedName !== org.name ? { name: trimmedName } : {}),
					...(displayName !== org.display_name ? { display_name: displayName } : {}),
					...(description !== org.description ? { description } : {}),
					...(icon !== org.icon ? { icon } : {}),
				},
			});
			await queryClient.invalidateQueries({ queryKey: ['organizations'] });
			toast.success('Organization updated');
		} catch (error) {
			formError = errorMessage(error, 'Could not update the organization.');
		}
	}

	// The defaults form submits alone: `default_member_roles` replaces the
	// stored set whole (the PATCH contract), so the payload always carries
	// the full checkbox selection.
	async function saveDefaults(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		const orgId = organizationId;
		if (!orgId || update.isPending) return;
		defaultsError = null;
		defaultsSaved = false;
		try {
			await update.mutateAsync({
				organizationId: orgId,
				request: { default_member_roles: defaultRoles },
			});
			await queryClient.invalidateQueries({ queryKey: ['organizations'] });
			defaultsSaved = true;
			toast.success('Default member roles updated');
		} catch (error) {
			defaultsError = errorMessage(error, 'Could not update default member roles.');
		}
	}

	async function deleteOrganization(): Promise<void> {
		const orgId = organizationId;
		const org = detail.data;
		if (!orgId || !org || remove.isPending) return;
		const label = org.display_name || org.name;
		if (!window.confirm(`Delete the organization "${label}"? This cannot be undone.`)) return;
		try {
			await remove.mutateAsync(orgId);
			// Land the switcher on another organization the user still has.
			const next = (organizations.data ?? []).find((candidate) => candidate.id !== org.id);
			if (next) selectOrganization(next.id);
			await queryClient.invalidateQueries({ queryKey: ['organizations'] });
			toast.success(`Deleted ${label}`);
			await goto(resolve('/(app)/organizations'));
		} catch (error) {
			toast.error(errorMessage(error, 'Could not delete the organization.'));
		}
	}

	const labelClass = 'text-content-muted block';
	const fieldClass = 'flex flex-col gap-1.5 text-sm';
</script>

{#if !organizationId}
	<EmptyState
		title="No organization selected"
		description="Join or create an organization to manage its settings."
	/>
{:else}
	{#key organizationId}
		<QueryState
			pending={detail.isPending}
			error={detail.error}
			hasData={Boolean(detail.data)}
			loadingVariant="form"
			loadingText="Loading organization…"
			errorTitle="Organization unavailable"
			errorDescription="Your role may not allow reading this organization."
			empty={false}
		>
			{#if detail.data}
				<div class="grid gap-6 lg:grid-cols-3">
					<Card class="p-5 lg:col-span-2">
						<h2 class="text-content text-sm font-semibold">Identity</h2>
						<p class="text-content-muted mt-1 text-xs">
							{#if canUpdate.data?.allowed === false}
								Your role does not allow updating this organization; the fields below are read-only.
							{:else}
								Update the organization's slug, label, description, or icon.
							{/if}
						</p>
						<form class="mt-4 flex flex-col gap-4" onsubmit={submit} novalidate>
							<label class={fieldClass}>
								<span class={labelClass}>Slug</span>
								<Input
									bind:value={name}
									maxlength={64}
									autocomplete="off"
									disabled={canUpdate.data?.allowed === false}
								/>
								{#if nameError}
									<span class="text-xs text-[var(--ld-danger)]" role="alert">{nameError}</span>
								{/if}
							</label>
							<label class={fieldClass}>
								<span class={labelClass}>Display name</span>
								<Input
									bind:value={displayName}
									autocomplete="off"
									disabled={canUpdate.data?.allowed === false}
								/>
							</label>
							<label class={fieldClass}>
								<span class={labelClass}>Description</span>
								<textarea
									class="border-line bg-surface text-content w-full rounded-md border px-3 py-2 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
									rows={3}
									bind:value={description}
									disabled={canUpdate.data?.allowed === false}></textarea>
							</label>
							<label class={fieldClass}>
								<span class={labelClass}>Icon URL</span>
								<Input
									type="url"
									bind:value={icon}
									autocomplete="off"
									disabled={canUpdate.data?.allowed === false}
									placeholder="https://example.com/org.png"
								/>
							</label>
							{#if formError}
								<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
							{/if}
							<div class="flex justify-end">
								<Button
									type="submit"
									loading={update.isPending}
									disabled={canUpdate.data?.allowed === false || !dirty || Boolean(nameError)}
								>
									Save changes
								</Button>
							</div>
						</form>
					</Card>

					<Card class="p-5 lg:col-span-2">
						<h2 id="default-member-roles" class="text-content text-sm font-semibold">
							Default member roles
						</h2>
						<p class="text-content-muted mt-1 text-xs">
							{#if canUpdate.data?.allowed === false}
								Your role does not allow updating this organization; the defaults below are
								read-only.
							{:else}
								Organization roles every new member receives automatically, on top of their explicit
								assignments. Defaults apply at permission-check time, so existing members pick up
								changes without reassignment and removing a member still revokes everything.
							{/if}
						</p>
						{#if memberRoles.isPending}
							<p class="text-content-muted mt-4 text-xs" role="status">Loading roles…</p>
						{:else if memberRoles.error}
							<div class="mt-4 flex items-center justify-between gap-3">
								<p class="text-sm text-[var(--ld-danger)]" role="alert">
									The role list could not be loaded.
								</p>
								<Button size="sm" variant="outline" onclick={() => void memberRoles.refetch()}>
									Retry
								</Button>
							</div>
						{:else}
							<form class="mt-4" onsubmit={saveDefaults}>
								<fieldset
									class="space-y-2"
									aria-labelledby="default-member-roles"
									disabled={!canEditOrg}
								>
									{#each memberRoles.data ?? [] as role (role.id)}
										<label class="flex items-center gap-2 text-sm">
											<input
												type="checkbox"
												bind:group={defaultRoles}
												value={role.name}
												onchange={touchDefaults}
											/>
											<span class="font-code text-xs">{role.name}</span>
											<span class="text-content-muted text-xs">{role.display_name}</span>
										</label>
									{:else}
										<p class="text-content-muted text-xs">This organization has no roles yet.</p>
									{/each}
									{#each missingDefaultNames as role (role)}
										<label class="flex items-center gap-2 text-sm">
											<input
												type="checkbox"
												bind:group={defaultRoles}
												value={role}
												onchange={touchDefaults}
											/>
											<span class="font-code text-xs">{role}</span>
											<span class="text-content-muted text-xs">
												role no longer exists — uncheck and save to remove
											</span>
										</label>
									{/each}
								</fieldset>
								{#if defaultsError}
									<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
										{defaultsError}
									</p>
								{/if}
								{#if defaultsSaved}
									<p class="text-content-muted mt-3 text-xs" role="status">Saved.</p>
								{/if}
								<div class="mt-3 flex justify-end">
									<Button
										type="submit"
										loading={update.isPending}
										disabled={!canEditOrg || !defaultsDirty || missingDefaultNames.length > 0}
									>
										Save defaults
									</Button>
								</div>
							</form>
						{/if}
					</Card>

					<div class="flex flex-col gap-6">
						<Card class="p-5">
							<h2 class="text-content text-sm font-semibold">Facts</h2>
							<dl class="mt-3 space-y-3 text-sm">
								<div class="flex justify-between gap-4">
									<dt class="text-content-muted">Id</dt>
									<dd class="font-code max-w-48 truncate text-xs" title={detail.data.id}>
										{detail.data.id}
									</dd>
								</div>
								<div class="flex justify-between gap-4">
									<dt class="text-content-muted">Default organization</dt>
									<dd>{detail.data.is_default ? 'Yes' : 'No'}</dd>
								</div>
								<div class="flex justify-between gap-4">
									<dt class="text-content-muted">Default member roles</dt>
									<dd>
										{detail.data.default_member_roles.length > 0
											? detail.data.default_member_roles.join(', ')
											: 'None'}
									</dd>
								</div>
								<div class="flex justify-between gap-4">
									<dt class="text-content-muted">Created</dt>
									<dd class="font-code text-xs">{detail.data.created_at.slice(0, 10)}</dd>
								</div>
							</dl>
						</Card>

						{#if canDelete.data?.allowed !== false}
							<Card class="border-[var(--ld-danger)] p-5">
								<h2 class="text-content text-sm font-semibold text-[var(--ld-danger)]">
									Danger zone
								</h2>
								<p class="text-content-muted mt-1 text-xs">
									Deletion requires an organization without members or workspaces and is refused for
									the default organization.
								</p>
								<div class="mt-3">
									<Button
										variant="destructive"
										size="sm"
										loading={remove.isPending}
										disabled={detail.data.is_default}
										title={detail.data.is_default
											? 'The default organization cannot be deleted.'
											: undefined}
										onclick={() => void deleteOrganization()}
									>
										Delete organization
									</Button>
								</div>
							</Card>
						{/if}
					</div>
				</div>
			{/if}
		</QueryState>
	{/key}
{/if}
