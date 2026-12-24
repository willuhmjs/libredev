<script lang="ts">
	import { page } from '$app/stores';
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { SvelteMap } from 'svelte/reactivity';
	import type { User } from '$lib/api/types.gen';
	import { ApiError } from '$lib/api/client';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import {
		createOrganizationRole,
		deleteOrganizationRole,
		listOrganizationRoles,
		setOrganizationMemberRoles,
		updateOrganizationRole,
		type OrganizationRole,
	} from '$lib/api/organization-roles';
	import { listOrganizationMembers, type OrganizationMember } from '$lib/api/organizations';
	import Button from '$lib/components/ui/button.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { useOrganizationContext } from '$lib/organization-context.svelte';
	import {
		assignmentChanges,
		canEditCustomRole,
		grantKey,
		grantsFromSelection,
		roleDisplayNameError,
		roleLabel,
		roleNameError,
		selectionFromGrants,
		type GrantSelection,
	} from '$lib/organization-roles';
	import { toast } from '$lib/toast';

	const context = useOrganizationContext($page.data.me as User | null | undefined);
	const organizationId = $derived(context.organizationId);
	const queryClient = useQueryClient();

	const catalog = createQuery(() => ({
		queryKey: ['organization-roles', organizationId] as const,
		queryFn: () => listOrganizationRoles(organizationId),
		enabled: Boolean(organizationId),
		retry: 0,
	}));
	const members = createQuery(() => ({
		queryKey: ['organization-members', organizationId] as const,
		queryFn: () => listOrganizationMembers(organizationId),
		enabled: Boolean(organizationId),
		retry: 0,
	}));

	// These checks only shape the controls. The server performs the per-organization
	// decision and the delegation check on every mutation.
	const canCreate = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'create', resource: 'assign_org_role' })
	);
	const canUpdate = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'update', resource: 'assign_org_role' })
	);
	const canDelete = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'delete', resource: 'assign_org_role' })
	);
	const canAssign = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'assign', resource: 'assign_org_role' })
	);
	const canUnassign = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'unassign', resource: 'assign_org_role' })
	);

	const roles = $derived(catalog.data?.roles ?? []);
	const permissionCatalog = $derived(catalog.data?.permission_catalog ?? []);
	const memberRows = $derived(members.data ?? []);

	let editorOpen = $state(false);
	let editing = $state<OrganizationRole | null>(null);
	let name = $state('');
	let displayName = $state('');
	let selection = $state<GrantSelection>({});
	let formError = $state<string | null>(null);
	let saving = $state(false);

	let deleteOpen = $state(false);
	let deleting = $state<OrganizationRole | null>(null);
	let deleteError = $state<string | null>(null);
	let deleteBusy = $state(false);

	let assignmentOpen = $state(false);
	let assignmentMember = $state<OrganizationMember | null>(null);
	let assignmentSelection = $state<Record<string, boolean>>({});
	let assignmentError = $state<string | null>(null);
	let assignmentBusy = $state(false);

	interface EditorRow {
		key: string;
		resource: string;
		action: string;
	}

	function editorRows(): EditorRow[] {
		const rows = new SvelteMap<string, EditorRow>();
		for (const option of permissionCatalog) {
			for (const action of option.actions) {
				const key = grantKey(option.resource_type, action);
				rows.set(key, { key, resource: option.resource_type, action });
			}
		}
		// Preserve wildcard or legacy grants when editing an existing role. They
		// remain visible and are not silently discarded on save.
		for (const grant of editing?.grants ?? []) {
			const key = grantKey(grant.resource_type, grant.action);
			if (!rows.has(key)) {
				rows.set(key, { key, resource: grant.resource_type, action: grant.action });
			}
		}
		return [...rows.values()];
	}

	function openCreate(): void {
		editing = null;
		name = '';
		displayName = '';
		selection = {};
		formError = null;
		editorOpen = true;
	}

	function openEdit(role: OrganizationRole): void {
		if (!canEditCustomRole(role)) return;
		editing = role;
		name = role.name;
		displayName = role.display_name;
		selection = selectionFromGrants(role.grants);
		formError = null;
		editorOpen = true;
	}

	function requestDelete(role: OrganizationRole): void {
		if (!canEditCustomRole(role)) return;
		deleting = role;
		deleteError = null;
		deleteOpen = true;
	}

	function openAssignment(member: OrganizationMember): void {
		assignmentMember = member;
		assignmentSelection = {};
		for (const role of roles) assignmentSelection[role.name] = member.roles.includes(role.name);
		// Keep stale or unavailable role names visible so saving an unrelated
		// assignment does not silently remove them.
		for (const roleName of member.roles) {
			if (!(roleName in assignmentSelection)) assignmentSelection[roleName] = true;
		}
		assignmentError = null;
		assignmentOpen = true;
	}

	function unavailableAssignmentRoles(): string[] {
		const member = assignmentMember;
		if (!member) return [];
		return member.roles.filter((roleName) => !roles.some((role) => role.name === roleName));
	}

	function errorMessage(error: unknown, fallback: string): string {
		if (error instanceof ApiError) {
			const validation = error.validations?.[0];
			return validation ? `${error.message}: ${validation.detail}` : error.message;
		}
		return error instanceof Error && error.message ? error.message : fallback;
	}

	async function refresh(organization: string): Promise<void> {
		await queryClient.invalidateQueries({ queryKey: ['organization-roles', organization] });
		await queryClient.invalidateQueries({ queryKey: ['organization-members', organization] });
	}

	async function saveRole(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		const organization = organizationId;
		if (!organization || saving || roleNameError(name) || roleDisplayNameError(displayName)) return;
		saving = true;
		formError = null;
		const input = {
			name: name.trim(),
			display_name: displayName,
			grants: grantsFromSelection(selection),
		};
		try {
			if (editing) await updateOrganizationRole(organization, input);
			else await createOrganizationRole(organization, input);
			editorOpen = false;
			await refresh(organization);
			toast.success(editing ? 'Role updated' : 'Custom role created');
		} catch (error) {
			formError = errorMessage(error, 'Could not save the custom role.');
		} finally {
			saving = false;
		}
	}

	async function confirmDelete(): Promise<void> {
		const organization = organizationId;
		const role = deleting;
		if (!organization || !role || deleteBusy) return;
		deleteBusy = true;
		deleteError = null;
		try {
			await deleteOrganizationRole(organization, role.name);
			deleteOpen = false;
			deleting = null;
			await refresh(organization);
			toast.success(`Deleted ${roleLabel(role)}`);
		} catch (error) {
			deleteError = errorMessage(error, 'Could not delete the custom role.');
		} finally {
			deleteBusy = false;
		}
	}

	async function saveAssignment(): Promise<void> {
		const organization = organizationId;
		const member = assignmentMember;
		if (!organization || !member || assignmentBusy) return;
		assignmentBusy = true;
		assignmentError = null;
		const desired = Object.entries(assignmentSelection)
			.filter(([, selected]) => selected)
			.map(([role]) => role);
		try {
			await setOrganizationMemberRoles(organization, member.user.id, desired);
			assignmentOpen = false;
			assignmentMember = null;
			await refresh(organization);
			toast.success(`Roles updated for ${member.user.username}`);
		} catch (error) {
			assignmentError = errorMessage(error, 'Could not update member roles.');
		} finally {
			assignmentBusy = false;
		}
	}

	const assignmentDelta = $derived(
		assignmentMember
			? assignmentChanges(
					assignmentMember.roles,
					Object.entries(assignmentSelection)
						.filter(([, on]) => on)
						.map(([role]) => role)
				)
			: { added: [], removed: [] }
	);

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

{#if !organizationId}
	<QueryState
		pending={context.organizations.isPending}
		error={context.organizations.error}
		hasData={false}
		empty
		loadingText="Loading organizations…"
		errorTitle="Organizations unavailable"
		emptyTitle="No organization available"
		emptyDescription="Join or create an organization to manage roles."
	/>
{:else}
	{#key organizationId}
		<div class="mb-4 flex flex-wrap items-center justify-between gap-3">
			<div>
				<h2 class="text-content text-base font-semibold">Roles</h2>
				<p class="text-content-muted text-sm">
					Custom roles and assignments for {context.label || organizationId}.
				</p>
			</div>
			<Button
				size="sm"
				onclick={openCreate}
				disabled={canCreate.data?.allowed === false || catalog.isPending}
			>
				Create custom role
			</Button>
		</div>

		<QueryState
			pending={catalog.isPending}
			error={catalog.error}
			hasData={Boolean(catalog.data)}
			empty={roles.length === 0}
			loadingVariant="table"
			loadingText="Loading roles…"
			errorTitle="Roles unavailable"
			errorDescription="Your role may not allow reading this organization's roles."
			emptyTitle="No roles yet"
			emptyDescription="Create a custom role to grant organization-scoped permissions."
		>
			<Table>
				<caption class="sr-only">Organization roles</caption>
				<thead>
					<tr>
						<th class={thClass}>Role</th>
						<th class={thClass}>Type</th>
						<th class={thClass}>Permissions</th>
						<th class={`${thClass} text-right`}>Actions</th>
					</tr>
				</thead>
				<tbody>
					{#each roles as role (role.id)}
						<tr>
							<td class={tdClass}>
								<div class="font-medium">{roleLabel(role)}</div>
								<div class="text-content-muted font-code text-xs">{role.name}</div>
							</td>
							<td class={tdClass}>
								{#if role.is_system}
									<span class="text-content-muted text-xs">Built-in / system</span>
								{:else}
									<span class="text-content-muted text-xs">Custom</span>
								{/if}
							</td>
							<td class={`${tdClass} text-content-muted text-sm`}>
								{role.grants.length === 0
									? 'No grants'
									: `${role.grants.length} grant${role.grants.length === 1 ? '' : 's'}`}
							</td>
							<td class={`${tdClass} text-right`}>
								<div class="flex justify-end gap-2">
									<Button
										size="sm"
										variant="outline"
										disabled={!canEditCustomRole(role) || canUpdate.data?.allowed === false}
										title={!canEditCustomRole(role)
											? 'Built-in and system roles are read-only.'
											: undefined}
										onclick={() => openEdit(role)}
									>
										Edit
									</Button>
									<Button
										size="sm"
										variant="destructive"
										disabled={!canEditCustomRole(role) || canDelete.data?.allowed === false}
										title={!canEditCustomRole(role)
											? 'Built-in and system roles cannot be deleted.'
											: undefined}
										onclick={() => requestDelete(role)}
									>
										Delete
									</Button>
								</div>
							</td>
						</tr>
					{/each}
				</tbody>
			</Table>
		</QueryState>

		<section class="mt-8" aria-labelledby="organization-member-roles">
			<div class="mb-3">
				<h2 id="organization-member-roles" class="text-content text-base font-semibold">
					Member assignments
				</h2>
				<p class="text-content-muted text-sm">
					Assign or unassign custom and built-in roles within this organization.
				</p>
			</div>
			<QueryState
				pending={members.isPending}
				error={members.error}
				hasData={Boolean(members.data)}
				empty={memberRows.length === 0}
				loadingVariant="table"
				loadingText="Loading members…"
				errorTitle="Members unavailable"
				errorDescription="Your role may not allow reading organization members."
				emptyTitle="No members"
				emptyDescription="Add a member before assigning organization roles."
			>
				<Table>
					<caption class="sr-only">Organization member role assignments</caption>
					<thead>
						<tr>
							<th class={thClass}>Member</th>
							<th class={thClass}>Roles</th>
							<th class={`${thClass} text-right`}>Actions</th>
						</tr>
					</thead>
					<tbody>
						{#each memberRows as member (member.user.id)}
							<tr>
								<td class={tdClass}>
									<div class="font-medium">{member.user.username}</div>
									<div class="text-content-muted text-xs">{member.user.email}</div>
								</td>
								<td class={`${tdClass} text-content-muted text-sm`}>
									{member.roles.length ? member.roles.join(', ') : 'No organization roles'}
								</td>
								<td class={`${tdClass} text-right`}>
									<Button
										size="sm"
										variant="outline"
										disabled={canAssign.data?.allowed === false &&
											canUnassign.data?.allowed === false}
										onclick={() => openAssignment(member)}
									>
										Edit roles
									</Button>
								</td>
							</tr>
						{/each}
					</tbody>
				</Table>
			</QueryState>
		</section>
	{/key}
{/if}

<Dialog
	bind:open={editorOpen}
	title={editing ? `Edit ${roleLabel(editing)}` : 'Create custom role'}
	description="Grants apply only inside the selected organization."
>
	<form class="flex flex-col gap-4" onsubmit={saveRole} novalidate>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Role name</span>
			<Input bind:value={name} disabled={editing !== null} autocomplete="off" maxlength={32} />
			{#if roleNameError(name)}
				<span class="text-xs text-[var(--ld-danger)]" role="alert">{roleNameError(name)}</span>
			{/if}
		</label>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Display name</span>
			<Input bind:value={displayName} autocomplete="off" maxlength={100} />
			{#if roleDisplayNameError(displayName)}
				<span class="text-xs text-[var(--ld-danger)]" role="alert">
					{roleDisplayNameError(displayName)}
				</span>
			{/if}
		</label>
		<fieldset class="flex max-h-80 flex-col gap-2 overflow-y-auto" disabled={saving}>
			<legend class="text-content-muted mb-1 text-sm">Organization permissions</legend>
			{#each editorRows() as row (row.key)}
				<label
					class="border-line flex items-center justify-between gap-3 rounded-md border px-3 py-2 text-sm"
				>
					<span>
						<span class="font-code text-xs">{row.resource}</span>
						<span class="text-content-muted mx-1">·</span>
						<span class="font-code text-xs">{row.action}</span>
					</span>
					<select
						class="border-line bg-surface text-content rounded-md border px-2 py-1 text-xs"
						bind:value={selection[row.key]}
						aria-label={`${row.resource} ${row.action} effect`}
					>
						<option value="">Not granted</option>
						<option value="allow">Allow</option>
						<option value="deny">Deny</option>
					</select>
				</label>
			{/each}
		</fieldset>
		<p class="text-content-faint text-xs">
			Deny grants override allows at the same organization level. The server also prevents granting
			permissions beyond your own authority.
		</p>
		{#if formError}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
		{/if}
		<div class="flex justify-end gap-2">
			<Button type="button" variant="outline" onclick={() => (editorOpen = false)}>Cancel</Button>
			<Button
				type="submit"
				loading={saving}
				disabled={saving ||
					Boolean(roleNameError(name)) ||
					Boolean(roleDisplayNameError(displayName))}
			>
				{editing ? 'Save role' : 'Create role'}
			</Button>
		</div>
	</form>
</Dialog>

<Dialog bind:open={deleteOpen} title="Delete custom role?">
	{#if deleting}
		<p class="text-sm">
			Delete <strong>{roleLabel(deleting)}</strong>? Its permissions and all of its assignments in
			this organization will be removed. This cannot be undone.
		</p>
	{/if}
	{#if deleteError}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{deleteError}</p>
	{/if}
	<div class="mt-5 flex justify-end gap-2">
		<Button variant="outline" onclick={() => (deleteOpen = false)}>Cancel</Button>
		<Button variant="destructive" loading={deleteBusy} onclick={() => void confirmDelete()}>
			Delete role
		</Button>
	</div>
</Dialog>

<Dialog
	bind:open={assignmentOpen}
	title={assignmentMember ? `Roles for ${assignmentMember.user.username}` : 'Member roles'}
	description="Saving replaces this member's roles in the selected organization."
>
	{#if assignmentMember}
		<fieldset class="flex max-h-80 flex-col gap-2 overflow-y-auto" disabled={assignmentBusy}>
			<legend class="text-content-muted mb-1 text-sm">Organization roles</legend>
			{#each roles as role (role.id)}
				<label class="text-content flex items-center gap-2 text-sm">
					<input type="checkbox" bind:checked={assignmentSelection[role.name]} />
					{roleLabel(role)}
					{#if role.is_system}<span class="text-content-faint text-xs">system</span>{/if}
				</label>
			{/each}
			{#each unavailableAssignmentRoles() as roleName (roleName)}
				<label class="text-content flex items-center gap-2 text-sm">
					<input type="checkbox" bind:checked={assignmentSelection[roleName]} />
					{roleName}
					<span class="text-content-faint text-xs">unavailable in catalog</span>
				</label>
			{/each}
			{#if roles.length === 0 && unavailableAssignmentRoles().length === 0}
				<p class="text-content-muted text-sm">This organization has no roles to assign.</p>
			{/if}
		</fieldset>
		<p class="text-content-muted mt-3 text-xs">
			{#if assignmentDelta.added.length}>Adding: {assignmentDelta.added.join(', ')}.
			{/if}
			{#if assignmentDelta.removed.length}>Removing: {assignmentDelta.removed.join(', ')}.
			{/if}
			{#if assignmentDelta.added.length === 0 && assignmentDelta.removed.length === 0}No changes.{/if}
		</p>
	{/if}
	{#if assignmentError}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{assignmentError}</p>
	{/if}
	<div class="mt-5 flex justify-end gap-2">
		<Button variant="outline" onclick={() => (assignmentOpen = false)}>Cancel</Button>
		<Button loading={assignmentBusy} onclick={() => void saveAssignment()}>Save assignments</Button>
	</div>
</Dialog>
