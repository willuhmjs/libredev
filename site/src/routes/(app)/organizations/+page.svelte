<script lang="ts">
	import { page } from '$app/stores';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import type { User } from '$lib/api/types.gen';
	import { ApiError } from '$lib/api/client';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import {
		addOrganizationMemberMutationOptions,
		memberRolesQueryOptions,
		organizationDetailQueryOptions,
		organizationKeys,
		organizationMemberQueryOptions,
		organizationMembersQueryOptions,
		removeOrganizationMemberMutationOptions,
		updateMemberRolesMutationOptions,
	} from '$lib/api/queries/organizations';
	import { usersPageQueryOptions } from '$lib/api/queries/users';
	import type { OrganizationMember } from '$lib/api/organizations';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { useOrganizationContext } from '$lib/organization-context.svelte';
	import { formatRelativeTime } from '$lib/time';
	import { toast } from '$lib/toast';

	const context = useOrganizationContext($page.data.me as User | null | undefined);
	const organizationId = $derived(context.organizationId);

	const queryClient = useQueryClient();
	const detail = createQuery(() => organizationDetailQueryOptions(organizationId));
	const members = createQuery(() => organizationMembersQueryOptions(organizationId));
	let viewing = $state<OrganizationMember | null>(null);
	let viewOpen = $state(false);
	const memberDetail = createQuery(() =>
		organizationMemberQueryOptions(organizationId, viewing?.user.id)
	);
	const roleCatalog = createQuery(() => memberRolesQueryOptions(organizationId));

	// The type-set checks below only shape the UI; the per-organization,
	// per-member checks in orgs_handlers.rs remain the authority.
	const canAdd = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'create', resource: 'organization_member' })
	);
	const canRemove = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'delete', resource: 'organization_member' })
	);
	const canAssign = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'assign', resource: 'assign_org_role' })
	);
	const canUnassign = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'unassign', resource: 'assign_org_role' })
	);
	const canManageRoles = $derived(
		canAssign.data?.allowed === true || canUnassign.data?.allowed === true
	);

	const addMember = createMutation(() => addOrganizationMemberMutationOptions());
	const removeMember = createMutation(() => removeOrganizationMemberMutationOptions());
	const saveRoles = createMutation(() => updateMemberRolesMutationOptions());

	const memberRows = $derived(members.data ?? []);
	const roles = $derived(roleCatalog.data ?? []);

	// --- add member dialog ---
	let addOpen = $state(false);
	let addUser = $state('');
	let addUserRoles = $state<Record<string, boolean>>({});
	let addError = $state<string | null>(null);

	// Optional username suggestions; servers that deny directory reads to
	// this caller simply yield no suggestions and the free-text input stays.
	const candidates = createQuery(() => ({
		...usersPageQueryOptions({ q: addUser.trim() || undefined, status: 'active' }),
		enabled: addOpen && addUser.trim().length >= 1,
	}));
	const memberUserIds = $derived(new Set(memberRows.map((member) => member.user.id)));
	const suggestions = $derived(
		(candidates.data?.items ?? []).filter((user) => !memberUserIds.has(user.id))
	);

	// --- edit roles dialog ---
	let editing = $state<OrganizationMember | null>(null);
	let editOpen = $state(false);
	let editRoles = $state<Record<string, boolean>>({});
	let editError = $state<string | null>(null);
	let busyUserId = $state<string | null>(null);

	const editTitle = $derived(editing ? `Roles for ${editing.user.username}` : 'Member roles');

	const roleNames = (selected: Record<string, boolean>): string[] =>
		Object.entries(selected)
			.filter(([, on]) => on)
			.map(([name]) => name);

	function errorMessage(error: unknown, fallback: string): string {
		if (error instanceof ApiError) {
			const validation = error.validations?.[0];
			return validation ? `${error.message}: ${validation.detail}` : error.message;
		}
		return error instanceof Error && error.message ? error.message : fallback;
	}

	function openAdd(): void {
		addUser = '';
		addUserRoles = {};
		addError = null;
		addOpen = true;
	}

	function openDetail(member: OrganizationMember): void {
		viewing = member;
		viewOpen = true;
	}

	function openEdit(member: OrganizationMember): void {
		const next: Record<string, boolean> = {};
		for (const role of roles) next[role.name] = member.roles.includes(role.name);
		editing = member;
		editRoles = next;
		editError = null;
		editOpen = true;
	}

	async function refreshMembers(orgId: string): Promise<void> {
		await queryClient.invalidateQueries({ queryKey: organizationKeys.members(orgId) });
		await queryClient.invalidateQueries({ queryKey: organizationKeys.memberDetails(orgId) });
		await queryClient.invalidateQueries({ queryKey: organizationKeys.detail(orgId) });
	}

	async function submitAdd(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		const orgId = organizationId;
		if (!orgId || addMember.isPending) return;
		addError = null;
		try {
			await addMember.mutateAsync({
				organizationId: orgId,
				userId: addUser.trim(),
				roles: roleNames(addUserRoles),
			});
			addOpen = false;
			await refreshMembers(orgId);
			toast.success('Member added');
		} catch (error) {
			addError = errorMessage(error, 'Could not add the member.');
		}
	}

	async function submitEdit(): Promise<void> {
		const member = editing;
		const orgId = organizationId;
		if (!member || !orgId || saveRoles.isPending) return;
		editError = null;
		busyUserId = member.user.id;
		try {
			await saveRoles.mutateAsync({
				organizationId: orgId,
				userId: member.user.id,
				roles: roleNames(editRoles),
			});
			editing = null;
			editOpen = false;
			await refreshMembers(orgId);
			toast.success('Member roles updated');
		} catch (error) {
			editError = errorMessage(error, 'Could not update the member roles.');
		} finally {
			busyUserId = null;
		}
	}

	async function remove(member: OrganizationMember): Promise<void> {
		const orgId = organizationId;
		const label = member.user.username || member.user.id;
		if (!orgId || !window.confirm(`Remove ${label} from this organization?`)) return;
		busyUserId = member.user.id;
		try {
			await removeMember.mutateAsync({ organizationId: orgId, userId: member.user.id });
			await refreshMembers(orgId);
			toast.success(`Removed ${label} from the organization`);
		} catch (error) {
			toast.error(errorMessage(error, 'Could not remove the member.'));
		} finally {
			busyUserId = null;
		}
	}

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';

	function roleLabel(name: string): string {
		return roles.find((role) => role.name === name)?.display_name || name;
	}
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
		emptyDescription="Join or create an organization to manage members."
	/>
{:else}
	{#key organizationId}
		<div class="mb-4 flex flex-wrap items-center justify-between gap-3">
			<p class="text-content-muted text-sm">
				Members of
				<strong class="text-content font-medium">{context.label || organizationId}</strong>
				{#if detail.data?.is_default}
					<span
						class="bg-action-subtle text-content ml-2 rounded-full px-2 py-0.5 text-xs"
						title="The deployment's default organization"
					>
						Default
					</span>
				{/if}
			</p>
			{#if canAdd.data?.allowed !== false}
				<Button size="sm" onclick={openAdd} disabled={members.isPending}>Add member</Button>
			{/if}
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
			emptyDescription="This organization has no members yet."
		>
			<Table>
				<caption class="sr-only">Organization members</caption>
				<thead>
					<tr>
						<th class={thClass}>Member</th>
						<th class={thClass}>Roles</th>
						<th class={thClass}>Joined</th>
						<th class={`${thClass} text-right`}>Actions</th>
					</tr>
				</thead>
				<tbody>
					{#each memberRows as member (member.user.id)}
						<tr>
							<td class={tdClass}>
								<div class="font-medium">{member.user.username}</div>
								<div class="text-content-muted text-xs">
									{member.user.name || member.user.email || member.user.id}
								</div>
							</td>
							<td class={tdClass}>
								{#if member.roles.length === 0}
									<span class="text-content-muted text-sm">No organization roles</span>
								{:else}
									<div class="flex flex-wrap gap-1">
										{#each member.roles as role (role)}
											<span
												class="border-line bg-canvas text-content-muted rounded-full border px-2 py-0.5 text-xs"
											>
												{roleLabel(role)}
											</span>
										{/each}
									</div>
								{/if}
							</td>
							<td class={`${tdClass} text-content-muted text-sm`}>
								{#if formatRelativeTime(member.joined_at)}
									{@const joined = formatRelativeTime(member.joined_at)}
									<time datetime={joined?.datetime} title={joined?.title}>{joined?.label}</time>
								{:else}
									{member.joined_at}
								{/if}
							</td>
							<td class={`${tdClass} text-right`}>
								<div class="flex justify-end gap-2">
									<Button
										size="sm"
										variant="outline"
										onclick={() => openDetail(member)}
									>
										View
									</Button>
									{#if canManageRoles}
										<Button
											size="sm"
											variant="outline"
											loading={busyUserId === member.user.id && editing === null}
											onclick={() => openEdit(member)}
										>
											Edit roles
										</Button>
									{/if}
									{#if canRemove.data?.allowed !== false}
										<Button
											size="sm"
											variant="destructive"
											disabled={busyUserId === member.user.id}
											onclick={() => void remove(member)}
										>
											Remove
										</Button>
									{/if}
								</div>
							</td>
						</tr>
					{/each}
				</tbody>
			</Table>
		</QueryState>

		{#if detail.data && detail.data.default_member_roles.length > 0}
			<Card class="mt-5 p-5">
				<h2 class="text-content text-sm font-semibold">Default member roles</h2>
				<p class="text-content-muted mt-1 text-xs">
					New members automatically receive these organization roles.
				</p>
				<ul class="text-content-muted mt-2 flex flex-wrap gap-1 text-xs">
					{#each detail.data.default_member_roles as role (role)}
						<li class="border-line bg-canvas rounded-full border px-2 py-0.5">{role}</li>
					{/each}
				</ul>
			</Card>
		{/if}
	{/key}
{/if}

<Dialog bind:open={addOpen} title="Add member">
	<form class="flex flex-col gap-4" onsubmit={submitAdd} novalidate>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">User (username or id)</span>
			<Input
				bind:value={addUser}
				required
				autocomplete="off"
				list="organization-add-user-suggestions"
				placeholder="alice"
			/>
			<span class="text-content-faint text-xs">
				Any live user becomes a member of {context.label || 'this organization'}; their account is
				not otherwise changed.
			</span>
		</label>
		<datalist id="organization-add-user-suggestions">
			{#each suggestions as user (user.id)}
				<option value={user.username}>{user.name || user.email}</option>
			{/each}
		</datalist>

		{#if canAssign.data?.allowed === true && roles.length > 0}
			<fieldset class="flex flex-col gap-2">
				<legend class="text-content-muted text-sm">Organization roles (optional)</legend>
				{#each roles as role (role.id)}
					<label class="text-content flex items-center gap-2 text-sm">
						<input type="checkbox" bind:checked={addUserRoles[role.name]} />
						{role.display_name || role.name}
					</label>
				{/each}
			</fieldset>
		{:else if canAssign.data?.allowed === true}
			<p class="text-content-muted text-sm" role="status">
				This organization has no org-scope roles to assign.
			</p>
		{/if}

		{#if addError}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{addError}</p>
		{/if}
		<div class="flex justify-end gap-2">
			<Button type="button" variant="outline" onclick={() => (addOpen = false)}>Cancel</Button>
			<Button type="submit" loading={addMember.isPending} disabled={!addUser.trim()}>
				Add member
			</Button>
		</div>
	</form>
</Dialog>

<Dialog bind:open={editOpen} title={editTitle}>
	<div class="flex flex-col gap-4">
		{#if editing}
			{#if roles.length === 0}
				<EmptyState
					title="No assignable roles"
					description="This organization has no org-scope roles. System roles can be managed at the site level."
				/>
			{:else}
				<fieldset class="flex flex-col gap-2">
					<legend class="text-content-muted text-sm">
						Organization roles for {editing.user.username} (replaces the current set)
					</legend>
					{#each roles as role (role.id)}
						<label class="text-content flex items-center gap-2 text-sm">
							<input type="checkbox" bind:checked={editRoles[role.name]} />
							{role.display_name || role.name}
							{#if role.is_system}
								<span class="text-content-faint text-xs">system</span>
							{/if}
						</label>
					{/each}
				</fieldset>
			{/if}
		{/if}
		{#if editError}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{editError}</p>
		{/if}
		<div class="flex justify-end gap-2">
			<Button variant="outline" onclick={() => (editOpen = false)}>Cancel</Button>
			<Button
				onclick={() => void submitEdit()}
				loading={saveRoles.isPending}
				disabled={roles.length === 0 || editing === null}
			>
				Save roles
			</Button>
		</div>
	</div>
</Dialog>

<Dialog
	bind:open={viewOpen}
	title={viewing ? `Member: ${viewing.user.username}` : 'Member details'}
	description="Current membership, organization roles, and joined user details."
>
	<QueryState
		pending={memberDetail.isPending}
		error={memberDetail.error}
		hasData={Boolean(memberDetail.data)}
		empty={!memberDetail.data}
		loadingVariant="detail"
		loadingText="Loading member…"
		errorTitle="Member unavailable"
		errorDescription="The member could not be loaded."
		notFoundTitle="Member not found"
		notFoundDescription="The member does not exist or is not accessible."
		emptyTitle="Member unavailable"
		emptyDescription="The member could not be loaded."
	>
		{#if memberDetail.data}
			{@const member = memberDetail.data}
			<dl class="flex flex-col gap-3">
				<div>
					<dt class="text-content-faint text-xs uppercase tracking-wide">Username</dt>
					<dd class="text-content">{member.user.username}</dd>
				</div>
				<div>
					<dt class="text-content-faint text-xs uppercase tracking-wide">Name / email</dt>
					<dd class="text-content">
						{member.user.name || member.user.email || member.user.id}
					</dd>
				</div>
				<div>
					<dt class="text-content-faint text-xs uppercase tracking-wide">User id</dt>
					<dd class="text-content font-code text-xs">{member.user.id}</dd>
				</div>
				<div>
					<dt class="text-content-faint text-xs uppercase tracking-wide">Joined</dt>
					<dd class="text-content">
						<time datetime={member.joined_at}>{member.joined_at}</time>
					</dd>
				</div>
				<div>
					<dt class="text-content-faint text-xs uppercase tracking-wide">
						Organization roles
					</dt>
					<dd class="text-content">
						{#if member.roles.length === 0}
							<span class="text-content-muted">No organization roles</span>
						{:else}
							<ul class="flex flex-wrap gap-1">
								{#each member.roles as role (role)}
									<li class="border-line bg-canvas rounded-full border px-2 py-0.5 text-xs">
										{roleLabel(role)}
									</li>
								{/each}
							</ul>
						{/if}
					</dd>
				</div>
			</dl>
		{/if}
	</QueryState>
	<div class="mt-6 flex justify-end">
		<Button variant="outline" onclick={() => (viewOpen = false)}>Close</Button>
	</div>
</Dialog>
