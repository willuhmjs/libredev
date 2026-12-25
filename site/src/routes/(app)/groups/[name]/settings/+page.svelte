<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import type { Group, User } from '$lib/api/types.gen';
	import { authorizationCheckQueryOptions, meQueryOptions } from '$lib/api/queries/auth';
	import {
		deleteGroupMutationOptions,
		groupKeys,
		groupMembersQueryOptions,
		groupsQueryOptions,
		quotaKeys,
		replaceGroupMembersMutationOptions,
		updateGroupMutationOptions,
	} from '$lib/api/queries/directories';
	import { getUser } from '$lib/api/users';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { useOrganizationContext } from '$lib/organization-context.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		addGroupMemberId,
		GROUP_NAME_PATTERN,
		groupIdentityPatch,
		groupMutationTarget,
		parseQuotaAllowance,
		quotaAllowancePatch,
		resolveGroupName,
		removeGroupMemberId,
		replaceGroupMemberIds,
		userBelongsToOrganization,
		withGroupOrganization,
	} from '$lib/group-admin';
	import { toast } from '$lib/toast';

	const me = createQuery(() => meQueryOptions());
	const context = useOrganizationContext(me.data);
	const organizationId = $derived(context.organization?.id || context.organizationId || undefined);
	// Canonicalize a slug deep link before comparing it with group.organization_id.
	const organizationResolving = $derived(context.organizations.isPending && !context.organization);
	const resolutionOrganizationId = $derived(organizationResolving ? '' : organizationId);
	const groups = reactiveQuery(() =>
		groupsQueryOptions(organizationResolving ? undefined : organizationId)
	);
	const name = $derived($page.params.name ?? '');
	const groupList = $derived(groups.data ?? []);
	// Only the canonical name identifies a route. In particular, a display
	// name that collides with another group's slug must never win by list order.
	const groupResolution = $derived(
		resolveGroupName(groupList, name, resolutionOrganizationId ?? '')
	);
	const group = $derived(groupMutationTarget(groupResolution));
	const members = reactiveQuery(() => groupMembersQueryOptions(group?.organization_id, group?.id));
	const memberRows = $derived(members.data ?? []);
	// A full-set replacement must never be based on a stale, unresolved, or
	// failed read. The mutation helpers below re-check the resolution too.
	const membershipReady = $derived(
		Boolean(group && members.data) && !members.isPending && !members.isError
	);

	// Permission checks only shape the controls. The server remains the RBAC
	// authority for every update, replacement, and deletion request.
	const canUpdate = createQuery(() =>
		authorizationCheckQueryOptions(
			{ action: 'update', resource: 'group', resourceId: group?.id },
			Boolean(group)
		)
	);
	const canDelete = createQuery(() =>
		authorizationCheckQueryOptions(
			{ action: 'delete', resource: 'group', resourceId: group?.id },
			Boolean(group)
		)
	);
	const updateDenied = $derived(canUpdate.data?.allowed === false);
	const deleteDenied = $derived(canDelete.data?.allowed === false);

	const queryClient = useQueryClient();
	const updateIdentity = createMutation(() => updateGroupMutationOptions());
	const updateQuota = createMutation(() => updateGroupMutationOptions());
	const replaceMembers = createMutation(() => replaceGroupMembersMutationOptions());
	const removeGroup = createMutation(() => deleteGroupMutationOptions());

	let identityName = $state('');
	let displayName = $state('');
	let avatarUrl = $state('');
	let quotaCredits = $state('');
	let seededFor = '';
	let identityFormError = $state<string | null>(null);
	let quotaFormError = $state<string | null>(null);
	let identitySaved = $state(false);
	let quotaSaved = $state(false);

	// Seed once per group id so a background refetch does not overwrite edits.
	$effect(() => {
		const current = group;
		if (!current || current.id === seededFor) return;
		seededFor = current.id;
		identityName = current.name;
		displayName = current.display_name;
		avatarUrl = current.avatar_url;
		quotaCredits = current.quota_allowance_credits?.toString() ?? '';
		identityFormError = null;
		quotaFormError = null;
		identitySaved = false;
		quotaSaved = false;
	});

	const identityNameError = $derived(
		!identityName.trim()
			? 'Group name is required.'
			: !GROUP_NAME_PATTERN.test(identityName.trim())
				? 'Use 1–64 letters, digits, underscores, or dashes.'
				: null
	);
	const identityRequest = $derived(
		group
			? groupIdentityPatch(group, {
					name: identityName,
					displayName,
					avatarUrl,
				})
			: {}
	);
	const identityDirty = $derived(Object.keys(identityRequest).length > 0);
	const parsedQuota = $derived(parseQuotaAllowance(quotaCredits));
	const quotaRequest = $derived(group ? quotaAllowancePatch(group, quotaCredits) : {});
	const quotaDirty = $derived(Object.keys(quotaRequest).length > 0);

	let memberIdentifier = $state('');
	let membershipResolving = $state(false);
	let membershipSaving = $state(false);
	let membershipError = $state<string | null>(null);
	let membershipSaved = $state(false);
	const membershipBusy = $derived(
		membershipResolving || membershipSaving || replaceMembers.isPending
	);

	let deleteOpen = $state(false);
	let deleteTarget = $state<Group | null>(null);
	let deleteError = $state<string | null>(null);
	const deleteReady = $derived(
		Boolean(deleteTarget && groupMutationTarget(groupResolution, deleteTarget))
	);
	$effect(() => {
		// Do not leave an old confirmation open across an organization switch,
		// rename, or ambiguous/missing resolution.
		if (deleteOpen && !deleteReady) {
			deleteOpen = false;
			deleteTarget = null;
			deleteError = null;
		}
	});

	function errorMessage(error: unknown, fallback: string): string {
		if (error instanceof ApiError) {
			const validation = error.validations?.[0];
			return validation
				? `${error.message}: ${validation.field}: ${validation.detail}`
				: error.message;
		}
		return error instanceof Error && error.message ? error.message : fallback;
	}

	function userLabel(user: User): string {
		return user.username || user.name || user.email || user.id;
	}

	/** Invalidate every cache shape that can contain this group or its members. */
	async function refreshGroup(current: Group): Promise<void> {
		const selectedOrganization = organizationId ?? current.organization_id;
		await Promise.all([
			queryClient.invalidateQueries({ queryKey: groupKeys.list(selectedOrganization) }),
			queryClient.invalidateQueries({ queryKey: groupKeys.list(current.organization_id) }),
			queryClient.invalidateQueries({
				queryKey: groupKeys.detail(current.organization_id, current.id),
			}),
			queryClient.invalidateQueries({
				queryKey: groupKeys.members(current.organization_id, current.id),
			}),
			queryClient.invalidateQueries({ queryKey: quotaKeys.list(selectedOrganization) }),
			queryClient.invalidateQueries({ queryKey: quotaKeys.list(current.organization_id) }),
		]);
	}

	async function submitIdentity(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		const current = groupMutationTarget(groupResolution);
		if (!current || updateDenied || updateIdentity.isPending || identityNameError) return;
		const request = groupIdentityPatch(current, {
			name: identityName,
			displayName,
			avatarUrl,
		});
		if (Object.keys(request).length === 0) return;
		identityFormError = null;
		identitySaved = false;
		try {
			const updated = await updateIdentity.mutateAsync({
				organizationId: current.organization_id,
				groupId: current.id,
				request,
			});
			if (updated.name !== current.name) {
				// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with organization identity appended
				await goto(
					withGroupOrganization(
						resolve('/(app)/groups/[name]/settings', { name: updated.name }),
						current.organization_id
					)
				);
			}
			await refreshGroup(updated);
			identitySaved = true;
			toast.success('Group identity saved');
		} catch (error) {
			identityFormError = errorMessage(error, 'Could not update the group identity.');
		}
	}

	async function submitQuota(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		const current = groupMutationTarget(groupResolution);
		if (!current || updateDenied || updateQuota.isPending || parsedQuota.error) return;
		const request = quotaAllowancePatch(current, quotaCredits);
		if (Object.keys(request).length === 0) return;
		quotaFormError = null;
		quotaSaved = false;
		try {
			const updated = await updateQuota.mutateAsync({
				organizationId: current.organization_id,
				groupId: current.id,
				request,
			});
			await refreshGroup(updated);
			quotaSaved = true;
			toast.success('Group quota saved');
		} catch (error) {
			quotaFormError = errorMessage(error, 'Could not update the group quota.');
		}
	}

	function clearQuota(): void {
		quotaCredits = '';
		quotaSaved = false;
		quotaFormError = null;
	}

	/** Save a complete replacement set and refresh both membership and count. */
	async function saveMembership(
		expected: Group,
		users: string[],
		message: string
	): Promise<boolean> {
		// Re-check after any asynchronous user lookup. An organization switch or
		// an ambiguous route must not turn a stale event into another mutation.
		const current = groupMutationTarget(groupResolution, expected);
		if (!current || updateDenied || membershipBusy || !membershipReady) return false;
		membershipSaving = true;
		membershipError = null;
		membershipSaved = false;
		try {
			const updated = await replaceMembers.mutateAsync({
				organizationId: current.organization_id,
				groupId: current.id,
				users: replaceGroupMemberIds(users),
			});
			queryClient.setQueryData(groupKeys.members(current.organization_id, current.id), updated);
			await refreshGroup(current);
			membershipSaved = true;
			toast.success(message);
			return true;
		} catch (error) {
			membershipError = errorMessage(error, 'Could not replace the group members.');
			return false;
		} finally {
			membershipSaving = false;
		}
	}

	async function submitAddMember(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		const current = groupMutationTarget(groupResolution);
		const identifier = memberIdentifier.trim();
		if (!current || !identifier || updateDenied || membershipBusy || !membershipReady) return;
		membershipResolving = true;
		membershipError = null;
		membershipSaved = false;
		try {
			const user = await getUser(identifier);
			if (!userBelongsToOrganization(user, current.organization_id)) {
				throw new Error('Choose a user who belongs to the selected organization.');
			}
			const currentIds = memberRows.map((member) => member.id);
			if (currentIds.includes(user.id)) {
				membershipError = `${userLabel(user)} is already a member of this group.`;
				return;
			}
			const users = addGroupMemberId(currentIds, user.id);
			// The lookup phase is complete; allow the replacement mutation to run.
			membershipResolving = false;
			const saved = await saveMembership(current, users, `Added ${userLabel(user)}`);
			if (saved) memberIdentifier = '';
		} catch (error) {
			membershipError = errorMessage(error, 'Could not find that user.');
		} finally {
			membershipResolving = false;
		}
	}

	async function removeMember(user: User): Promise<void> {
		const current = groupMutationTarget(groupResolution);
		if (!current || updateDenied || membershipBusy || !membershipReady) return;
		const label = userLabel(user);
		if (!window.confirm(`Remove ${label} from this group?`)) return;
		const users = removeGroupMemberId(
			memberRows.map((member) => member.id),
			user.id
		);
		await saveMembership(current, users, `Removed ${label}`);
	}

	function requestDelete(): void {
		const current = groupMutationTarget(groupResolution);
		if (!current || deleteDenied || removeGroup.isPending) return;
		deleteTarget = current;
		deleteError = null;
		deleteOpen = true;
	}

	async function confirmDelete(): Promise<void> {
		if (!deleteTarget || deleteDenied || removeGroup.isPending) return;
		const current = groupMutationTarget(groupResolution, deleteTarget);
		if (!current) return;
		deleteError = null;
		try {
			await removeGroup.mutateAsync({
				organizationId: current.organization_id,
				groupId: current.id,
			});
			deleteOpen = false;
			deleteTarget = null;
			await Promise.all([
				queryClient.invalidateQueries({ queryKey: groupKeys.all }),
				queryClient.invalidateQueries({ queryKey: quotaKeys.all }),
			]);
			toast.success(`Deleted ${current.display_name || current.name}`);
			// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with organization identity appended
			await goto(withGroupOrganization(resolve('/(app)/groups'), current.organization_id));
		} catch (error) {
			deleteError = errorMessage(error, 'Could not delete the group.');
		}
	}

	const labelClass = 'text-content-muted block';
	const fieldClass = 'flex flex-col gap-1.5 text-sm';
</script>

{#if group}
	<div class="mb-6 flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="text-content text-lg font-semibold">
				{group.display_name || group.name} settings
			</h1>
			<p class="text-content-muted text-sm">Group identity, membership, quota, and deletion</p>
		</div>
		<a
			class="text-action text-sm hover:underline"
			href={withGroupOrganization(
				resolve('/(app)/groups/[name]', { name: group.name }),
				group.organization_id
			)}
		>
			Back to group
		</a>
	</div>

	{#if groups.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {groups.error?.message ?? 'Could not refresh this group.'}
		</p>
	{/if}
	{#if updateDenied}
		<p class="text-content-muted border-line mb-5 rounded-md border p-3 text-sm" role="status">
			You have read-only access to this group. Identity, quota, and membership controls are
			disabled; the server will still enforce permissions.
		</p>
	{/if}

	<div class="grid gap-5 lg:grid-cols-2">
		<Card class="p-5">
			<h2 class="text-content text-sm font-semibold">Identity</h2>
			<p class="text-content-muted mt-1 text-xs">
				Update the group slug, display name, or icon URL.
			</p>
			<form class="mt-4 flex flex-col gap-4" onsubmit={submitIdentity} novalidate>
				<label class={fieldClass}>
					<span class={labelClass}>Name</span>
					<Input
						name="name"
						bind:value={identityName}
						maxlength={64}
						autocomplete="off"
						disabled={updateDenied || updateIdentity.isPending}
					/>
					{#if identityNameError}
						<span class="text-xs text-[var(--ld-danger)]" role="alert">{identityNameError}</span>
					{/if}
				</label>
				<label class={fieldClass}>
					<span class={labelClass}>Display name</span>
					<Input
						name="display-name"
						bind:value={displayName}
						autocomplete="off"
						disabled={updateDenied || updateIdentity.isPending}
					/>
				</label>
				<label class={fieldClass}>
					<span class={labelClass}>Icon URL</span>
					<Input
						name="icon-url"
						type="url"
						bind:value={avatarUrl}
						autocomplete="off"
						placeholder="https://example.com/group.png"
						disabled={updateDenied || updateIdentity.isPending}
					/>
				</label>
				{#if identityFormError}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">{identityFormError}</p>
				{/if}
				{#if identitySaved && !identityDirty}
					<p class="text-sm text-[var(--ld-success)]" role="status">Identity saved.</p>
				{/if}
				<div class="flex justify-end">
					<Button
						type="submit"
						loading={updateIdentity.isPending}
						disabled={updateDenied || !identityDirty || Boolean(identityNameError)}
					>
						Save identity
					</Button>
				</div>
			</form>
		</Card>

		<Card class="p-5">
			<h2 class="text-content text-sm font-semibold">Credit allowance</h2>
			<p class="text-content-muted mt-1 text-xs">
				Set the generic whole credits/day contributed by this group. Blank clears the allowance;
				zero is an explicit zero-credit allowance. Legacy milliseconds are not converted.
			</p>
			<form class="mt-4 flex flex-col gap-4" onsubmit={submitQuota} novalidate>
				<label class={fieldClass}>
					<span class={labelClass}>Credits/day</span>
					<Input
						name="quota-credits"
						type="number"
						min="0"
						step="1"
						bind:value={quotaCredits}
						placeholder="Not configured"
						disabled={updateDenied || updateQuota.isPending}
					/>
					{#if parsedQuota.error}
						<span class="text-xs text-[var(--ld-danger)]" role="alert">{parsedQuota.error}</span>
					{/if}
				</label>
				{#if quotaFormError}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">{quotaFormError}</p>
				{/if}
				{#if quotaSaved && !quotaDirty}
					<p class="text-sm text-[var(--ld-success)]" role="status">Quota saved.</p>
				{/if}
				<div class="flex flex-wrap justify-end gap-2">
					<Button
						type="button"
						variant="outline"
						disabled={updateDenied || group.quota_allowance_credits === null}
						onclick={clearQuota}
					>
						Clear allowance
					</Button>
					<Button
						type="submit"
						loading={updateQuota.isPending}
						disabled={updateDenied || !quotaDirty || Boolean(parsedQuota.error)}
					>
						Save quota
					</Button>
				</div>
			</form>
		</Card>
	</div>

	<Card class="mt-5 p-5">
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div>
				<h2 class="text-content text-sm font-semibold">Members</h2>
				<p class="text-content-muted mt-1 text-xs">
					Add or remove users. Every change replaces the complete membership set.
				</p>
			</div>
			<span class="text-content-muted text-sm">{group.members_count} members</span>
		</div>

		<div class="mt-4">
			<QueryState
				pending={members.isPending}
				error={members.error}
				hasData={Boolean(members.data)}
				empty={memberRows.length === 0}
				loadingText="Loading members…"
				errorTitle="Members unavailable"
				errorDescription="Your role may not allow reading this group's members. Reload before changing membership."
				emptyTitle="No members"
				emptyDescription="Add the first member using the form below."
			>
				<ul class="divide-line border-line divide-y rounded-md border">
					{#each memberRows as user (user.id)}
						<li class="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
							<div>
								<p class="text-content text-sm font-medium">{userLabel(user)}</p>
								{#if user.name || user.email}
									<p class="text-content-muted text-xs">{user.name || user.email}</p>
								{/if}
							</div>
							<Button
								size="sm"
								variant="outline"
								disabled={updateDenied || membershipBusy}
								aria-label={`Remove ${userLabel(user)} from group`}
								onclick={() => void removeMember(user)}
							>
								Remove
							</Button>
						</li>
					{/each}
				</ul>
			</QueryState>
		</div>

		<form class="mt-4 flex flex-col gap-3" onsubmit={submitAddMember} novalidate>
			<label class={fieldClass}>
				<span class={labelClass}>Add member (username or user id)</span>
				<Input
					name="member-identifier"
					bind:value={memberIdentifier}
					required
					autocomplete="off"
					placeholder="alice"
					disabled={updateDenied || membershipBusy || !membershipReady}
				/>
			</label>
			<div class="flex flex-wrap items-center justify-between gap-3">
				<p class="text-content-faint text-xs">The user must belong to the selected organization.</p>
				<Button
					type="submit"
					loading={membershipBusy}
					disabled={updateDenied || membershipBusy || !memberIdentifier.trim() || !membershipReady}
				>
					Add member
				</Button>
			</div>
		</form>
		{#if membershipError}
			<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{membershipError}</p>
		{/if}
		{#if membershipSaved}
			<p class="mt-3 text-sm text-[var(--ld-success)]" role="status">Membership saved.</p>
		{/if}
	</Card>

	<Card class="mt-5 border-[var(--ld-danger)] p-5">
		<h2 class="text-content text-sm font-semibold text-[var(--ld-danger)]">Danger zone</h2>
		{#if deleteDenied}
			<p class="text-content-muted mt-2 text-sm" role="status">
				Your role does not allow deleting this group.
			</p>
		{:else}
			<p class="text-content-muted mt-2 text-xs">
				Delete this group and remove all of its memberships. This cannot be undone.
			</p>
			<div class="mt-3">
				<Button variant="destructive" size="sm" onclick={requestDelete}>Delete group</Button>
			</div>
		{/if}
	</Card>
{:else if me.isPending}
	<p class="text-content-muted text-sm" role="status">Loading account…</p>
{:else if me.isError}
	<div role="alert">
		<EmptyState
			title="Settings unavailable"
			description={me.error?.message ?? 'Could not load the current account.'}
		/>
	</div>
{:else if organizationResolving}
	<p class="text-content-muted text-sm" role="status">Loading organization…</p>
{:else if !organizationId}
	<EmptyState
		title="No organization"
		description="Your account does not belong to an organization you can read, and no readable organization could be resolved for group lookup."
	/>
{:else if groups.isPending}
	<p class="text-content-muted text-sm" role="status">Loading group settings…</p>
{:else if groups.isError}
	<div role="alert">
		<EmptyState
			title="Settings unavailable"
			description={groups.error?.message ?? 'Could not load groups.'}
		/>
	</div>
{:else if groupList.length === 0}
	<EmptyState
		title="No groups"
		description="The selected organization has no groups. Use the organization switcher to view another organization."
	/>
{:else if groupResolution.status === 'ambiguous'}
	<div role="alert">
		<EmptyState
			title="Ambiguous group name"
			description="More than one group in the selected organization has this canonical name. No group was selected; identity, quota, membership, and delete requests are disabled."
		/>
	</div>
{:else}
	<div role="status">
		<EmptyState
			title="Group not found"
			description="No group with canonical name “{name}” exists in the selected organization. Display names are search labels, not route identifiers; use the organization switcher to view another organization."
		/>
	</div>
{/if}

<Dialog
	bind:open={deleteOpen}
	title="Delete group?"
	description="This deletes the group and all of its memberships."
>
	<p class="text-content">This action cannot be undone.</p>
	{#if deleteTarget}
		<p class="mt-2 font-medium">
			{deleteTarget.display_name || deleteTarget.name} ({deleteTarget.name})
		</p>
	{/if}
	{#if deleteError}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{deleteError}</p>
	{/if}
	<div class="mt-6 flex justify-end gap-2">
		<Button
			variant="outline"
			disabled={removeGroup.isPending}
			onclick={() => {
				deleteOpen = false;
				deleteTarget = null;
			}}
		>
			Cancel
		</Button>
		<Button
			variant="destructive"
			loading={removeGroup.isPending}
			disabled={deleteDenied || !deleteReady || removeGroup.isPending}
			onclick={() => void confirmDelete()}
		>
			Delete group
		</Button>
	</div>
</Dialog>
