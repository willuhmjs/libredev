<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { userQueryOptions } from '$lib/api/queries/users';
	import { reactiveQuery } from '$lib/query.svelte';
	import { CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';

	const userParam = $derived($page.params.user ?? '');
	const user = reactiveQuery(() => userQueryOptions(userParam));

	const failure = $derived(errorPresentation($user.error, false));
</script>

<QueryState
	pending={Boolean(userParam) && $user.isPending}
	error={$user.error}
	hasData={Boolean($user.data)}
	notFound={!userParam || (!$user.data && !$user.isPending && !$user.isError)}
	loadingText="Loading user…"
	errorTitle={failure.kind === 'unavailable' ? CONTROL_PLANE_TITLE : 'User unavailable'}
	errorDescription={failure.description}
	notFoundTitle="User not found"
	notFoundDescription="No user matches this username or id, or the account is hidden from you."
	actionHref="/users"
	actionLabel="Back to users"
>
	{#if $user.data}
		{@const profile = $user.data}
		<div class="mb-6">
			<h1 class="text-content text-lg font-semibold">@{profile.username}</h1>
			<p class="text-content-muted text-sm">User details and access</p>
		</div>
		{#if $user.isError}
			<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
				Refresh failed: {$user.error?.message ?? 'Could not refresh this user.'}
			</p>
		{/if}
		<Card class="p-5">
			<dl class="space-y-3 text-sm">
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Name</dt>
					<dd>{profile.name || 'Not provided'}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Email</dt>
					<dd>{profile.email}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Status</dt>
					<dd>{profile.status}</dd>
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
					<dd>{profile.organization_ids.length}</dd>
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
		<div class="mt-5">
			<EmptyState
				title="User editing unavailable"
				description="Role-assignment, status, and delete endpoints are not served yet; only the profile PATCH on yourself exists. No user settings have been changed."
			/>
		</div>
		<a class="text-action mt-5 inline-block text-sm hover:underline" href={resolve('/(app)/users')}
			>Back to users</a
		>
	{/if}
</QueryState>
