<script lang="ts">
	import { page } from '$app/stores';
	import type { User } from '$lib/api/types.gen';
	import Card from '$lib/components/ui/card.svelte';

	const me = $derived($page.data.me as User | null | undefined);
</script>

<h1 class="text-content text-lg font-semibold">Account</h1>
<p class="text-content-muted mt-1 text-sm">Your profile within this organization.</p>

<Card class="mt-6 p-5">
	<h2 class="text-content text-sm font-semibold">Profile</h2>
	{#if me}
		<dl class="mt-3 space-y-2 text-sm">
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Username</dt>
				<dd>@{me.username}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Email</dt>
				<dd>{me.email}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Status</dt>
				<dd>{me.status}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Roles</dt>
				<dd class="font-code text-xs">
					{me.roles.map((role) => role.display_name || role.name).join(', ') || '—'}
				</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">User id</dt>
				<dd class="font-code max-w-64 truncate text-xs">{me.id}</dd>
			</div>
		</dl>
	{:else}
		<p class="text-content-muted mt-3 text-sm">
			Profile fields load once the control plane is reachable.
		</p>
	{/if}
</Card>
