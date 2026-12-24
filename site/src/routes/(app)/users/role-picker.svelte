<script lang="ts">
	import type { AssignableRole } from '$lib/api/users';

	interface Props {
		/** Site-scope role options from `GET /users/roles`. */
		roles: AssignableRole[];
		/** Selected role names; bound so callers can prefill and reset. */
		selected: string[];
		disabled?: boolean;
	}

	let { roles, selected = $bindable(), disabled = false }: Props = $props();

	function toggle(name: string): void {
		selected = selected.includes(name)
			? selected.filter((role) => role !== name)
			: [...selected, name];
	}
</script>

<fieldset class="flex flex-col gap-2" {disabled}>
	<legend class="text-content-muted mb-1 text-sm">Site roles</legend>
	{#if roles.length === 0}
		<p class="text-content-muted text-sm">
			The role catalog is empty, so no roles can be assigned.
		</p>
	{:else}
		{#each roles as role (role.id)}
			<label class="flex items-start gap-2 text-sm">
				<input
					type="checkbox"
					class="mt-0.5"
					name="roles"
					value={role.name}
					checked={selected.includes(role.name)}
					onchange={() => toggle(role.name)}
				/>
				<span>
					{role.display_name || role.name}
					{#if role.is_system}
						<span class="text-content-faint ml-1 text-xs">(built-in)</span>
					{/if}
					<span class="text-content-muted font-code block text-xs">{role.name}</span>
				</span>
			</label>
		{/each}
	{/if}
</fieldset>
