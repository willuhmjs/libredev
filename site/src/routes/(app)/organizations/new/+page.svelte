<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import { createOrganizationMutationOptions } from '$lib/api/queries/organizations';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { selectOrganization } from '$lib/stores/organization.svelte';
	import { toast } from '$lib/toast';

	const queryClient = useQueryClient();

	// The create check gates the form; the server stays the RBAC authority.
	const canCreate = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'create', resource: 'organization' })
	);
	const creation = createMutation(() => createOrganizationMutationOptions());

	let name = $state('');
	let displayName = $state('');
	let description = $state('');
	let icon = $state('');
	let submissionError = $state<string | null>(null);

	// Mirrors the server rule in orgs_handlers.rs::validate_org_name.
	const ORG_NAME_PATTERN = /^[a-z0-9_-]{1,64}$/;
	const nameError = $derived(
		name.trim() && !ORG_NAME_PATTERN.test(name.trim())
			? 'Name must be 1–64 lowercase letters, digits, "-" or "_".'
			: null
	);
	const canSubmit = $derived(
		Boolean(name.trim()) && !nameError && canCreate.data?.allowed !== false && !creation.isPending
	);

	async function submit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!canSubmit) return;
		submissionError = null;
		try {
			const organization = await creation.mutateAsync({
				name: name.trim(),
				...(displayName.trim() ? { display_name: displayName.trim() } : {}),
				...(description.trim() ? { description: description.trim() } : {}),
				...(icon.trim() ? { icon: icon.trim() } : {}),
			});
			// The switcher follows the new organization immediately, matching
			// the server attaching the creator as its first member.
			selectOrganization(organization.id);
			await queryClient.invalidateQueries({ queryKey: ['organizations'] });
			toast.success(`${organization.display_name || organization.name} created`);
			await goto(resolve('/(app)/organizations'));
		} catch (error) {
			if (error instanceof ApiError) {
				const validation = error.validations?.[0];
				submissionError = validation ? `${validation.field}: ${validation.detail}` : error.message;
			} else {
				submissionError =
					error instanceof Error ? error.message : 'Could not create the organization.';
			}
		}
	}

	const fieldClass = 'flex flex-col gap-1.5 text-sm';
	const labelClass = 'text-content-muted block';
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Create organization</h1>
	<p class="text-content-muted text-sm">
		Organizations isolate groups, quotas, and members. You join the new organization automatically.
	</p>
</div>

<Card class="max-w-2xl p-5">
	{#if canCreate.data?.allowed === false}
		<EmptyState
			title="Organization creation not permitted"
			description="Your role does not allow creating organizations. Ask a deployment owner to create one or invite you to an existing organization."
		/>
	{:else}
		<form class="flex flex-col gap-4" onsubmit={submit} novalidate>
			<label class={fieldClass}>
				<span class={labelClass}>Slug</span>
				<Input
					name="name"
					bind:value={name}
					required
					autocomplete="off"
					maxlength={64}
					placeholder="platform-team"
				/>
				<span class="text-content-faint text-xs">
					1–64 lowercase letters, digits, underscores, or dashes; unique across the deployment.
				</span>
				{#if nameError}
					<span class="text-xs text-[var(--ld-danger)]" role="alert">{nameError}</span>
				{/if}
			</label>

			<label class={fieldClass}>
				<span class={labelClass}>Display name (optional)</span>
				<Input
					name="display-name"
					bind:value={displayName}
					autocomplete="off"
					placeholder="Platform Team"
				/>
			</label>

			<label class={fieldClass}>
				<span class={labelClass}>Description (optional)</span>
				<textarea
					name="description"
					class="border-line bg-surface text-content w-full rounded-md border px-3 py-2 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
					rows={3}
					bind:value={description}></textarea>
			</label>

			<label class={fieldClass}>
				<span class={labelClass}>Icon URL (optional)</span>
				<Input
					type="url"
					name="icon"
					bind:value={icon}
					autocomplete="off"
					placeholder="https://example.com/team.png"
				/>
			</label>

			{#if submissionError}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{submissionError}</p>
			{/if}

			<div class="flex justify-end gap-2">
				<Button
					type="button"
					variant="outline"
					onclick={() => void goto(resolve('/(app)/organizations'))}
				>
					Cancel
				</Button>
				<Button type="submit" loading={creation.isPending} disabled={!canSubmit}>
					Create organization
				</Button>
			</div>
		</form>
	{/if}
</Card>
