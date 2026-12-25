<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { get } from 'svelte/store';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import {
		createGroupMutationOptions,
		organizationsQueryOptions,
	} from '$lib/api/queries/directories';
	import {
		resolveActiveOrganizationId,
		selectedOrganizationId,
	} from '$lib/stores/organization.svelte';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { withGroupOrganization } from '$lib/group-admin';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const GROUP_NAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

	const organizations = reactiveQuery(organizationsQueryOptions);
	const organizationItems = $derived(organizations.data ?? []);
	const createPermission = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'create', resource: 'group' })
	);
	const creation = createMutation(() => createGroupMutationOptions());
	const queryClient = useQueryClient();

	let organizationId = $state('');
	let name = $state('');
	let displayName = $state('');
	let avatarUrl = $state('');
	let quotaCredits = $state('');
	let submissionError = $state<string | null>(null);

	// Default to the active organization from the switcher context (deep
	// links included), preferring an organization the user belongs to, while
	// still allowing a deployment owner to choose any other readable
	// organization in the form.
	$effect(() => {
		if (organizationItems.some((organization) => organization.id === organizationId)) return;
		const resolved = resolveActiveOrganizationId({
			urlOrganizationId: $page.url.searchParams.get('organization'),
			storedOrganizationId: get(selectedOrganizationId),
			memberOrganizationIds: $page.data.me?.organization_ids ?? null,
			organizations: organizationItems,
		});
		// A URL/stored slug resolves to the listed organization's id so the
		// select below always matches one of its options.
		organizationId =
			organizationItems.find(
				(organization) => organization.id === resolved || organization.name === resolved
			)?.id ??
			resolved ??
			'';
	});

	const permissionDenied = $derived(createPermission.data?.allowed === false);
	const nameValid = $derived(GROUP_NAME_PATTERN.test(name.trim()));
	const quotaError = $derived.by(() => {
		if (!quotaCredits.trim()) return null;
		const credits = Number(quotaCredits);
		if (!Number.isSafeInteger(credits) || credits < 0) {
			return 'Enter zero or a positive whole number of credits/day.';
		}
		return null;
	});
	const quotaAllowanceCredits = $derived.by(() => {
		if (!quotaCredits.trim() || quotaError) return undefined;
		return Number(quotaCredits);
	});
	const canSubmit = $derived(
		Boolean(organizationId && nameValid && !quotaError && !permissionDenied && !creation.isPending)
	);

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		if (!canSubmit) return;
		submissionError = null;
		try {
			const group = await creation.mutateAsync({
				organizationId,
				request: {
					name: name.trim(),
					...(displayName.trim() ? { display_name: displayName.trim() } : {}),
					...(avatarUrl.trim() ? { avatar_url: avatarUrl.trim() } : {}),
					...(quotaAllowanceCredits !== undefined
						? { quota_allowance_credits: quotaAllowanceCredits }
						: {}),
				},
			});
			await queryClient.invalidateQueries({ queryKey: ['groups', organizationId] });
			// Land on the canonical-name route with the organization that owns
			// the newly created row, even if the form selection differed from the
			// app-wide switcher.
			// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with organization identity appended
			await goto(
				withGroupOrganization(
					resolve('/(app)/groups/[name]', { name: group.name }),
					group.organization_id
				)
			);
		} catch (error) {
			if (error instanceof ApiError) {
				const validation = error.validations?.[0];
				submissionError = validation ? `${validation.field}: ${validation.detail}` : error.message;
			} else {
				submissionError = error instanceof Error ? error.message : 'Could not create the group.';
			}
		}
	}
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Create group</h1>
	<p class="text-content-muted text-sm">Add a user-managed group to an organization.</p>
</div>

<Card class="max-w-2xl p-5">
	<QueryState
		pending={organizations.isPending}
		error={organizations.error}
		hasData={Boolean(organizations.data)}
		empty={organizationItems.length === 0}
		loadingText="Loading organizations…"
		errorTitle="Organizations unavailable"
		emptyTitle="No organization available"
		emptyDescription="Join or create an organization before creating a group."
	>
		{#if permissionDenied}
			<EmptyState
				title="Group creation not permitted"
				description="Your role does not allow creating groups. Ask an organization admin to create the group or update your role."
			/>
		{:else}
			<form class="flex flex-col gap-4" onsubmit={submit} novalidate>
				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Organization</span>
					<select
						class="border-line bg-surface text-content h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
						name="organization"
						bind:value={organizationId}
						required
					>
						{#each organizationItems as organization (organization.id)}
							<option value={organization.id}>
								{organization.display_name || organization.name}
							</option>
						{/each}
					</select>
				</label>

				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Group name</span>
					<Input
						name="name"
						bind:value={name}
						required
						autocomplete="off"
						placeholder="platform-engineering"
						maxlength={64}
					/>
					<span class="text-content-faint text-xs">
						1–64 letters, digits, underscores, or dashes; unique in the organization.
					</span>
				</label>

				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Display name (optional)</span>
					<Input
						name="display-name"
						bind:value={displayName}
						autocomplete="off"
						placeholder="Platform Engineering"
					/>
				</label>

				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Avatar URL (optional)</span>
					<Input
						type="url"
						name="avatar-url"
						bind:value={avatarUrl}
						autocomplete="off"
						placeholder="https://example.com/group.png"
					/>
				</label>

				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Quota allowance in credits/day (optional)</span>
					<Input
						type="number"
						name="quota-credits"
						bind:value={quotaCredits}
						min="0"
						step="1"
						placeholder="0"
					/>
					<span class="text-content-faint text-xs">
						Generic whole credits each member may consume per day across latest running builds.
						Group allowances add together. Leave blank to contribute no allowance, or enter 0 for an
						explicit zero-credit allowance.
					</span>
					{#if quotaError}
						<span class="text-xs text-[var(--ld-danger)]" role="alert">{quotaError}</span>
					{/if}
				</label>

				{#if submissionError}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">{submissionError}</p>
				{/if}

				<div class="flex justify-end gap-2">
					<Button
						type="button"
						variant="outline"
						onclick={() => {
							// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with organization identity appended
							void goto(withGroupOrganization(resolve('/(app)/groups'), organizationId));
						}}
					>
						Cancel
					</Button>
					<Button type="submit" loading={creation.isPending} disabled={!canSubmit}>
						Create group
					</Button>
				</div>
			</form>
		{/if}
	</QueryState>
</Card>
