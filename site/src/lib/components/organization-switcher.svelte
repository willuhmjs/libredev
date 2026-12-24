<script lang="ts">
	import { fromStore } from 'svelte/store';
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import type { User } from '$lib/api/types.gen';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import { organizationsQueryOptions } from '$lib/api/queries/directories';
	import DropdownMenu from '$lib/components/ui/dropdown-menu.svelte';
	import {
		organizationLabel,
		resolveActiveOrganizationId,
		selectOrganization,
		selectedOrganizationId,
	} from '$lib/stores/organization.svelte';
	import { cn } from '$lib/utils';

	let {
		me,
		class: className,
		onSelected,
	}: {
		me: User | null | undefined;
		class?: string;
		/** Lets the mobile drawer close itself after a pick. */
		onSelected?: () => void;
	} = $props();

	const queryClient = useQueryClient();
	const organizations = createQuery(() => organizationsQueryOptions());
	const createPermission = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'create', resource: 'organization' })
	);
	const selected = fromStore(selectedOrganizationId);

	// Same resolution order as the pages, so the trigger always shows the
	// organization the content below is actually scoped to.
	const activeId = $derived(
		resolveActiveOrganizationId({
			urlOrganizationId: $page.url.searchParams.get('organization'),
			storedOrganizationId: selected.current,
			memberOrganizationIds: me?.organization_ids ?? null,
			organizations: organizations.data,
		})
	);

	const current = $derived(
		organizations.data?.find((org) => org.id === activeId || org.name === activeId)
	);

	const triggerLabel = $derived(
		organizationLabel(current) ||
			(activeId
				? activeId
				: organizations.isPending
					? 'Loading organizations…'
					: organizations.isError
						? 'Organizations unavailable'
						: 'No organization')
	);

	function isActive(org: { id: string; name: string }): boolean {
		return org.id === activeId || org.name === activeId;
	}

	function switchTo(organizationId: string): void {
		selectOrganization(organizationId);
		// Deep-linked pages carry `?organization=`; keep the URL and the
		// persisted selection in lockstep so reloads land on the same org.
		const url = new URL($page.url);
		if (url.searchParams.has('organization')) {
			url.searchParams.set('organization', organizationId);
			// eslint-disable-next-line svelte/no-navigation-without-resolve -- keep the current (already-resolved) route; only the query changes
			void goto(url.toString(), { replaceState: true, keepFocus: true, noScroll: true });
		}
		void queryClient.invalidateQueries({ queryKey: ['organizations'] });
		void queryClient.invalidateQueries({ queryKey: ['groups'] });
		void queryClient.invalidateQueries({ queryKey: ['quotas'] });
		onSelected?.();
	}

	const items = $derived.by(() => {
		const rows = [...(organizations.data ?? [])].sort((a, b) => {
			if (isActive(a)) return -1;
			if (isActive(b)) return 1;
			return organizationLabel(a).localeCompare(organizationLabel(b));
		});
		if (rows.length === 0) {
			return [
				{
					label: organizations.isError
						? 'Organizations unavailable'
						: organizations.isPending
							? 'Loading organizations…'
							: 'No organizations available',
					disabled: true,
				},
			];
		}
		const out: {
			label: string;
			disabled?: boolean;
			onSelect?: () => void;
			separator?: boolean;
		}[] = rows.map((org) => ({
			label: `${organizationLabel(org)}${isActive(org) ? ' · current' : ''}`,
			onSelect: () => switchTo(org.id),
		}));
		if (createPermission.data?.allowed === true) {
			out.push({ label: '', separator: true });
			out.push({
				label: 'Create organization',
				onSelect: () => {
					void goto(resolve('/(app)/organizations/new'));
					onSelected?.();
				},
			});
		}
		return out;
	});
</script>

<DropdownMenu
	label="Switch organization"
	{items}
	align="start"
	triggerClass={cn(
		'border-line bg-surface flex w-full items-center gap-2 rounded-md border px-2.5 py-1.5 text-left text-sm transition-colors hover:bg-canvas',
		className
	)}
>
	{#snippet trigger()}
		<span
			class="border-action text-action flex size-5 shrink-0 items-center justify-center rounded border text-[9px] font-semibold"
			aria-hidden="true"
		>
			{(current?.name ?? triggerLabel).slice(0, 2).toUpperCase()}
		</span>
		<span class="min-w-0 flex-1">
			<span class="text-content-faint block text-[10px] tracking-wide uppercase">Organization</span>
			<span class="text-content block truncate font-medium" aria-live="polite">
				{triggerLabel}
			</span>
		</span>
		<svg
			width="14"
			height="14"
			viewBox="0 0 24 24"
			fill="none"
			stroke="currentColor"
			stroke-width="1.8"
			class="text-content-muted shrink-0"
			aria-hidden="true"
		>
			<path d="M6 9l6 6 6-6" stroke-linecap="round" stroke-linejoin="round" />
		</svg>
	{/snippet}
</DropdownMenu>
