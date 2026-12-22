<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import type { Snippet } from 'svelte';
	import { get } from 'svelte/store';
	import { authorizationCheckQueryOptions, logout } from '$lib/api/queries/auth';
	import { edgesQueryOptions, healthQueryOptions } from '$lib/api/queries/meta';
	import { inboxQueryOptions } from '$lib/api/queries/directories';
	import { notificationsUnreadCountQueryOptions } from '$lib/api/queries/notifications';
	import type { AuthorizationCheck, User } from '$lib/api/types.gen';
	import { connectionLabel, connectionState } from '$lib/stores/connection.svelte';
	import { reportRequestFailure, reportRequestSuccess } from '$lib/stores/connection.svelte';
	import { clearSession } from '$lib/stores/session.svelte';
	import DropdownMenu from '$lib/components/ui/dropdown-menu.svelte';
	import Wordmark from '$lib/components/wordmark.svelte';
	import { cn } from '$lib/utils';
	import { NOTIFICATIONS_HREF, parseWorkspaceSegment } from '$lib/urls';

	interface NavItem {
		label: string;
		href: `/${string}`;
		permission?: AuthorizationCheck;
	}

	// Visibility is permission-driven (spec 12 shell contract). While the
	// control plane is unreachable every entry stays visible so the shell
	// remains navigable; a definitive "denied" hides the entry.
	const NAV: NavItem[] = [
		{ label: 'Workspaces', href: '/workspaces' },
		{ label: 'Notifications', href: NOTIFICATIONS_HREF },
		{
			label: 'Templates',
			href: '/templates',
			permission: { action: 'read', resource: 'template' },
		},
		{ label: 'Groups', href: '/groups', permission: { action: 'read', resource: 'group' } },
		{ label: 'Users', href: '/users', permission: { action: 'read', resource: 'user' } },
		{ label: 'Audit', href: '/audit', permission: { action: 'read', resource: 'audit_log' } },
		{
			label: 'Monitoring',
			href: '/monitoring',
			permission: { action: 'read', resource: 'deployment' },
		},
		{
			label: 'Provisioners',
			href: '/provisioners',
			permission: { action: 'read', resource: 'provisioner' },
		},
		{
			label: 'System',
			href: '/system',
			permission: { action: 'read', resource: 'deployment_config' },
		},
	];

	let { children }: { children: Snippet } = $props();

	const queryClient = useQueryClient();

	const me = $derived($page.data.me as User | null | undefined);
	const version = $derived(
		($page.data as { buildInfo?: { version?: string } }).buildInfo?.version ?? null
	);

	const nav = NAV.map((item) => ({
		...item,
		check: item.permission ? createQuery(authorizationCheckQueryOptions(item.permission)) : null,
	}));

	const edges = createQuery(edgesQueryOptions());
	const inbox = createQuery(inboxQueryOptions());
	const unreadCountQuery = createQuery(notificationsUnreadCountQueryOptions());
	const health = createQuery(healthQueryOptions());

	$effect(() => {
		if ($health.isSuccess) reportRequestSuccess();
		else if ($health.isError) reportRequestFailure();
	});

	function can(item: (typeof nav)[number]): boolean {
		if (!item.check) return true;
		const result = get(item.check).data;
		return result ? result.allowed : true;
	}

	function isActive(href: string): boolean {
		const path = $page.url.pathname;
		if (path === href) return true;
		if (href === '/workspaces') {
			// Canonical workspace pages live under /@{owner}.
			return path.startsWith('/@') && !path.startsWith('/@me');
		}
		return path.startsWith(`${href}/`);
	}

	const CRUMB_NAMES: Record<string, string> = {
		settings: 'Settings',
		builds: 'Builds',
		tokens: 'Tokens',
		security: 'Security',
		appearance: 'Appearance',
		templates: 'Templates',
		workspaces: 'Workspaces',
		groups: 'Groups',
		users: 'Users',
		audit: 'Audit log',
		monitoring: 'Monitoring',
		provisioners: 'Provisioners',
		system: 'System',
		apps: 'Apps',
		terminal: 'Terminal',
		versions: 'Versions',
	};

	function crumbLabel(part: string): string {
		if (part === '@me') return 'me';
		if (part.startsWith('@')) return decodeURIComponent(part);
		if (/^\d+$/.test(part)) return `build ${part}`;
		const parsed = parseWorkspaceSegment(part);
		const name = parsed.agent ? `${parsed.name}.${parsed.agent}` : parsed.name;
		return CRUMB_NAMES[name] ?? name.charAt(0).toUpperCase() + name.slice(1);
	}

	function childPath(base: string, part: string): `/${string}` {
		return `/${base.replace(/^\/+/, '')}/${part}`;
	}

	const crumbs = $derived.by(() => {
		const out: { label: string; href: `/${string}` }[] = [{ label: 'Home', href: '/workspaces' }];
		let acc: '' | `/${string}` = '';
		for (const part of $page.url.pathname.split('/').filter(Boolean)) {
			acc = childPath(acc, part);
			out.push({ label: crumbLabel(part), href: acc });
		}
		return out;
	});

	const unreadCount = $derived($unreadCountQuery.data?.count ?? 0);

	const edgeItems = $derived(
		($edges.data ?? []).map((edge) => ({
			label: edge.display_name ?? edge.name,
			href: edge.url,
		}))
	);

	const bellItems = $derived(
		$inbox.data?.length
			? [
					...$inbox.data.slice(0, 6).map((n) => ({
						label: n.read ? n.title : `${n.title} (new)`,
						disabled: true,
					})),
					{ label: '', separator: true },
					{ label: 'Notification settings', href: '/@me/settings/notifications' },
				]
			: [{ label: 'No notifications', disabled: true }]
	);

	const userItems = $derived([
		{ label: 'Account settings', href: '/@me/settings' },
		{ label: 'Tokens', href: '/@me/settings/tokens' },
		{ label: 'Appearance', href: '/@me/settings/appearance' },
		{ label: '', separator: true },
		{ label: 'Sign out', destructive: true, onSelect: () => void signOut() },
	]);

	async function signOut() {
		try {
			await logout();
		} finally {
			clearSession();
			queryClient.clear();
			await goto(resolve('/(auth)/login'));
		}
	}

	const initials = $derived((me?.username ?? '?').slice(0, 2).toUpperCase());
</script>

<div class="flex h-full min-h-full">
	<aside class="border-line bg-canvas hidden w-64 shrink-0 flex-col border-r md:flex">
		<div class="border-line flex h-14 items-center border-b px-5">
			<Wordmark />
		</div>
		<nav class="flex-1 overflow-y-auto p-3" aria-label="Primary">
			<ul class="flex flex-col gap-0.5">
				{#each nav as item (item.href)}
					{#if can(item)}
						<li>
							<a
								href={resolve(item.href)}
								class:aria-pressed={isActive(item.href)}
								class={cn(
									'block rounded-md px-3 py-1.5 text-sm transition-colors',
									isActive(item.href)
										? 'bg-action-subtle text-content font-medium'
										: 'text-content-muted hover:bg-surface hover:text-content'
								)}
							>
								{item.label}
							</a>
						</li>
					{/if}
				{/each}
			</ul>
		</nav>
		<div class="border-line font-code text-content-faint border-t p-3 text-xs">
			{#if version}v{version}{/if}
		</div>
	</aside>

	<div class="flex min-w-0 flex-1 flex-col">
		<header
			class="border-line bg-surface flex h-14 shrink-0 items-center justify-between gap-4 border-b px-6"
		>
			<nav aria-label="Breadcrumbs" class="min-w-0 truncate text-sm">
				{#each crumbs as crumb, i (crumb.href)}
					{#if i > 0}<span class="text-content-faint mx-1.5">/</span>{/if}
					{#if i < crumbs.length - 1}
						<a class="text-content-muted hover:text-content" href={resolve(crumb.href)}
							>{crumb.label}</a
						>
					{:else}
						<span class="text-content font-medium">{crumb.label}</span>
					{/if}
				{/each}
			</nav>

			<div class="flex shrink-0 items-center gap-2">
				<span
					class={cn(
						'border-line inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs',
						$connectionState === 'online' && 'text-[var(--ld-success)]',
						$connectionState === 'offline' && 'text-[var(--ld-danger)]',
						$connectionState === 'unknown' && 'text-content-muted'
					)}
					role="status"
					title="Control-plane connectivity"
				>
					<span class="size-1.5 rounded-full bg-current" aria-hidden="true"></span>
					<span class="hidden sm:inline">{$connectionLabel}</span>
				</span>

				<DropdownMenu
					label="Edges"
					items={edgeItems.length ? edgeItems : [{ label: 'No edges configured', disabled: true }]}
					triggerClass="h-8 rounded-md px-2.5 text-sm text-content-muted hover:bg-canvas hover:text-content"
				>
					{#snippet trigger()}Edges{/snippet}
				</DropdownMenu>

				<DropdownMenu
					label="Notifications"
					items={bellItems}
					triggerClass="relative flex size-8 items-center justify-center rounded-md text-content-muted hover:bg-canvas hover:text-content"
				>
					{#snippet trigger()}
						<svg
							width="16"
							height="16"
							viewBox="0 0 24 24"
							fill="none"
							stroke="currentColor"
							stroke-width="1.8"
							aria-hidden="true"
						>
							<path
								d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"
								stroke-linecap="round"
								stroke-linejoin="round"
							/>
							<path d="M13.7 21a2 2 0 0 1-3.4 0" stroke-linecap="round" />
						</svg>
						{#if unreadCount > 0}
							<span
								class="absolute top-1.5 right-1.5 size-1.5 rounded-full bg-[var(--ld-accent-500)]"
							></span>
						{/if}
					{/snippet}
				</DropdownMenu>

				<DropdownMenu
					label="Account"
					items={userItems}
					triggerClass="flex h-8 items-center gap-2 rounded-md px-1.5 hover:bg-canvas"
				>
					{#snippet trigger()}
						<span
							class="border-action text-action flex size-6 items-center justify-center rounded-full border text-[10px] font-semibold"
							>{initials}</span
						>
					{/snippet}
				</DropdownMenu>
			</div>
		</header>

		<main class="min-w-0 flex-1 overflow-y-auto p-6">
			{@render children()}
		</main>
	</div>
</div>
