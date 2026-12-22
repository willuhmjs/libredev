<script lang="ts">
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import {
		markNotificationsReadMutationOptions,
		notificationKeys,
		notificationsInboxQueryOptions,
	} from '$lib/api/queries/notifications';
	import { listInbox, type InboxNotification } from '$lib/api/notifications';
	import type { Page } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { cn } from '$lib/utils';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';

	type InboxFilter = 'all' | 'unread';

	let filter = $state<InboxFilter>('all');
	const firstPage = reactiveQuery(() =>
		notificationsInboxQueryOptions({
			limit: 25,
			unread: filter === 'unread' ? true : undefined,
		})
	);

	// Cursor history lives in component state: the first page rides the query
	// factory, and Load older appends subsequent keyset pages fetched directly.
	let olderPages = $state<Page<InboxNotification>[]>([]);
	let loadingMore = $state(false);
	let moreError = $state<string | null>(null);
	let localRead = $state<Set<string>>(new Set());

	const markRead = createMutation(markNotificationsReadMutationOptions());
	const queryClient = useQueryClient();

	const items = $derived.by(() => {
		const merged = [...($firstPage.data?.items ?? []), ...olderPages.flatMap((p) => p.items)];
		return merged.filter((item) => (filter === 'unread' ? !isRead(item) : true));
	});

	function isRead(item: InboxNotification): boolean {
		return item.read || localRead.has(item.id);
	}

	const unreadVisible = $derived(items.filter((item) => !isRead(item)).length);

	const failure = $derived(errorPresentation($firstPage.error, true));
	const unavailable = $derived(failure.kind === 'unavailable');

	function oldestCursor(): string | null {
		const last = olderPages[olderPages.length - 1];
		if (last) return last.next_cursor;
		return $firstPage.data?.next_cursor ?? null;
	}

	async function loadOlder() {
		const cursor = oldestCursor();
		if (!cursor || loadingMore) return;
		loadingMore = true;
		moreError = null;
		try {
			const page = await listInbox({
				limit: 25,
				after: cursor,
				unread: filter === 'unread' ? true : undefined,
			});
			olderPages = [...olderPages, page];
		} catch (error) {
			moreError = error instanceof Error ? error.message : 'Could not load older notifications.';
		} finally {
			loadingMore = false;
		}
	}

	async function markReadIds(ids: string[]) {
		if (ids.length === 0) return;
		try {
			await $markRead.mutateAsync(ids);
			localRead = new Set([...localRead, ...ids]);
			await queryClient.invalidateQueries({ queryKey: notificationKeys.all });
		} catch {
			moreError = 'Could not mark notifications as read.';
		}
	}
</script>

<div class="mb-6 flex flex-wrap items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Notifications</h1>
		<p class="text-content-muted text-sm">
			Your inbox, newest first. Read state is stored by the server; archived rows are excluded.
		</p>
	</div>
	<div class="flex items-center gap-2">
		<div class="border-line flex rounded-md border" role="group" aria-label="Inbox filter">
			<button
				type="button"
				class="px-3 py-1.5 text-sm {filter === 'all'
					? 'bg-action-subtle text-content font-medium'
					: 'text-content-muted'}"
				aria-pressed={filter === 'all'}
				onclick={() => {
					filter = 'all';
					olderPages = [];
				}}>All</button
			>
			<button
				type="button"
				class="px-3 py-1.5 text-sm {filter === 'unread'
					? 'bg-action-subtle text-content font-medium'
					: 'text-content-muted'}"
				aria-pressed={filter === 'unread'}
				onclick={() => {
					filter = 'unread';
					olderPages = [];
				}}>Unread</button
			>
		</div>
		<Button
			variant="outline"
			disabled={unreadVisible === 0 || $markRead.isPending}
			onclick={() => void markReadIds(items.filter((item) => !isRead(item)).map((item) => item.id))}
		>
			Mark all visible read
		</Button>
	</div>
</div>

<QueryState
	pending={$firstPage.isPending}
	error={$firstPage.error}
	hasData={Boolean($firstPage.data)}
	empty={items.length === 0}
	loadingText="Loading inbox…"
	errorTitle={unavailable ? CONTROL_PLANE_TITLE : 'Inbox unavailable'}
	errorDescription={unavailable ? CONTROL_PLANE_DESCRIPTION : failure.description}
	notFoundTitle={CONTROL_PLANE_TITLE}
	notFoundDescription={CONTROL_PLANE_DESCRIPTION}
	emptyTitle={filter === 'unread' ? 'Nothing unread' : 'No notifications yet'}
	emptyDescription="Notifications arrive here when something happens in your workspaces."
>
	<ul class="divide-line border-line divide-y rounded-md border">
		{#each items as item (item.id)}
			<li class="flex items-start justify-between gap-4 px-4 py-3" class:bg-canvas={isRead(item)}>
				<div class="min-w-0">
					<p
						class="text-sm"
						class:font-medium={!isRead(item)}
						class:text-content={!isRead(item)}
						class:text-content-muted={isRead(item)}
					>
						{item.title}
					</p>
					{#if item.content}
						<p class="text-content-muted mt-0.5 text-sm">{item.content}</p>
					{/if}
					<p class="font-code text-content-faint mt-1 text-xs">
						<time datetime={item.created_at}>{item.created_at}</time>
						· {item.template_name}
					</p>
				</div>
				{#if !isRead(item)}
					<div class="flex shrink-0 items-center gap-2">
						<span
							class={cn('size-1.5 rounded-full bg-[var(--ld-accent-500)]')}
							aria-label="unread"
							title="unread"
						></span>
						<Button
							variant="outline"
							disabled={$markRead.isPending}
							onclick={() => void markReadIds([item.id])}
						>
							Mark read
						</Button>
					</div>
				{/if}
			</li>
		{/each}
	</ul>

	<div class="mt-4 flex items-center gap-3">
		{#if oldestCursor()}
			<Button variant="outline" disabled={loadingMore} onclick={() => void loadOlder()}>
				{loadingMore ? 'Loading…' : 'Load older'}
			</Button>
		{/if}
		{#if moreError}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{moreError}</p>
		{/if}
	</div>
</QueryState>
