<script lang="ts">
	import { createQueries, createMutation, useQueryClient } from '@tanstack/svelte-query';
	import { SvelteMap } from 'svelte/reactivity';
	import {
		dedupeInboxNotifications,
		markAllInboxReadMutationOptions,
		notificationKeys,
		notificationPreferencesQueryOptions,
		notificationsInboxQueryOptions,
		notificationTemplatesQueryOptions,
		setNotificationReadMutationOptions,
		updateNotificationPreferencesMutationOptions,
	} from '$lib/api/queries/notifications';
	import type { InboxNotification } from '$lib/api/notifications';
	import Button from '$lib/components/ui/button.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { cn } from '$lib/utils';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';
	import {
		isWeeklyDigestRow,
		parseWeeklyDigest,
		weeklyDigestPreferencePatch,
		weeklyDigestPreferenceState,
	} from '$lib/weekly-digest';

	type InboxFilter = 'all' | 'unread';

	let filter = $state<InboxFilter>('all');
	const queryClient = useQueryClient();
	const firstPage = reactiveQuery(() =>
		notificationsInboxQueryOptions({
			limit: 25,
			unread: filter === 'unread' ? true : undefined,
		})
	);

	// Keep cursor history in component state, but put every loaded page in the
	// query cache. Live/read-state invalidation then refreshes older pages too.
	let olderCursors = $state<string[]>([]);
	const olderQueries = createQueries(() => ({
		queries: olderCursors.map((after) =>
			notificationsInboxQueryOptions({
				limit: 25,
				after,
				unread: filter === 'unread' ? true : undefined,
			})
		),
	}));
	const loadingMore = $derived(olderQueries.some((query) => query.isPending));
	const moreError = $derived.by(() => {
		for (let index = olderQueries.length - 1; index >= 0; index -= 1) {
			const error = olderQueries[index]?.error;
			if (error) {
				return error instanceof Error ? error.message : 'Could not load older notifications.';
			}
		}
		return null;
	});
	// Optimistic read-state overrides keyed by row id; cleared whenever a
	// mutation invalidates the server truth.
	const overrides = new SvelteMap<string, boolean>();
	let actionError = $state<string | null>(null);
	let actionMessage = $state<string | null>(null);

	const markAll = createMutation(() => markAllInboxReadMutationOptions());
	const setRow = createMutation(() => setNotificationReadMutationOptions());

	const items = $derived.by(() => {
		// New first-page rows can overlap a previously loaded keyset page after
		// invalidation. Keep the newest projection and each row only once.
		const rows = [
			...(firstPage.data?.items ?? []),
			...olderQueries.flatMap((query) => query.data?.items ?? []),
		];
		return dedupeInboxNotifications(rows).filter((item) =>
			filter === 'unread' ? !isRead(item) : true
		);
	});

	function isRead(item: InboxNotification): boolean {
		return overrides.get(item.id) ?? item.read;
	}

	const failure = $derived(errorPresentation(firstPage.error, true));
	const unavailable = $derived(failure.kind === 'unavailable');

	function oldestCursor(): string | null {
		const lastQuery = olderQueries[olderQueries.length - 1];
		if (lastQuery) {
			if (lastQuery.data) return lastQuery.data.next_cursor;
			// While pending or after an error, retain the requested cursor so the
			// existing Load older control stays visible and can retry it.
			return olderCursors[olderCursors.length - 1] ?? null;
		}
		return firstPage.data?.next_cursor ?? null;
	}

	function loadOlder(): void {
		const lastQuery = olderQueries[olderQueries.length - 1];
		if (lastQuery?.isError) {
			void lastQuery.refetch();
			return;
		}
		const cursor = oldestCursor();
		if (!cursor || loadingMore || olderCursors.includes(cursor)) return;
		olderCursors = [...olderCursors, cursor];
	}

	/**
	 * True inbox-wide mark-all: the server transitions every unread row the
	 * caller owns, including pages this view never fetched. The loaded rows
	 * only get an optimistic override until the invalidation refetches them.
	 */
	async function markEverythingRead() {
		actionError = null;
		actionMessage = null;
		try {
			const result = await markAll.mutateAsync();
			overrides.clear();
			for (const item of items) overrides.set(item.id, true);
			actionMessage =
				result.updated > 0
					? `Marked ${result.updated} notification${result.updated === 1 ? '' : 's'} read.`
					: 'Inbox is already fully read.';
			await queryClient.invalidateQueries({ queryKey: notificationKeys.all });
			overrides.clear();
		} catch (error) {
			actionError = error instanceof Error ? error.message : 'Could not mark the inbox as read.';
		}
	}

	/** Per-row transition in both directions (read AND unread). */
	async function toggleRead(item: InboxNotification) {
		actionError = null;
		actionMessage = null;
		const target = !isRead(item);
		try {
			const result = await setRow.mutateAsync({ id: item.id, read: target });
			overrides.set(item.id, result.read);
			await queryClient.invalidateQueries({ queryKey: notificationKeys.all });
			// The refetch now carries the truth; drop the local override.
			overrides.delete(item.id);
		} catch (error) {
			actionError =
				error instanceof Error
					? error.message
					: `Could not mark this notification ${target ? 'read' : 'unread'}.`;
		}
	}

	function rowBusy(id: string): boolean {
		return setRow.isPending && setRow.variables?.id === id;
	}

	function clearFilterState(): void {
		olderCursors = [];
		overrides.clear();
		expanded.clear();
		actionError = null;
		actionMessage = null;
	}

	// ---- Weekly failed-build digest ---------------------------------------
	// The digest is a SEPARATE periodic report kind, not an immediate event:
	// its inbox rows expand into the bounded per-version projection (the
	// server caps the listed failures per version and keeps totals exact),
	// and the section below exposes the digest preference state on the
	// existing generic template/preference routes (no digest-specific route).
	const digestTemplates = reactiveQuery(() => notificationTemplatesQueryOptions());
	const digestPreferences = reactiveQuery(() => notificationPreferencesQueryOptions());
	const digestUpdate = createMutation(() => updateNotificationPreferencesMutationOptions());
	const digestPreference = $derived(
		weeklyDigestPreferenceState(digestTemplates.data ?? [], digestPreferences.data ?? [])
	);
	const expanded = new SvelteMap<string, boolean>();
	let digestError = $state<string | null>(null);

	function detailId(id: string): string {
		return `weekly-digest-${id}`;
	}

	function toggleDetail(id: string): void {
		expanded.set(id, !expanded.get(id));
	}

	async function toggleDigestPreference(): Promise<void> {
		if (digestPreference.status === 'unavailable') return;
		digestError = null;
		try {
			await digestUpdate.mutateAsync({
				user: 'me',
				templateDisabledMap: weeklyDigestPreferencePatch(
					digestPreference.template.id,
					digestPreference.status !== 'enabled'
				),
			});
			await queryClient.invalidateQueries({
				queryKey: notificationKeys.preferences('me'),
			});
		} catch (error) {
			digestError =
				error instanceof Error ? error.message : 'Could not update the digest preference.';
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
					clearFilterState();
				}}
			>
				All
			</button>
			<button
				type="button"
				class="px-3 py-1.5 text-sm {filter === 'unread'
					? 'bg-action-subtle text-content font-medium'
					: 'text-content-muted'}"
				aria-pressed={filter === 'unread'}
				onclick={() => {
					filter = 'unread';
					clearFilterState();
				}}
			>
				Unread
			</button>
		</div>
		<Button
			variant="outline"
			disabled={markAll.isPending}
			onclick={() => void markEverythingRead()}
		>
			{markAll.isPending ? 'Marking all read…' : 'Mark all read'}
		</Button>
	</div>
</div>

{#if actionMessage}
	<p class="mb-4 text-sm text-[var(--ld-success)]" role="status">{actionMessage}</p>
{/if}
{#if actionError}
	<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">{actionError}</p>
{/if}

{#if digestPreference.status !== 'unavailable'}
	<section
		class="border-line mb-6 rounded-md border px-4 py-3"
		aria-labelledby="weekly-digest-pref-heading"
	>
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div>
				<h2 id="weekly-digest-pref-heading" class="text-content text-sm font-semibold">
					Weekly failed-build digest
				</h2>
				<p class="text-content-muted mt-0.5 text-sm">
					{digestPreference.status === 'enabled'
						? 'Enabled — you receive one bounded failed-build report per template you may update, at most weekly.'
						: 'Disabled — the weekly failed-build reports skip your inbox; immediate build failures are unaffected.'}
				</p>
			</div>
			<Button
				variant="outline"
				disabled={digestUpdate.isPending}
				onclick={() => void toggleDigestPreference()}
			>
				{digestUpdate.isPending
					? 'Saving…'
					: digestPreference.status === 'enabled'
						? 'Turn digest off'
						: 'Turn digest on'}
			</Button>
		</div>
		{#if digestError}
			<p class="mt-2 text-sm text-[var(--ld-danger)]" role="alert">{digestError}</p>
		{/if}
	</section>
{/if}

<QueryState
	pending={firstPage.isPending}
	error={firstPage.error}
	hasData={Boolean(firstPage.data)}
	empty={items.length === 0}
	loadingText="Loading inbox…"
	loadingVariant="list"
	loadingRows={5}
	onRetry={() => void firstPage.refetch()}
	errorTitle={unavailable ? CONTROL_PLANE_TITLE : 'Inbox unavailable'}
	errorDescription={unavailable ? CONTROL_PLANE_DESCRIPTION : failure.description}
	notFoundTitle={CONTROL_PLANE_TITLE}
	notFoundDescription={CONTROL_PLANE_DESCRIPTION}
	emptyTitle={filter === 'unread' ? 'Nothing unread' : 'No notifications yet'}
	emptyDescription="Notifications arrive here when something happens in your workspaces."
>
	<ul class="divide-line border-line divide-y rounded-md border">
		{#each items as item (item.id)}
			{@const digest = isWeeklyDigestRow(item.template_name)
				? parseWeeklyDigest(item.content)
				: null}
			{@const open = expanded.get(item.id) ?? false}
			<li class={cn('flex flex-col gap-2 px-4 py-3', isRead(item) && 'bg-canvas')}>
				<div class="flex items-start justify-between gap-4">
					<div class="min-w-0">
						<p
							class={cn(
								'text-sm',
								isRead(item) ? 'text-content-muted' : 'text-content font-medium'
							)}
						>
							{item.title}
							{#if digest}
								<span
									class="border-line text-content-muted ml-2 rounded-full border px-2 py-0.5 text-xs"
								>
									Weekly digest
								</span>
							{/if}
						</p>
						{#if digest}
							{#each digest.summary.slice(0, 1) as line (line)}
								<p class="text-content-muted mt-0.5 text-sm">{line}</p>
							{/each}
						{:else if item.content}
							<p class="text-content-muted mt-0.5 text-sm">{item.content}</p>
						{/if}
						<p class="font-code text-content-faint mt-1 text-xs">
							<time datetime={item.created_at}>{item.created_at}</time>
							· {item.template_name}
						</p>
					</div>
					<div class="flex shrink-0 items-center gap-2">
						{#if !isRead(item)}
							<span
								class={cn('size-1.5 rounded-full bg-[var(--ld-accent-500)]')}
								aria-label="unread"
								title="unread"
							></span>
						{/if}
						{#if digest}
							<Button
								variant="outline"
								aria-expanded={open}
								aria-controls={detailId(item.id)}
								onclick={() => toggleDetail(item.id)}
							>
								{open ? 'Hide digest details' : 'View digest details'}
							</Button>
						{/if}
						{#if rowBusy(item.id)}
							<span class="text-content-muted text-sm" role="status">Saving…</span>
						{:else}
							<Button
								variant="outline"
								disabled={markAll.isPending}
								onclick={() => void toggleRead(item)}
							>
								{isRead(item) ? 'Mark unread' : 'Mark read'}
							</Button>
						{/if}
					</div>
				</div>
				{#if digest && open}
					<div
						id={detailId(item.id)}
						role="region"
						aria-label={`Weekly failed-build digest details: ${item.title}`}
						class="border-line bg-canvas rounded-md border px-4 py-3"
					>
						{#each digest.summary as line (line)}
							<p class="text-content-muted text-sm">{line}</p>
						{/each}
						{#if digest.versions.length > 0}
							<ul class="mt-2 space-y-3">
								{#each digest.versions as version (version.versionName)}
									<li>
										<h3 class="text-content text-sm font-medium">
											Version {version.versionName} — {version.failedBuilds} failed build{version.failedBuilds ===
											1
												? ''
												: 's'}
										</h3>
										<ul class="text-content-muted mt-1 list-disc space-y-0.5 pl-5 text-sm">
											{#each version.entries as entry, index (index)}
												{#if entry.kind === 'failure'}
													<li>
														{entry.workspace} build #{entry.buildNumber} —
														{entry.transition}, reason {entry.reason},
														<time datetime={entry.failedAt}>{entry.failedAt}</time>
													</li>
												{:else}
													<li class="text-content-faint list-none" role="note">
														{entry.omitted} older failure(s) omitted — the digest lists the 10 most recent
														per version; totals above stay exact.
													</li>
												{/if}
											{/each}
										</ul>
									</li>
								{/each}
							</ul>
						{:else}
							<p class="text-content-muted mt-2 text-sm whitespace-pre-line">{item.content}</p>
						{/if}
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
