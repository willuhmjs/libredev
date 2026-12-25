<script module lang="ts">
	import type { User } from '$lib/api/types.gen';

	export type UserPage = { items: User[]; next_cursor: string | null };
	export type OlderUserPageResult =
		| { status: 'terminal' }
		| { status: 'page'; page: UserPage }
		| { status: 'repeated-cursor' };

	export const REPEATED_USER_CURSOR_ERROR =
		'The server repeated a pagination cursor while loading users. Loading more has stopped because the directory may be incomplete; reload or change the filters to try again.';

	/** The oldest loaded page owns the cursor; null is terminal, not a fallback. */
	export function oldestUserCursor(
		firstPage: UserPage | undefined,
		olderPages: UserPage[]
	): string | null {
		return olderPages.length > 0
			? (olderPages.at(-1)?.next_cursor ?? null)
			: (firstPage?.next_cursor ?? null);
	}

	function hasUserCursor(
		firstPage: UserPage | undefined,
		olderPages: UserPage[],
		cursor: string
	): boolean {
		return (
			firstPage?.next_cursor === cursor || olderPages.some((page) => page.next_cursor === cursor)
		);
	}

	/** Fetch one older page, refusing to append a page that repeats a cursor. */
	export async function loadOlderUserPage(
		firstPage: UserPage | undefined,
		olderPages: UserPage[],
		fetchPage: (after: string) => Promise<UserPage>
	): Promise<OlderUserPageResult> {
		const after = oldestUserCursor(firstPage, olderPages);
		if (after === null) return { status: 'terminal' };

		const page = await fetchPage(after);
		if (
			page.next_cursor !== null &&
			(page.next_cursor === after || hasUserCursor(firstPage, olderPages, page.next_cursor))
		) {
			return { status: 'repeated-cursor' };
		}
		return { status: 'page', page };
	}
</script>

<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { createQuery } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import { listUsers } from '$lib/api/users';
	import { usersPageQueryOptions } from '$lib/api/queries/users';
	import { reactiveQuery } from '$lib/query.svelte';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';
	import { accountLabel } from '$lib/user-admin';

	// Search and status ride the delivered `GET /users` filters; the query key
	// changes so each keystroke (debounced by the input's onchange) refetches.
	let search = $state('');
	let status = $state('');
	const firstPage = reactiveQuery(() =>
		usersPageQueryOptions({
			q: search.trim() || undefined,
			status: status || undefined,
		})
	);

	// `POST /users` is mounted; the button only reflects whether the signed-in
	// role may create users. The server stays the RBAC authority (a stale
	// allowance still gets a clean 403 on the form).
	const createPermission = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'create', resource: 'user' })
	);
	const createDisabled = $derived(createPermission.data?.allowed === false);

	let olderPages = $state<UserPage[]>([]);
	let loadingMore = $state(false);
	let paginationError = $state<string | null>(null);

	const items = $derived([
		...(firstPage.data?.items ?? []),
		...olderPages.flatMap((page) => page.items),
	]);
	const oldestCursor = $derived(oldestUserCursor(firstPage.data, olderPages));

	function resetPagination() {
		olderPages = [];
		paginationError = null;
	}

	async function loadOlder() {
		if (!oldestCursor || loadingMore || paginationError) return;
		loadingMore = true;
		try {
			const result = await loadOlderUserPage(firstPage.data, olderPages, (after) =>
				listUsers({
					limit: 50,
					after,
					q: search.trim() || undefined,
					status: status || undefined,
				})
			);
			if (result.status === 'terminal') return;
			if (result.status === 'repeated-cursor') {
				paginationError = REPEATED_USER_CURSOR_ERROR;
				return;
			}
			olderPages = [...olderPages, result.page];
		} catch {
			// The Load more button stays visible; the first page is unaffected.
		} finally {
			loadingMore = false;
		}
	}

	const failure = $derived(errorPresentation(firstPage.error, true));
	const unavailable = $derived(failure.kind === 'unavailable');

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex flex-wrap items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Users</h1>
		<p class="text-content-muted text-sm">Everyone with access to this instance.</p>
	</div>
	<div class="flex items-center gap-2">
		<form
			class="flex items-center gap-2"
			onsubmit={(event) => {
				event.preventDefault();
			}}
		>
			<Input
				name="q"
				bind:value={search}
				autocomplete="off"
				placeholder="Search name, username, email"
				onchange={resetPagination}
			/>
			<select
				class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
				name="status"
				bind:value={status}
				onchange={resetPagination}
			>
				<option value="">All statuses</option>
				<option value="active">Active</option>
				<option value="dormant">Dormant</option>
				<option value="suspended">Suspended</option>
			</select>
		</form>
		<Button
			variant="outline"
			disabled={createDisabled}
			title={createDisabled ? 'Your role does not allow creating users.' : undefined}
			onclick={() => void goto(resolve('/(app)/users/new?service_account=true'))}
		>
			Service account
		</Button>
		<Button
			variant="secondary"
			disabled={createDisabled}
			title={createDisabled ? 'Your role does not allow creating users.' : undefined}
			onclick={() => void goto(resolve('/(app)/users/new'))}
		>
			Invite user
		</Button>
	</div>
</div>

{#if paginationError}
	<div
		class="mb-4 rounded-md border border-[var(--ld-danger)] p-3 text-sm text-[var(--ld-danger)]"
		role="alert"
	>
		{paginationError}
	</div>
{/if}

<QueryState
	pending={firstPage.isPending}
	error={firstPage.error}
	hasData={Boolean(firstPage.data)}
	empty={items.length === 0}
	loadingText="Loading users…"
	loadingVariant="table"
	loadingRows={6}
	onRetry={() => void firstPage.refetch()}
	errorTitle={unavailable ? CONTROL_PLANE_TITLE : 'Users unavailable'}
	errorDescription={unavailable ? CONTROL_PLANE_DESCRIPTION : failure.description}
	notFoundTitle={CONTROL_PLANE_TITLE}
	notFoundDescription={CONTROL_PLANE_DESCRIPTION}
	emptyTitle={search || status ? 'No matching users' : 'No users found'}
	emptyDescription={search || status
		? 'No user matches the current search and status filter.'
		: 'Users appear here after bootstrap or identity sync.'}
>
	<Table>
		<thead>
			<tr>
				<th class={thClass}>User</th>
				<th class={thClass}>Email</th>
				<th class={thClass}>Status</th>
				<th class={thClass}>Roles</th>
			</tr>
		</thead>
		<tbody>
			{#each items as user (user.id)}
				<tr>
					<td class={`${tdClass} font-medium`}>
						<a
							class="text-action hover:underline"
							href={resolve('/(app)/users/[user]', { user: user.username })}
						>
							@{user.username}
						</a>
						<span class="text-content-faint ml-2 text-xs">{accountLabel(user)}</span>
					</td>
					<td class={`${tdClass} text-content-muted`}>{user.email}</td>
					<td class={tdClass}>
						<span
							class={user.status === 'suspended'
								? 'text-[var(--ld-danger)]'
								: 'text-[var(--ld-success)]'}
						>
							{user.status}
						</span>
					</td>
					<td class={`${tdClass} font-code text-xs`}>
						{user.roles.map((role) => role.display_name || role.name).join(', ') || 'None'}
					</td>
				</tr>
			{/each}
		</tbody>
	</Table>

	<div class="mt-4">
		{#if oldestCursor && !paginationError}
			<Button variant="outline" disabled={loadingMore} onclick={() => void loadOlder()}>
				{loadingMore ? 'Loading…' : 'Load more'}
			</Button>
		{/if}
	</div>
</QueryState>
