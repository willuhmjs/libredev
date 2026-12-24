<script lang="ts">
	import { resolve } from '$app/paths';
	import { createQuery } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import {
		provisionerKeysQueryOptions,
		provisionersQueryOptions,
	} from '$lib/api/queries/directories';
	import type { ProvisionerStatus } from '$lib/api/types.gen';
	import { daemonKeyAssociation, provisionerKeyHref } from '$lib/provisioner-associations';
	import {
		PROVISIONER_EMPTY_DESCRIPTION,
		PROVISIONER_EMPTY_TITLE,
		PROVISIONER_UNAVAILABLE_DESCRIPTION,
		daemonRetentionNotice,
		provisionerErrorTitle,
		resolveProvisionerInventoryState,
	} from '$lib/provisioner-state';
	import { errorPresentation } from '$lib/status';
	import { formatRelativeTime } from '$lib/time';

	// Daemon inventory polls at 10 s (heartbeat driven, spec 12).
	const provisioners = createQuery(() => provisionersQueryOptions());
	const keys = createQuery(() => provisionerKeysQueryOptions());

	const daemons = $derived(provisioners.data ?? []);
	const keyList = $derived(keys.data ?? []);
	const keyAssociationState = $derived(
		keys.data !== undefined ? 'ready' : keys.isPending ? 'loading' : 'error'
	);
	const state = $derived(
		resolveProvisionerInventoryState({
			pending: provisioners.isPending,
			error: provisioners.error,
			hasData: provisioners.data !== undefined,
			daemonCount: daemons.length,
		})
	);
	const unavailable = $derived(state === 'unavailable');
	const failure = $derived(errorPresentation(provisioners.error, true));

	function refresh(): void {
		void Promise.all([provisioners.refetch(), keys.refetch()]);
	}

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';

	function statusClass(status: ProvisionerStatus | null | undefined): string {
		if (status === 'idle') return 'text-[var(--ld-success)]';
		if (status === 'busy') return 'text-[var(--ld-warning)]';
		return 'text-content-muted';
	}

	// Relative rendering with the raw ISO timestamp as the honest fallback
	// when the server value is missing or unparseable (never a fabricated
	// “just now”).
	function seenLabel(value: string | null | undefined): string {
		const formatted = formatRelativeTime(value);
		return formatted ? formatted.label : (value ?? 'never');
	}
	function seenTitle(value: string | null | undefined): string {
		return value ?? 'no contact recorded';
	}
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Provisioners</h1>
		<p class="text-content-muted text-sm">
			Daemon inventory serving template and workspace builds.
		</p>
	</div>
	<Button variant="outline" loading={provisioners.isFetching || keys.isFetching} onclick={refresh}>
		Refresh
	</Button>
</div>

{#if daemons.length > 0}
	{#if keys.isPending && keys.data === undefined}
		<p class="text-content-muted mb-4 text-sm" role="status">Loading provisioner key names…</p>
	{:else if keys.isError}
		<div
			class="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-md border border-[var(--ld-danger)] p-3"
			role="alert"
		>
			<p class="text-sm text-[var(--ld-danger)]">
				Key names could not be loaded.
				{keys.data === undefined
					? 'Daemon rows will not disclose unreadable key names.'
					: 'Showing the last loaded key names.'}
				{keys.error?.message ?? ''}
			</p>
			<Button size="sm" variant="outline" onclick={() => void keys.refetch()}>Try again</Button>
		</div>
	{/if}
{/if}

<QueryState
	pending={provisioners.isPending}
	error={provisioners.error}
	hasData={provisioners.data !== undefined}
	empty={daemons.length === 0}
	loadingText="Loading provisioner daemons…"
	loadingVariant="table"
	loadingRows={4}
	onRetry={() => void provisioners.refetch()}
	errorTitle={provisionerErrorTitle(provisioners.error)}
	errorDescription={unavailable ? PROVISIONER_UNAVAILABLE_DESCRIPTION : failure.description}
	notFoundTitle="Provisioner inventory not available"
	notFoundDescription={PROVISIONER_UNAVAILABLE_DESCRIPTION}
	emptyTitle={PROVISIONER_EMPTY_TITLE}
	emptyDescription={PROVISIONER_EMPTY_DESCRIPTION}
>
	<Table>
		<thead>
			<tr>
				<th class={thClass}>Name</th>
				<th class={thClass}>Status</th>
				<th class={thClass}>Key</th>
				<th class={thClass}>Last seen</th>
				<th class={thClass}>Registered</th>
				<th class={thClass}>Tags</th>
			</tr>
		</thead>
		<tbody>
			{#each daemons as daemon (daemon.id)}
				{const association = $derived(daemonKeyAssociation(daemon, keyList, keyAssociationState))}
				{const retention = $derived(daemonRetentionNotice(daemon))}
				<tr id={`daemon-${daemon.id}`} data-daemon-id={daemon.id}>
					<td class={`${tdClass} font-medium`}>{daemon.name}</td>
					<td class={`${tdClass} ${statusClass(daemon.status)}`}>
						{daemon.status ?? 'unknown'}
						{#if retention}
							<span
								class="block text-xs {retention.severity === 'danger'
									? 'text-[var(--ld-danger)]'
									: 'text-content-muted'}"
								data-testid="retention-notice"
							>
								{retention.label}
							</span>
						{/if}
					</td>
					<td class={tdClass}>
						{#if association.kind === 'key'}
							<a
								class="text-action hover:underline"
								href={resolve(provisionerKeyHref(association.key.id))}
							>
								{association.key.name}
							</a>
						{:else}
							<span class="text-content-muted">{association.label}</span>
						{/if}
					</td>
					<td class={`${tdClass} text-content-muted`} title={seenTitle(daemon.last_seen_at)}>
						{seenLabel(daemon.last_seen_at)}
					</td>
					<td class={`${tdClass} text-content-muted`} title={seenTitle(daemon.created_at)}>
						{seenLabel(daemon.created_at)}
					</td>
					<td class={`${tdClass} font-code text-content-muted text-xs`}>
						{Object.entries(daemon.tags ?? {})
							.map(([k, v]) => `${k}=${v}`)
							.join(' ') || '—'}
					</td>
				</tr>
			{/each}
		</tbody>
	</Table>
</QueryState>

{#if daemons.length > 0}
	<p class="text-content-muted mt-3 text-xs">
		PSK/session identities have no provisioner key. Key names and associations are limited to rows
		visible to your role. Offline rows are reclaimed by the server after a retention window (seven
		days by default) without contact, once no job still needs them; the daemon name is then free for
		a replacement to register. Job history outlives the row.
	</p>
{/if}

<div class="mt-6">
	<Card class="p-5">
		<h2 class="text-content text-sm font-semibold">Connecting a provisioner daemon</h2>
		<ol class="text-content-muted mt-2 list-decimal space-y-2 pl-5 text-sm">
			<li>
				Start the daemon on a host that has the Terraform/OpenTofu CLI:
				<code class="font-code text-xs">
					libredev provisioner daemon --server-url &lt;control-plane gRPC URL&gt;
				</code>. A PSK-authenticated daemon must declare its organization with
				<code class="font-code text-xs">--organization &lt;NAME|ID&gt;</code>; optionally add
				<code class="font-code text-xs">--name</code> and
				<code class="font-code text-xs">--tags K=V,...</code>.
			</li>
			<li>
				Pass the token over stdin with <code class="font-code text-xs">--token-stdin</code> or via
				<code class="font-code text-xs">LIBREDEV_PROVISIONER_PSK</code> /
				<code class="font-code text-xs">LIBREDEV_PROVISIONER_PSK_FILE</code> — never on the command
				line. Accepted credentials: a server-issued provisioner key (<code
					class="font-code text-xs"
				>
					ldv_pr_…
				</code>), a user session token (<code class="font-code text-xs">ldv_at_…</code>), or the
				deployment PSK in that same token form.
			</li>
			<li>
				If the daemon stays missing here, check its liveness endpoint (default
				<code class="font-code text-xs">127.0.0.1:9122</code>) and its stderr for the control
				plane's handshake rejection reason.
			</li>
		</ol>
	</Card>
</div>

<div class="mt-5">
	<Card class="p-5">
		<h2 class="text-content text-sm font-semibold">Provisioner keys</h2>
		<p class="text-content-muted mt-2 text-sm">
			Manage organization-scoped daemon credentials, inspect their visible daemon associations, and
			review revocation impact before rotating a credential.
		</p>
		<a
			class="text-action mt-3 inline-block text-sm hover:underline"
			href={resolve('/provisioners/keys')}
		>
			Manage provisioner keys
		</a>
	</Card>
</div>
