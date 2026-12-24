<script lang="ts">
	import { resolve } from '$app/paths';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import {
		listProvisionerJobs,
		TERMINAL_JOB_STATUSES,
		type ProvisionerJobsFilter,
	} from '$lib/api/provisioners';
	import {
		cancelProvisionerJobMutationOptions,
		provisionerJobsQueryOptions,
	} from '$lib/api/queries/provisioners';
	import type { Job, JobStatus } from '$lib/api/types.gen';
	import { jobCancelControl, jobQueueLabel } from '$lib/provisioner-state';
	import { reactiveQuery } from '$lib/query.svelte';
	import { formatRelativeTime } from '$lib/time';
	import { errorPresentation } from '$lib/status';

	// Kind and status ride the delivered `GET /provisioner-jobs` filters; the
	// query key changes with them, so each change refetches from the top.
	let kind = $state('');
	let status = $state('');
	const filter = $derived<ProvisionerJobsFilter>({
		kind: kind || undefined,
		status: status || undefined,
	});
	const firstPage = reactiveQuery(() => provisionerJobsQueryOptions(filter));

	type JobPage = { items: Job[]; next_cursor: string | null };
	let olderPages = $state<JobPage[]>([]);
	let loadingMore = $state(false);

	const items = $derived([
		...(firstPage.data?.items ?? []),
		...olderPages.flatMap((page) => page.items),
	]);
	// The oldest loaded page owns the cursor once it exists; a null cursor
	// there means the keyset is exhausted, not "fall back to page one".
	const oldestCursor = $derived(
		olderPages.length > 0
			? (olderPages.at(-1)?.next_cursor ?? null)
			: (firstPage.data?.next_cursor ?? null)
	);

	async function loadOlder() {
		if (!oldestCursor || loadingMore) return;
		loadingMore = true;
		try {
			const page = await listProvisionerJobs({ ...filter, after: oldestCursor });
			olderPages = [...olderPages, page];
		} catch {
			// The Load more button stays visible; the first page is unaffected.
		} finally {
			loadingMore = false;
		}
	}

	const queryClient = useQueryClient();
	const cancelJob = createMutation(() => ({
		...cancelProvisionerJobMutationOptions(),
		onSuccess: () => {
			void queryClient.invalidateQueries({ queryKey: ['provisioner-jobs'] });
		},
	}));

	// Two-step confirmation: the first click arms the row, the second sends
	// the cancel. Arming resets whenever a cancel resolves or is reset.
	let armedJob = $state<string | null>(null);
	function requestCancel(job: Job) {
		if (armedJob === job.id) {
			armedJob = null;
			cancelJob.mutate(job.id);
		} else {
			armedJob = job.id;
		}
	}

	const cancelFailure = $derived(
		cancelJob.error ? errorPresentation(cancelJob.error).description : null
	);
	const failure = $derived(errorPresentation(firstPage.error, true));

	// Presentation decisions shared with the detail page and its tests.
	const controlFor = (job: Job) =>
		jobCancelControl(job.status, TERMINAL_JOB_STATUSES, armedJob === job.id);

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';

	function statusClass(jobStatus: JobStatus): string {
		switch (jobStatus) {
			case 'succeeded':
				return 'text-[var(--ld-success)]';
			case 'running':
			case 'canceling':
				return 'text-[var(--ld-warning)]';
			case 'failed':
				return 'text-[var(--ld-danger)]';
			default:
				return 'text-content-muted';
		}
	}

	function createdLabel(job: Job): string {
		const formatted = formatRelativeTime(job.created_at);
		return formatted ? formatted.label : job.created_at;
	}
</script>

<div class="mb-6 flex flex-wrap items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Provisioner jobs</h1>
		<p class="text-content-muted text-sm">
			Template imports, dry runs, and workspace builds, newest first.
		</p>
	</div>
	<div class="flex items-center gap-2">
		<form
			class="flex items-center gap-2"
			onsubmit={(event) => {
				event.preventDefault();
				olderPages = [];
			}}
		>
			<select
				class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
				name="kind"
				bind:value={kind}
				onchange={() => {
					olderPages = [];
					armedJob = null;
				}}
			>
				<option value="">All kinds</option>
				<option value="template_version_import">Template import</option>
				<option value="template_version_dry_run">Dry run</option>
				<option value="workspace_build">Workspace build</option>
			</select>
			<select
				class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
				name="status"
				bind:value={status}
				onchange={() => {
					olderPages = [];
					armedJob = null;
				}}
			>
				<option value="">All statuses</option>
				<option value="pending">Pending</option>
				<option value="running">Running</option>
				<option value="succeeded">Succeeded</option>
				<option value="canceling">Canceling</option>
				<option value="canceled">Canceled</option>
				<option value="failed">Failed</option>
			</select>
		</form>
		<Button
			variant="outline"
			loading={firstPage.isFetching}
			onclick={() => void firstPage.refetch()}
		>
			Refresh
		</Button>
	</div>
</div>

{#if cancelFailure}
	<div
		class="mb-4 rounded-md border border-[var(--ld-danger)] p-3 text-sm text-[var(--ld-danger)]"
		role="alert"
		aria-live="polite"
	>
		{cancelFailure}
	</div>
{/if}

<QueryState
	pending={firstPage.isPending}
	error={firstPage.error}
	hasData={Boolean(firstPage.data)}
	empty={items.length === 0}
	loadingText="Loading provisioner jobs…"
	loadingVariant="table"
	loadingRows={6}
	onRetry={() => void firstPage.refetch()}
	errorTitle={failure.title}
	errorDescription={failure.description}
	emptyTitle="No jobs match"
	emptyDescription="No provisioner jobs have been queued with these filters yet."
>
	<Table>
		<thead>
			<tr>
				<th class={thClass}>Kind</th>
				<th class={thClass}>Status</th>
				<th class={thClass}>Queue</th>
				<th class={thClass}>Created</th>
				<th class={thClass}>Workers</th>
				<th class={thClass}><span class="sr-only">Actions</span></th>
			</tr>
		</thead>
		<tbody>
			{#each items as job (job.id)}
				<tr>
					<td class={`${tdClass} font-medium`}>
						<a class="text-action hover:underline" href={resolve(`/provisioners/jobs/${job.id}`)}>
							{job.kind}
						</a>
					</td>
					<td class={`${tdClass} ${statusClass(job.status)}`}>{job.status}</td>
					<td class={`${tdClass} text-content-muted`}>
						{jobQueueLabel(job.status, job.queue_position, job.queue_size)}
					</td>
					<td class={`${tdClass} text-content-muted`}>{createdLabel(job)}</td>
					<td class={`${tdClass} text-content-muted text-xs`}>
						{job.available_worker_ids.length || '—'}
					</td>
					<td class={`${tdClass} text-right`}>
						{#if controlFor(job) === 'none'}
							<span class="text-content-muted text-xs">—</span>
						{:else if controlFor(job) === 'confirm'}
							<div class="flex items-center justify-end gap-2">
								<span class="text-content-muted text-xs">Cancel this job?</span>
								<Button size="sm" loading={cancelJob.isPending} onclick={() => requestCancel(job)}>
									Confirm cancel
								</Button>
								<Button variant="ghost" size="sm" onclick={() => (armedJob = null)}>Keep</Button>
							</div>
						{:else}
							<Button variant="outline" size="sm" onclick={() => requestCancel(job)}>Cancel</Button>
						{/if}
					</td>
				</tr>
			{/each}
		</tbody>
	</Table>
	{#if oldestCursor}
		<div class="mt-4 flex justify-center">
			<Button variant="outline" loading={loadingMore} onclick={() => void loadOlder()}>
				Load more
			</Button>
		</div>
	{/if}
</QueryState>
