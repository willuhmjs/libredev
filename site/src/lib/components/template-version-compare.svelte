<script lang="ts">
	import { ApiError } from '$lib/api/client';
	import type { TemplateSource, TemplateVersionRecord } from '$lib/api/templates';
	import Card from '$lib/components/ui/card.svelte';
	import {
		diffTemplateSources,
		type TemplateSourceDiffLineKind,
	} from '$lib/template-version-compare';

	let {
		currentVersion,
		predecessors,
		selectedVersion = undefined,
		onSelect,
		previousSource = undefined,
		currentSource = undefined,
		pending = false,
		error = undefined,
	}: {
		currentVersion: TemplateVersionRecord;
		predecessors: TemplateVersionRecord[];
		selectedVersion?: TemplateVersionRecord;
		onSelect: (versionId: string) => void;
		previousSource?: TemplateSource;
		currentSource?: TemplateSource;
		pending?: boolean;
		error?: unknown;
	} = $props();

	const diff = $derived(
		previousSource && currentSource ? diffTemplateSources(previousSource, currentSource) : []
	);
	const sourcesMatch = $derived(
		previousSource?.version_id === selectedVersion?.id &&
			currentSource?.version_id === currentVersion.id
	);
	const permissionDenied = $derived(
		error instanceof ApiError && (error.status === 401 || error.status === 403)
	);
	const errorMessage = $derived(
		error instanceof Error
			? error.message
			: typeof error === 'string'
				? error
				: 'Could not load retained source for both versions.'
	);

	function changeMarker(kind: TemplateSourceDiffLineKind): string {
		return kind === 'addition' ? '+' : kind === 'deletion' ? '-' : ' ';
	}

	function changeLabel(kind: TemplateSourceDiffLineKind): string {
		return kind === 'addition' ? 'Added' : kind === 'deletion' ? 'Removed' : 'Unchanged';
	}
</script>

<Card class="mt-5 p-5">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div>
			<h2 class="text-content text-sm font-semibold">Source comparison</h2>
			<p class="text-content-muted mt-1 text-sm">
				Compare retained source using the server order: created at, then name, oldest first.
			</p>
		</div>
		{#if predecessors.length > 0}
			<label
				class="text-content-muted flex flex-col gap-1 text-xs"
				for="template-version-predecessor"
			>
				Previous version
				<select
					id="template-version-predecessor"
					class="border-line bg-canvas text-content rounded-md border px-2 py-1.5 text-sm"
					value={selectedVersion?.id ?? ''}
					onchange={(event) => onSelect(event.currentTarget.value)}
				>
					{#each predecessors as candidate (candidate.id)}
						<option value={candidate.id}>
							{candidate.name || candidate.id} — {candidate.created_at}
						</option>
					{/each}
				</select>
			</label>
		{/if}
	</div>

	{#if predecessors.length === 0}
		<p class="text-content-muted mt-4 text-sm" role="status">
			No previous version exists for {currentVersion.name || currentVersion.id}. This is the first
			version in the template’s ordering.
		</p>
	{:else if error}
		<div class="mt-4" role="alert">
			<p
				class="text-sm font-medium {permissionDenied ? 'text-[var(--ld-danger)]' : 'text-content'}"
			>
				{permissionDenied
					? 'Permission required for source comparison'
					: 'Source comparison unavailable'}
			</p>
			<p class="text-content-muted mt-1 text-sm">
				{errorMessage}
				{#if permissionDenied}
					You need permission to manage this template to read retained source.
				{/if}
			</p>
		</div>
	{:else if pending || !sourcesMatch}
		<p class="text-content-muted mt-4 text-sm" role="status">
			Loading previous and current retained source…
		</p>
	{:else if previousSource && currentSource}
		{#if diff.length === 0}
			<p class="text-content-muted mt-4 text-sm">No retained source files.</p>
		{:else}
			<div class="mt-4 space-y-4">
				{#each diff as file, fileIndex (file.path)}
					<section aria-labelledby="template-source-diff-{fileIndex}">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<h3 id="template-source-diff-{fileIndex}" class="font-code text-content text-sm">
								{file.path}
							</h3>
							<span class="text-content-faint text-xs">{file.status}</span>
						</div>
						{#if file.status === 'unchanged'}
							<p class="text-content-muted mt-2 text-sm">No source changes in this file.</p>
						{:else if file.lines.length === 0}
							<p class="text-content-muted mt-2 text-sm">No line changes.</p>
						{:else}
							<div class="mt-2 overflow-x-auto">
								<table class="w-full border-collapse text-left text-xs">
									<caption class="sr-only">
										Previous and current source for {file.path}
									</caption>
									<thead>
										<tr class="text-content-muted border-line border-b">
											<th scope="col" class="px-2 py-1 font-medium">Previous line</th>
											<th scope="col" class="px-2 py-1 font-medium">Current line</th>
											<th scope="col" class="px-2 py-1 font-medium">Change</th>
										</tr>
									</thead>
									<tbody>
										{#each file.lines as line, lineIndex (lineIndex)}
											<tr
												class={line.kind === 'addition'
													? 'bg-[var(--ld-success-subtle)]'
													: line.kind === 'deletion'
														? 'bg-[var(--ld-danger-subtle)]'
														: ''}
											>
												<td class="text-content-faint px-2 py-1 align-top">
													{line.previousLine ?? ''}
												</td>
												<td class="text-content-faint px-2 py-1 align-top">
													{line.currentLine ?? ''}
												</td>
												<td class="font-code text-content min-w-64 px-2 py-1 whitespace-pre-wrap">
													<span aria-hidden="true">{changeMarker(line.kind)}</span>
													<span class="sr-only">{changeLabel(line.kind)}</span>
													<code>{line.content || ' '}</code>
												</td>
											</tr>
										{/each}
									</tbody>
								</table>
							</div>
						{/if}
					</section>
				{/each}
			</div>
		{/if}
	{/if}

	<p class="text-content-faint mt-4 text-xs">
		Likely sensitive assignments and private-key headers are redacted for display only. Source reads
		still require template manage permission.
	</p>
</Card>
