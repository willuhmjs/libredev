<script lang="ts">
	/**
	 * Accessible provisioner-tag editor for the template import and dry-run
	 * forms. It mirrors the server's optional-field wire contract exactly:
	 *
	 * - **Inherit** (default) reports `undefined` — the caller omits
	 *   `provisioner_tags` entirely and the server copies the active
	 *   version's import tags (organization default when there is none).
	 * - **Custom** reports the exact map — including `{}` when no rows are
	 *   filled, the wire spelling of "route to untagged organization
	 *   daemons even though the inherited tags were richer".
	 *
	 * The reserved `scope`/`owner` pair is owned by the server: `scope`
	 * accepts only `organization`/`user` and any non-empty submitted
	 * `owner` that is not the submitter is refused before the job exists.
	 * This editor surfaces those rules as problems (second `onchange`
	 * argument) so forms can block submission instead of silently falling
	 * back to inheritance, but it never rewrites values — the server is
	 * the single authority on the pinned pair.
	 */

	interface Props {
		/** Which wire state the editor currently describes. */
		mode?: 'inherit' | 'custom';
		/** Disable every control (form is submitting). */
		disabled?: boolean;
		/** Request in flight: exposes `aria-busy` and a status line. */
		busy?: boolean;
		/** Server-side field validation to surface (e.g. `provisioner_tags.*`). */
		error?: string | null;
		/** Human description of what inheritance would copy, when known. */
		inheritedSummary?: string;
		/** Exact wire value plus blocking problems; called on every change. */
		onchange?: (tags: Record<string, string> | undefined, problems: string[]) => void;
	}

	let {
		mode = $bindable('inherit'),
		disabled = false,
		busy = false,
		error = null,
		inheritedSummary = '',
		onchange,
	}: Props = $props();

	let rows = $state<{ key: string; value: string }[]>([]);

	const filledRows = $derived(rows.filter((row) => row.key.trim() !== ''));
	const wireTags = $derived(
		mode === 'inherit'
			? undefined
			: Object.fromEntries(filledRows.map((row) => [row.key.trim(), row.value.trim()]))
	);
	const problems = $derived.by(() => {
		const found: string[] = [];
		const keys = filledRows.map((row) => row.key.trim());
		const duplicate = keys.find((key, index) => keys.indexOf(key) !== index);
		if (duplicate) found.push(`Duplicate tag key "${duplicate}".`);
		const scope = wireTags?.['scope'];
		if (scope !== undefined && scope !== 'organization' && scope !== 'user') {
			found.push('The reserved "scope" tag must be "organization" or "user".');
		}
		if (wireTags?.['owner']) {
			found.push(
				'The reserved "owner" tag is pinned to the signed-in user; the server refuses a foreign owner.'
			);
		}
		return found;
	});

	$effect(() => {
		onchange?.(wireTags, problems);
	});

	function addRow(): void {
		rows = [...rows, { key: '', value: '' }];
	}

	function removeRow(index: number): void {
		rows = rows.filter((_, position) => position !== index);
	}
</script>

<fieldset
	class="flex flex-col gap-2"
	aria-busy={busy || undefined}
	data-testid="provisioner-tags-editor"
	{disabled}
>
	<legend class="text-content text-sm font-medium">Provisioner tags</legend>

	<div class="flex flex-col gap-1.5">
		<label class="text-content-muted flex items-center gap-2 text-sm">
			<input type="radio" name="provisioner-tags-mode" value="inherit" bind:group={mode} />
			Inherit from the template
		</label>
		<label class="text-content-muted flex items-center gap-2 text-sm">
			<input type="radio" name="provisioner-tags-mode" value="custom" bind:group={mode} />
			Set tags for this job
		</label>
	</div>

	{#if mode === 'inherit'}
		<p class="text-content-faint text-xs" role="status">
			{inheritedSummary ||
				'The request omits the tag field: the server inherits the template’s active-version import tags, or the organization default when there is no active version.'}
		</p>
	{:else}
		{#if filledRows.length === 0}
			<p class="text-content-faint text-xs" role="status" data-testid="provisioner-tags-empty">
				No tags yet — this job explicitly targets untagged organization daemons instead of
				inheriting.
			</p>
		{:else}
			<ul class="flex flex-col gap-2">
				{#each rows as row, index (index)}
					<li class="flex items-center gap-2">
						<input
							class="border-line bg-surface text-content placeholder:text-content-faint h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50"
							type="text"
							aria-label={`Tag ${index + 1} key`}
							placeholder="region"
							autocomplete="off"
							spellcheck="false"
							bind:value={row.key}
						/>
						<span class="text-content-faint text-sm" aria-hidden="true">=</span>
						<input
							class="border-line bg-surface text-content placeholder:text-content-faint h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50"
							type="text"
							aria-label={`Tag ${index + 1} value`}
							placeholder="eu"
							autocomplete="off"
							spellcheck="false"
							bind:value={row.value}
						/>
						<button
							type="button"
							class="text-content-muted hover:text-content text-sm underline-offset-2 hover:underline"
							onclick={() => removeRow(index)}
						>
							Remove<span class="sr-only"> tag {index + 1}</span>
						</button>
					</li>
				{/each}
			</ul>
		{/if}
		<div class="flex items-center justify-between gap-3">
			<button
				type="button"
				class="text-action text-sm underline-offset-2 hover:underline"
				onclick={addRow}
			>
				Add tag
			</button>
			<span class="text-content-faint text-xs">
				Reserved tags scope/owner are pinned server-side.
			</span>
		</div>
	{/if}

	{#each problems as problem (problem)}
		<p class="text-sm text-[var(--ld-danger)]" role="alert">{problem}</p>
	{/each}
	{#if error}
		<p
			class="text-sm text-[var(--ld-danger)]"
			role="alert"
			data-testid="provisioner-tags-server-error"
		>
			{error}
		</p>
	{/if}
	{#if busy}
		<p class="text-content-muted text-sm" role="status">Submitting tags…</p>
	{/if}
</fieldset>
