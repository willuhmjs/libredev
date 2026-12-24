<script lang="ts">
	import { groupScopeCatalog, type ScopeCatalogEntry } from '$lib/api/tokens';

	interface Props {
		/** Canonical catalog entries from the public scope discovery read. */
		entries: ScopeCatalogEntry[];
		/** Currently checked scope names. */
		selected: string[];
		/** Receives the next selection whenever a checkbox toggles. */
		onselected?: (selected: string[]) => void;
		/** Prefix for the input ids so two pickers can share a page. */
		idPrefix: string;
		/** Names the control for assistive technology. */
		legend: string;
		/** Disables every checkbox (catalog loading or failed). */
		disabled?: boolean;
	}

	let { entries, selected, onselected, idPrefix, legend, disabled = false }: Props = $props();

	const groups = $derived(groupScopeCatalog(entries));

	function toggle(name: string): void {
		const next = selected.includes(name)
			? selected.filter((scope) => scope !== name)
			: [...selected, name];
		onselected?.(next);
	}
</script>

<fieldset class="flex flex-col gap-3 border-0 p-0" {disabled}>
	<legend class="text-content-muted mb-1 text-sm">{legend}</legend>
	{#each groups as group (group.label)}
		<fieldset class="flex flex-col gap-1.5 border-0 p-0">
			<legend class="text-content-muted mb-0.5 text-xs font-semibold">{group.label}</legend>
			{#each group.entries as entry (entry.name)}
				<label class="flex items-start gap-2 text-sm" for={`${idPrefix}-${entry.name}`}>
					<input
						class="mt-1"
						type="checkbox"
						id={`${idPrefix}-${entry.name}`}
						name="scopes"
						value={entry.name}
						checked={selected.includes(entry.name)}
						onchange={() => toggle(entry.name)}
						aria-describedby={`${idPrefix}-${entry.name}-description`}
					/>
					<span class="min-w-0">
						<span class="font-code text-content">{entry.name}</span>
						<span
							class="text-content-faint block text-xs"
							id={`${idPrefix}-${entry.name}-description`}
						>
							{entry.description}
						</span>
					</span>
				</label>
			{/each}
		</fieldset>
	{/each}
</fieldset>
