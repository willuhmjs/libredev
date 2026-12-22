<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import EmptyState from '$lib/components/empty-state.svelte';

	const name = $derived($page.params.name ?? '');
</script>

<h2 class="text-content text-base font-semibold">Variables</h2>
<p class="text-content-muted mt-1 text-sm">Classic template variables for {name}.</p>

<div class="mt-5">
	<EmptyState
		title="Classic variables are not supported"
		description="Template variables are not persisted. Parameter schemas belong to each template version; no variable editor is shown."
	>
		<a
			class="text-action text-sm hover:underline"
			href={resolve('/(app)/templates/[name]/versions', { name })}>View template versions</a
		>
	</EmptyState>
</div>
