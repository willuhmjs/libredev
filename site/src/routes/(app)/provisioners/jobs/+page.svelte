<script lang="ts">
	import { resolve } from '$app/paths';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Provisioner jobs</h1>
	<p class="text-content-muted text-sm">Template imports, dry runs, and workspace builds</p>
</div>

<Card class="p-5">
	<EmptyState
		title="Job inventory unavailable"
		description="A provisioner-job query factory is required. Job execution uses the provisioner stream; no REST jobs polling has been added."
	>
		<a class="text-action text-sm hover:underline" href={resolve('/provisioners')}
			>View provisioners</a
		>
	</EmptyState>
</Card>
