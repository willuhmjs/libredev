<script lang="ts">
	import { resolve } from '$app/paths';
	import Button from '$lib/components/ui/button.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
</script>

<EmptyState
	title="Page not found"
	description="That route does not exist in the libredev console. Check the URL or head back to your workspaces."
>
	<a href={resolve('/(app)/workspaces')}><Button>Back to workspaces</Button></a>
</EmptyState>
