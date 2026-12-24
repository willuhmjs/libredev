<script lang="ts">
	import { QueryClient, QueryClientProvider } from '@tanstack/svelte-query';
	import '$lib/tokens/tokens.css';
	import '$lib/styles/tokens.css';
	import '../app.css';
	import Sonner from '$lib/components/ui/sonner.svelte';
	import AppearanceController from '$lib/components/appearance-controller.svelte';
	import type { Snippet } from 'svelte';

	let { children }: { children: Snippet } = $props();

	const queryClient = new QueryClient({
		defaultOptions: {
			queries: {
				retry: 0,
				staleTime: 30_000,
				refetchOnWindowFocus: false,
			},
		},
	});
</script>

<QueryClientProvider client={queryClient}>
	<AppearanceController />
	{@render children()}
	<Sonner />
</QueryClientProvider>
