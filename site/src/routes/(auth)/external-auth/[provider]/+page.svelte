<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';

	const provider = $derived($page.params.provider ?? '');
</script>

<Card class="p-6">
	<h1 class="text-content text-base font-semibold">
		{provider ? `Connect ${provider}` : 'External authentication'}
	</h1>
	<div class="mt-5">
		{#if provider}
			<EmptyState
				title="External authentication unavailable"
				description="An external-auth query factory is required to validate this callback and link the account. No account has been changed."
			/>
		{:else}
			<EmptyState
				title="Provider missing"
				description="Return to the sign-in page and choose a configured provider."
			/>
		{/if}
	</div>
	<a class="text-action mt-6 inline-block text-sm hover:underline" href={resolve('/login')}
		>Back to sign in</a
	>
</Card>
