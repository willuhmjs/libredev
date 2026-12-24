<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import Card from '$lib/components/ui/card.svelte';
	import ExternalAuthInstallations from '$lib/components/external-auth-installations.svelte';

	const provider = $derived($page.params.provider ?? '');
</script>

<Card class="p-6">
	<h1 class="text-content text-base font-semibold">
		{provider ? `Git connections — ${provider}` : 'Git connections'}
	</h1>
	<p class="text-content-muted mt-2 text-sm">
		External Git provider linking runs through the API and returns to your settings page with the
		result. Start or manage connections from settings; the stored token is never shown here.
	</p>
	{#if provider}
		<!--
			Standalone installation view: the per-provider status read carries
			app_installable, the install/configure link, and the bounded
			installation list. Signed-out visits land in the error state with
			an honest message — no credentials are requested or rendered.
		-->
		<ExternalAuthInstallations providerId={provider} />
	{:else}
		<p class="text-content-muted mt-3 text-xs">
			No provider was named in this link. Open settings to choose one.
		</p>
	{/if}
	<a
		class="text-action mt-6 inline-block text-sm hover:underline"
		href={resolve('/@me/settings/external-auth')}
	>
		Open Git connections
	</a>
</Card>
