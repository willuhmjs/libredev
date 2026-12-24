<script lang="ts">
	import type { Resource } from '$lib/api/types.gen';
	import ResourceAgent from './resource-agent.svelte';

	let { resources }: { resources: Resource[] } = $props();
</script>

{#if resources.length === 0}
	<p class="text-content-muted mt-3 text-sm">This template version declares no resources.</p>
{:else}
	<ul class="divide-line mt-4 divide-y">
		{#each resources as resource (resource.id)}
			<li class="py-4 first:pt-0 last:pb-0" data-resource-id={resource.id}>
				<div class="flex flex-wrap items-center gap-2">
					<h3 class="text-content text-sm font-semibold">{resource.name}</h3>
					<code class="text-content-muted text-xs">{resource.kind}</code>
					<span class="ld-status--{resource.transition} text-xs">{resource.transition}</span>
					{#if resource.hidden}
						<span class="text-content-faint text-xs">hidden</span>
					{/if}
				</div>
				{#if resource.metadata.length > 0}
					<dl class="mt-3 space-y-1 text-xs">
						{#each resource.metadata as metadata, index (`${metadata.key}-${index}`)}
							<div class="flex flex-wrap justify-between gap-2">
								<dt class="font-code">{metadata.key}</dt>
								<dd class="text-content-muted font-code">
									{metadata.value}
									{#if metadata.sensitive}<span>(sensitive)</span>{/if}
								</dd>
							</div>
						{/each}
					</dl>
				{/if}
				{#if resource.agents.length > 0}
					<div class="mt-3 space-y-3">
						{#each resource.agents as agent (agent.id)}
							<ResourceAgent {agent} />
						{/each}
					</div>
				{:else}
					<p class="text-content-muted mt-3 text-xs">No agents declared for this resource.</p>
				{/if}
			</li>
		{/each}
	</ul>
{/if}
