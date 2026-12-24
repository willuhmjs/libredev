<script lang="ts">
	import Card from '$lib/components/ui/card.svelte';
	import { renderSanitizedMarkdown, stripFrontmatter } from '$lib/markdown';

	interface Props {
		readme: string;
		versionName: string;
	}

	let { readme, versionName }: Props = $props();
	const body = $derived(stripFrontmatter(readme));
	const html = $derived(renderSanitizedMarkdown(body));
</script>

<Card class="overflow-hidden" id="readme">
	<header class="border-line border-b px-6 py-4 sm:px-8">
		<h2 class="text-content text-sm font-semibold">README.md</h2>
		<p class="text-content-muted mt-1 text-xs">
			Active version <span class="font-code">{versionName}</span>
		</p>
	</header>
	{#if body.trim()}
		<div class="markdown-body px-6 pt-5 pb-8 text-sm leading-6 sm:px-8">
			<!-- eslint-disable-next-line svelte/no-at-html-tags -- sanitized by renderSanitizedMarkdown -->
			{@html html}
		</div>
	{:else}
		<p class="text-content-muted px-6 py-8 text-sm sm:px-8">
			This version does not include README documentation.
		</p>
	{/if}
</Card>

<style>
	.markdown-body :global(h1),
	.markdown-body :global(h2),
	.markdown-body :global(h3),
	.markdown-body :global(h4),
	.markdown-body :global(h5),
	.markdown-body :global(h6) {
		margin: 1.5rem 0 0.75rem;
		font-weight: 600;
		line-height: 1.25;
	}
	.markdown-body :global(h1) {
		font-size: 1.5rem;
	}
	.markdown-body :global(h2) {
		font-size: 1.25rem;
	}
	.markdown-body :global(h3) {
		font-size: 1.125rem;
	}
	.markdown-body :global(p),
	.markdown-body :global(ul),
	.markdown-body :global(ol),
	.markdown-body :global(blockquote),
	.markdown-body :global(pre),
	.markdown-body :global(table) {
		margin: 0.75rem 0;
	}
	.markdown-body :global(a) {
		color: var(--ld-action);
		text-decoration: underline;
	}
	.markdown-body :global(ul) {
		list-style: disc;
		padding-left: 1.5rem;
	}
	.markdown-body :global(ol) {
		list-style: decimal;
		padding-left: 1.5rem;
	}
	.markdown-body :global(blockquote) {
		border-left: 4px solid var(--ld-border);
		padding-left: 1rem;
		color: var(--ld-text-muted);
	}
	.markdown-body :global(code) {
		border-radius: 0.25rem;
		background: var(--ld-bg);
		padding: 0.125rem 0.25rem;
		font-size: 0.875em;
	}
	.markdown-body :global(pre) {
		overflow-x: auto;
		border-radius: 0.375rem;
		background: var(--ld-bg);
		padding: 1rem;
	}
	.markdown-body :global(pre code) {
		background: transparent;
		padding: 0;
	}
	.markdown-body :global(img) {
		max-width: 100%;
		height: auto;
	}
	.markdown-body :global(hr) {
		margin: 1.5rem 0;
		border-color: var(--ld-border);
	}
	.markdown-body :global(table) {
		width: 100%;
		border-collapse: collapse;
	}
	.markdown-body :global(th),
	.markdown-body :global(td) {
		border: 1px solid var(--ld-border);
		padding: 0.5rem;
		text-align: left;
	}
</style>
