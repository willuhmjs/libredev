<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { ApiError } from '$lib/api/client';
	import {
		activateTemplateVersion,
		createTemplate,
		createTemplateVersion,
		getTemplateVersion,
		uploadTemplateArchive,
	} from '$lib/api/templates';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { buildTar, normalizeArchivePaths } from '$lib/templates-archive';

	const NAME_PATTERN = /^[a-z0-9]$|^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$/;

	let name = $state('');
	let displayName = $state('');
	let description = $state('');
	let files = $state<File[]>([]);
	let stage = $state<'idle' | 'working'>('idle');
	let status = $state('');
	let failure = $state<string | null>(null);

	const selectedNames = $derived(normalizeArchivePaths(files));
	const canPublish = $derived(
		NAME_PATTERN.test(name.trim()) && files.length > 0 && stage === 'idle'
	);

	function describeError(error: unknown): string {
		if (error instanceof ApiError) {
			const field = error.validations?.[0];
			return field ? `${field.field}: ${field.detail}` : (error.detail ?? error.message);
		}
		return error instanceof Error ? error.message : 'Publishing failed';
	}

	function sleep(ms: number): Promise<void> {
		return new Promise((resolve) => setTimeout(resolve, ms));
	}

	async function publish(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!canPublish) return;
		stage = 'working';
		failure = null;
		try {
			const entries = await Promise.all(
				files.map(async (file, index) => ({
					path: selectedNames[index],
					data: new Uint8Array(await file.arrayBuffer()),
				}))
			);
			status = 'Building the template archive…';
			const archive = buildTar(entries);
			status = 'Uploading the archive…';
			const upload = await uploadTemplateArchive(archive);
			status = 'Creating the template…';
			const trimmed = name.trim();
			const template = await createTemplate({
				name: trimmed,
				...(displayName.trim() ? { display_name: displayName.trim() } : {}),
				...(description.trim() ? { description: description.trim() } : {}),
			});
			status = 'Publishing the first version…';
			const version = await createTemplateVersion(template.id, {
				file_id: upload.id,
				message: 'Published from the web UI',
			});
			status = 'Waiting for the import job…';
			const deadline = Date.now() + 300_000;
			let jobStatus = version.job_status;
			let settled = version;
			while (jobStatus !== 'succeeded' && jobStatus !== 'failed' && jobStatus !== 'canceled') {
				if (Date.now() > deadline) throw new Error('The import job did not settle in time');
				await sleep(2000);
				settled = await getTemplateVersion(version.id);
				jobStatus = settled.job_status;
			}
			if (jobStatus !== 'succeeded') {
				throw new Error(`The version import ${jobStatus}; fix the template and publish again`);
			}
			status = 'Activating the version…';
			await activateTemplateVersion(template.id, version.id);
			await goto(resolve('/(app)/templates/[name]', { name: trimmed }));
		} catch (error) {
			failure = describeError(error);
			stage = 'idle';
			status = '';
		}
	}
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">New template</h1>
	<p class="text-content-muted text-sm">
		Upload the template directory; publishing runs the import and activates the first version.
	</p>
</div>

<Card class="max-w-2xl p-5">
	<form class="flex flex-col gap-5" onsubmit={publish}>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Template name</span>
			<Input name="name" bind:value={name} required autocomplete="off" placeholder="my-template" />
			<span class="text-content-faint text-xs">
				Lowercase letters, digits, dashes, and underscores; must start and end alphanumeric.
			</span>
		</label>

		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Display name</span>
			<Input name="display_name" bind:value={displayName} autocomplete="off" />
		</label>

		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Description</span>
			<Input name="description" bind:value={description} autocomplete="off" />
		</label>

		<label class="flex flex-col gap-1.5 text-sm" for="template-file-upload">
			<span class="text-content-muted">Template files</span>
			<input
				id="template-file-upload"
				data-testid="file-upload"
				type="file"
				multiple
				required
				class="border-line bg-surface file:bg-action-subtle file:text-content block w-full rounded-md border px-3 py-2 text-sm file:mr-3 file:rounded-md file:border-0 file:px-3 file:py-1.5 focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
				onchange={(event) => {
					files = Array.from(event.currentTarget.files ?? []);
				}}
			/>
			<span class="text-content-faint text-xs">
				Include the root libredev.yaml manifest. Links and special files are rejected.
			</span>
		</label>

		{#if files.length > 0}
			<div>
				<h2 class="text-content text-sm font-medium">Selected files</h2>
				<ul class="text-content-muted mt-2 space-y-1 text-sm">
					{#each selectedNames as entry, index (index)}
						<li class="font-code text-xs">{entry}</li>
					{/each}
				</ul>
			</div>
		{/if}

		{#if failure}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{failure}</p>
		{:else if status}
			<p class="text-content-muted text-sm" role="status">{status}</p>
		{/if}

		<div class="border-line flex items-center gap-3 border-t pt-5">
			<Button type="submit" disabled={!canPublish}>
				{stage === 'working' ? 'Publishing…' : 'Publish template'}
			</Button>
			{#if stage !== 'working'}
				<a class="text-action text-sm hover:underline" href={resolve('/(app)/templates')}>Cancel</a>
			{/if}
		</div>
	</form>
</Card>
