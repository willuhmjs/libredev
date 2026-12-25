<script lang="ts">
	import { onMount } from 'svelte';
	import {
		artifactFor,
		detectPlatform,
		downloadUrl,
		unixInstallCommands,
		windowsInstallCommand,
		type InstallArch,
		type InstallMetadata,
		type InstallOS,
	} from './install';

	let { data }: { data: { metadata: InstallMetadata | null } } = $props();
	let os = $state<InstallOS>('linux');
	let arch = $state<InstallArch>('x86_64');

	onMount(() => {
		const detected = detectPlatform(navigator.userAgent, navigator.platform);
		if (detected) {
			os = detected.os;
			arch = detected.arch;
		}
	});

	const metadata = $derived(data.metadata ?? null);
	const selectedArtifact = $derived(metadata ? artifactFor(metadata, os, arch) : undefined);
	const unixCommands = $derived(metadata ? unixInstallCommands(metadata, selectedArtifact) : []);
	const windowsCommand = $derived(metadata ? windowsInstallCommand(metadata, selectedArtifact) : null);
	const artifactUrl = $derived(
		metadata && selectedArtifact ? downloadUrl(metadata, selectedArtifact) : null
	);
</script>

<svelte:head>
	<title>Install LibreDev CLI · LibreDev</title>
	<meta name="robots" content="noindex,nofollow,noarchive" />
</svelte:head>

<div class="mx-auto flex max-w-3xl flex-col gap-6 p-6">
	<header>
		<h1 class="text-content text-2xl font-semibold">Install the LibreDev CLI</h1>
		<p class="text-content-muted mt-2 text-sm">
			Install the CLI built for this deployment. Downloads come from this deployment only, and
			every artifact is checked before it can be installed.
		</p>
	</header>

	{#if metadata}
		<dl class="border-line bg-surface grid gap-3 rounded-lg border p-4 text-sm sm:grid-cols-2">
			<div>
				<dt class="text-content-muted">Deployment version</dt>
				<dd class="font-code mt-1 break-all">{metadata.version}</dd>
			</div>
			<div>
				<dt class="text-content-muted">Release commit</dt>
				<dd class="font-code mt-1 break-all">{metadata.commit ?? 'not stamped'}</dd>
			</div>
			<div class="sm:col-span-2">
				<dt class="text-content-muted">Canonical origin</dt>
				<dd class="font-code mt-1 break-all">{metadata.origin ?? 'unavailable'}</dd>
			</div>
		</dl>
	{/if}

	<section aria-labelledby="platform-heading">
		<h2 id="platform-heading" class="text-content text-lg font-semibold">Choose your platform</h2>
		<p class="text-content-muted mt-1 text-sm">
			Supported artifact platforms are Linux, macOS, and Windows on x86_64 (amd64) and aarch64
			(arm64). Linux and macOS use the verified manual binary commands below; native Windows uses
			PowerShell. Do not download or execute <code>install.sh</code>: no installer-script execution
			is part of these instructions.
		</p>
		<div class="mt-4 flex flex-wrap gap-4">
			<div>
				<label for="install-os" class="text-content-muted mb-1 block text-sm">Operating system</label>
				<select
					id="install-os"
					bind:value={os}
					class="border-line bg-surface text-content rounded-md border px-3 py-2"
				>
					<option value="linux">Linux</option>
					<option value="macos">macOS</option>
					<option value="windows">Windows</option>
				</select>
			</div>
			<div>
				<label for="install-arch" class="text-content-muted mb-1 block text-sm">Architecture</label>
				<select
					id="install-arch"
					bind:value={arch}
					class="border-line bg-surface text-content rounded-md border px-3 py-2"
				>
					<option value="x86_64">x86_64 / amd64</option>
					<option value="aarch64">aarch64 / arm64</option>
				</select>
			</div>
		</div>
	</section>

	{#if !metadata || !metadata.available}
		<section
			class="border-line bg-surface rounded-lg border p-4"
			aria-labelledby="unavailable-heading"
			role="status"
		>
			<h2 id="unavailable-heading" class="text-content font-semibold">CLI installation unavailable</h2>
			<p class="text-content-muted mt-2 text-sm">
				This deployment has not published a complete, verified CLI artifact for version
				{metadata?.version ?? 'unknown'}. No download URL or install command is shown. Build from
				source or contact the deployment operator instead.
			</p>
			{#if metadata?.reason}
				<p class="text-content-muted mt-2 text-xs">Reason: <code>{metadata?.reason}</code></p>
			{/if}
		</section>
	{:else}
		<section aria-labelledby="install-heading">
			<h2 id="install-heading" class="text-content text-lg font-semibold">Install for {os} / {arch}</h2>
			{#if selectedArtifact}
				<div class="border-line bg-surface mt-4 rounded-lg border p-4">
					<p class="text-content-muted text-sm">
						Artifact <code>{selectedArtifact.platform}</code> is verified for this release.
					</p>
					{#if artifactUrl}
						<p class="mt-2 text-sm">
							<a class="text-action hover:underline" href={artifactUrl}>Download the CLI artifact</a>
						</p>
					{/if}
					<p class="text-content-muted mt-3 text-xs">
						Expected SHA-256:
						<code class="break-all">{selectedArtifact.sha256}</code>
					</p>
					{#if os === 'windows'}
						{#if windowsCommand}
							<pre
								class="border-line bg-canvas mt-4 max-w-full overflow-x-auto rounded-md border p-3 text-xs"
								aria-label="Windows PowerShell installation commands"><code>{windowsCommand}</code></pre>
						{/if}
					{:else}
						<pre
							class="border-line bg-canvas mt-4 max-w-full overflow-x-auto rounded-md border p-3 text-xs"
							aria-label="Unix installation commands"><code>{unixCommands.join('\n')}</code></pre>
					{/if}
				</div>
			{:else}
				<p class="text-content-muted mt-4 text-sm" role="status">
					No verified artifact is published for this platform selection.
				</p>
			{/if}
		</section>

		<section aria-labelledby="verify-heading" class="border-line rounded-lg border p-4">
			<h2 id="verify-heading" class="text-content font-semibold">Verify the installation</h2>
			<ol class="text-content-muted mt-3 list-decimal space-y-2 pl-5 text-sm">
				<li>
					Run <code>libredev version</code>. It must produce exactly one line and no other output:
					<code>libredev v{metadata?.version}{#if metadata?.commit} ({metadata?.commit}){/if}</code>.
				</li>
				<li>
					Use the existing <a class="text-action hover:underline" href="/cli-auth">CLI authentication
					flow</a>. This page never displays, requests, or transmits a session token.
				</li>
			</ol>
		</section>
	{/if}

	<footer class="text-sm">
		<a class="text-action hover:underline" href="/workspaces">Back to workspaces</a>
	</footer>
</div>
