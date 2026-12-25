export type InstallOS = 'linux' | 'macos' | 'windows';
export type InstallArch = 'x86_64' | 'aarch64';

export interface InstallArtifact {
	platform: string;
	os: InstallOS;
	arch: InstallArch;
	url: string;
	sha256: string;
}

export interface InstallMetadata {
	origin: string | null;
	version: string;
	commit: string | null;
	available: boolean;
	reason: string | null;
	artifacts: InstallArtifact[];
}

export interface DetectedPlatform {
	os: InstallOS;
	arch: InstallArch;
}

const PUBLIC_REASONS = new Set([
	'origin-unavailable',
	'artifacts-unavailable',
	'invalid-artifact-metadata',
	'version-mismatch',
	'checksum-mismatch',
]);

function record(value: unknown): Record<string, unknown> | null {
	return value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : null;
}

export function normalizeOS(value: string): InstallOS | null {
	switch (value.toLowerCase()) {
		case 'linux':
			return 'linux';
		case 'macos':
		case 'darwin':
			return 'macos';
		case 'windows':
		case 'win32':
			return 'windows';
		default:
			return null;
	}
}

export function normalizeArch(value: string): InstallArch | null {
	switch (value.toLowerCase()) {
		case 'x86_64':
		case 'amd64':
		case 'x64':
			return 'x86_64';
		case 'aarch64':
		case 'arm64':
			return 'aarch64';
		default:
			return null;
	}
}

/** Map user-facing OS/architecture names to the manifest's closed key grammar. */
export function artifactPlatform(os: string, arch: string): string | null {
	const normalizedOS = normalizeOS(os);
	const normalizedArch = normalizeArch(arch);
	return normalizedOS && normalizedArch ? `${normalizedOS}-${normalizedArch}` : null;
}

export function platformKey(os: InstallOS, arch: InstallArch): string {
	return `${os}-${arch}`;
}

function validOrigin(value: unknown): value is string | null {
	if (value === null) return true;
	if (typeof value !== 'string') return false;
	try {
		const url = new URL(value);
		return (
			(url.protocol === 'https:' || url.protocol === 'http:') &&
			!url.username &&
			!url.password &&
			url.pathname === '/' &&
			!url.search &&
			!url.hash
		);
	} catch {
		return false;
	}
}

function parseArtifact(value: unknown): InstallArtifact | null {
	const artifact = record(value);
	if (!artifact) return null;
	const os = typeof artifact.os === 'string' ? normalizeOS(artifact.os) : null;
	const arch = typeof artifact.arch === 'string' ? normalizeArch(artifact.arch) : null;
	const platform = artifact.platform;
	const url = artifact.url;
	const sha256 = artifact.sha256;
	if (!os || !arch) return null;
	if (typeof platform !== 'string' || platform !== platformKey(os, arch)) return null;
	if (
		typeof url !== 'string' ||
		!url.startsWith('/cli/') ||
		url.includes('..') ||
		url.includes('\\') ||
		url.includes('?') ||
		url.includes('#')
	) {
		return null;
	}
	if (typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(sha256)) return null;
	return { platform, os, arch, url, sha256: sha256.toLowerCase() };
}

/** Parse only the public projection; unknown server fields are never retained. */
export function parseInstallMetadata(value: unknown): InstallMetadata | null {
	const metadata = record(value);
	if (!metadata) return null;
	const origin = metadata.origin;
	const version = metadata.version;
	const commit = metadata.commit;
	const available = metadata.available;
	const reason = metadata.reason;
	const artifactValues = metadata.artifacts;
	if (!validOrigin(origin)) return null;
	const normalizedOrigin = origin === null ? null : origin.replace(/\/$/, '');
	if (typeof version !== 'string' || !version) return null;
	if (commit !== null && typeof commit !== 'string') return null;
	if (typeof available !== 'boolean') return null;
	if (available && !normalizedOrigin) return null;
	if (reason !== null) {
		if (typeof reason !== 'string') return null;
		if (!PUBLIC_REASONS.has(reason)) return null;
	}
	if (!Array.isArray(artifactValues)) return null;
	const artifacts: InstallArtifact[] = [];
	for (const value of artifactValues) {
		const artifact = parseArtifact(value);
		if (!artifact) return null;
		artifacts.push(artifact);
	}
	return { origin: normalizedOrigin, version, commit, available, reason, artifacts };
}

export function detectPlatform(userAgent: string, platform = ''): DetectedPlatform | null {
	const value = `${userAgent} ${platform}`.toLowerCase();
	const os = value.includes('windows')
		? 'windows'
		: value.includes('mac') || value.includes('darwin')
			? 'macos'
			: value.includes('linux')
				? 'linux'
				: null;
	if (!os) return null;
	return { os, arch: value.includes('aarch64') || value.includes('arm64') ? 'aarch64' : 'x86_64' };
}

export function artifactFor(
	metadata: InstallMetadata,
	os: InstallOS,
	arch: InstallArch
): InstallArtifact | undefined {
	if (!metadata.available) return undefined;
	const platform = platformKey(os, arch);
	return metadata.artifacts.find(
		(artifact) => artifact.platform === platform && artifact.os === os && artifact.arch === arch
	);
}

function shellQuote(value: string): string {
	return `'${value.replaceAll("'", "'\"'\"'")}'`;
}

function powerShellQuote(value: string): string {
	return `'${value.replaceAll("'", "''")}'`;
}

export function downloadUrl(metadata: InstallMetadata, artifact: InstallArtifact): string | null {
	const origin = metadata.origin;
	if (!metadata.available || !origin) return null;
	return `${origin}${artifact.url}`;
}

/** Unix instructions download the processed script, never pipe it to a shell. */
export function unixInstallCommands(
	metadata: InstallMetadata,
	artifact: InstallArtifact | undefined
): string[] {
	const origin = metadata.origin;
	if (!metadata.available || !origin || !artifact || artifact.os === 'windows') return [];
	const destination = '${TMPDIR:-/tmp}/libredev-install.sh';
	return [
		`curl -fsS ${shellQuote(`${origin}/install.sh`)} -o "${destination}"`,
		`sh "${destination}"`,
	];
}

/**
 * PowerShell counterpart for Windows x86_64/aarch64. It hashes before executing
 * the temporary binary and checks version/commit before replacing the install.
 */
export function windowsInstallCommand(
	metadata: InstallMetadata,
	artifact: InstallArtifact | undefined
): string | null {
	const origin = metadata.origin;
	const commit = metadata.commit;
	if (!metadata.available || !origin || !commit || !artifact || artifact.os !== 'windows') {
		return null;
	}
	return [
		`$origin = ${powerShellQuote(origin)}`,
		`$version = ${powerShellQuote(metadata.version)}`,
		`$commit = ${powerShellQuote(commit)}`,
		`$artifactUrl = ${powerShellQuote(artifact.url)}`,
		`$directory = Join-Path $env:TEMP 'libredev-install'`,
		`New-Item -ItemType Directory -Force -Path $directory | Out-Null`,
		`$binary = Join-Path $directory 'libredev.exe'`,
		`$checksum = $binary + '.sha256'`,
		`$expectedManifest = ${powerShellQuote(artifact.sha256)}`,
		`Invoke-WebRequest -MaximumRedirection 0 -Uri ($origin + $artifactUrl) -OutFile $binary`,
		`Invoke-WebRequest -MaximumRedirection 0 -Uri ($origin + $artifactUrl + '.sha256') -OutFile $checksum`,
		`$expected = (Get-Content -LiteralPath $checksum -First 1).Trim().Split()[0].ToLowerInvariant()`,
		`$actual = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()`,
		`if ($expected -ne $expectedManifest -or $expected -ne $actual) { throw 'Checksum mismatch; refusing to install.' }`,
		`$output = & $binary version`,
		`if ($LASTEXITCODE -ne 0 -or "$output" -notmatch [regex]::Escape($version) -or "$output" -notmatch [regex]::Escape($commit)) {`,
		`  throw 'Version or commit mismatch; refusing to install.'`,
		`}`,
		`$destinationDirectory = Join-Path $env:LOCALAPPDATA 'libredev'`,
		`New-Item -ItemType Directory -Force -Path $destinationDirectory | Out-Null`,
		`$destination = Join-Path $destinationDirectory 'libredev.exe'`,
		`Copy-Item -LiteralPath $binary -Destination $destination -Force`,
		`Write-Output "Installed LibreDev CLI $version at $destination"`,
	].join('\n');
}
