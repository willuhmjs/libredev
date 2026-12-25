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

function safeReleaseComponent(value: unknown): value is string {
	return (
		typeof value === 'string' &&
		value.length > 0 &&
		value !== '.' &&
		!value.includes('..') &&
		/^[A-Za-z0-9._+-]+$/.test(value)
	);
}

/** Return the normalized origin, null for an absent origin, or undefined when invalid. */
function parseOrigin(value: unknown): string | null | undefined {
	if (value === null || value === undefined) return null;
	if (typeof value !== 'string') return undefined;
	try {
		const url = new URL(value);
		if (
			(url.protocol !== 'https:' && url.protocol !== 'http:') ||
			!url.hostname ||
			url.username ||
			url.password ||
			url.pathname !== '/' ||
			url.search ||
			url.hash
		) {
			return undefined;
		}
		return url.origin === 'null' ? undefined : url.origin.replace(/\/$/, '');
	} catch {
		return undefined;
	}
}

// Metadata aliases are case-sensitive in the CLI. Browser detection remains
// case-insensitive through normalizeOS/normalizeArch and artifactPlatform.
function normalizeMetadataOS(value: string): InstallOS | null {
	return value === value.toLowerCase() ? normalizeOS(value) : null;
}

function normalizeMetadataArch(value: string): InstallArch | null {
	return value === value.toLowerCase() ? normalizeArch(value) : null;
}

function parseArtifact(value: unknown, version: unknown, commit: unknown): InstallArtifact | null {
	const artifact = record(value);
	if (!artifact || !safeReleaseComponent(version) || !safeReleaseComponent(commit)) return null;
	const os = typeof artifact.os === 'string' ? normalizeMetadataOS(artifact.os) : null;
	const arch = typeof artifact.arch === 'string' ? normalizeMetadataArch(artifact.arch) : null;
	const platform = artifact.platform;
	const url = artifact.url;
	const sha256 = artifact.sha256;
	if (!os || !arch) return null;
	if (typeof platform !== 'string' || platform !== platformKey(os, arch)) return null;
	const filename = os === 'windows' ? 'libredev.exe' : 'libredev';
	const expectedUrl = `/cli/${version}/${commit}/${platform}/${filename}`;
	// Exact equality is the URL validation: absolute/protocol-relative URLs,
	// credentials, queries, fragments, encodings, traversal, and extra path
	// segments cannot alias the one approved artifact.
	if (typeof url !== 'string' || url !== expectedUrl) return null;
	if (typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(sha256)) return null;
	return { platform, os, arch, url, sha256: sha256.toLowerCase() };
}

/** Parse only the public projection; unknown server fields are never retained. */
export function parseInstallMetadata(value: unknown): InstallMetadata | null {
	const metadata = record(value);
	if (!metadata) return null;
	const origin = parseOrigin(metadata.origin);
	const version = metadata.version;
	const commit = metadata.commit === undefined ? null : metadata.commit;
	const available = metadata.available;
	const reason = metadata.reason === undefined ? null : metadata.reason;
	const artifactValues = metadata.artifacts === undefined ? [] : metadata.artifacts;
	if (origin === undefined || !safeReleaseComponent(version)) return null;
	if (commit !== null && !safeReleaseComponent(commit)) return null;
	if (typeof available !== 'boolean') return null;
	if (reason !== null) {
		if (typeof reason !== 'string' || !PUBLIC_REASONS.has(reason)) return null;
	}
	if (!Array.isArray(artifactValues)) return null;
	if (available) {
		if (reason !== null || origin === null || commit === null || artifactValues.length === 0) {
			return null;
		}
	} else if (reason === null || artifactValues.length !== 0) {
		return null;
	}

	const artifacts: InstallArtifact[] = [];
	const platforms = new Set<string>();
	for (const value of artifactValues) {
		const artifact = parseArtifact(value, version, commit);
		if (!artifact || platforms.has(artifact.platform)) return null;
		platforms.add(artifact.platform);
		artifacts.push(artifact);
	}
	return { origin, version, commit, available, reason, artifacts };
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

/**
 * Verified manual Unix binary installation. No installer script is downloaded
 * or executed; the metadata digest is an independent third hash input.
 */
export function unixInstallCommands(
	metadata: InstallMetadata,
	artifact: InstallArtifact | undefined
): string[] {
	const origin = metadata.origin;
	const commit = metadata.commit;
	if (
		!metadata.available ||
		!origin ||
		!commit ||
		!safeReleaseComponent(metadata.version) ||
		!safeReleaseComponent(commit) ||
		parseOrigin(origin) !== origin ||
		!artifact ||
		(artifact.os !== 'linux' && artifact.os !== 'macos') ||
		artifact.platform !== platformKey(artifact.os, artifact.arch) ||
		artifact.url !== `/cli/${metadata.version}/${commit}/${artifact.platform}/libredev` ||
		!/^[0-9a-f]{64}$/.test(artifact.sha256)
	) {
		return [];
	}
	const download = `${origin}${artifact.url}`;
	const expectedIdentity = `libredev v${metadata.version} (${commit})`;
	return [
		'(',
		'set -eu',
		`fail() { printf 'libredev install: %s\\n' "$*" >&2; exit 1; }`,
		'[ -n "${HOME:-}" ] || fail "HOME must be set"',
		'command -v curl >/dev/null 2>&1 || fail "curl is required"',
		'command -v cmp >/dev/null 2>&1 || fail "cmp is required"',
		'tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/libredev-install.XXXXXX")" || fail "could not create a temporary directory"',
		'binary="$tmpdir/libredev"',
		'checksum_file="$binary.sha256"',
		'identity_file="$tmpdir/identity.actual"',
		'expected_identity_file="$tmpdir/identity.expected"',
		`cleanup() { rm -f "$binary" "$checksum_file" "$identity_file" "$expected_identity_file"; rmdir "$tmpdir" 2>/dev/null || true; }`,
		'trap cleanup EXIT',
		`trap 'exit 1' HUP INT TERM`,
		`curl -qfsS --max-redirs 0 ${shellQuote(download)} --output "$binary" || fail 'artifact download failed; nothing was executed'`,
		`curl -qfsS --max-redirs 0 ${shellQuote(`${download}.sha256`)} --output "$checksum_file" || fail 'checksum download failed; nothing was executed'`,
		`[ "$(awk 'END { print NR }' "$checksum_file")" -eq 1 ] || fail 'invalid SHA-256 metadata'`,
		`expected="$(awk 'NR == 1 { print $1 }' "$checksum_file")"`,
		`[ "$(printf '%s' "$expected" | wc -c)" -eq 64 ] || fail 'invalid SHA-256 metadata'`,
		`case "$expected" in *[!0-9A-Fa-f]*) fail 'invalid SHA-256 metadata' ;; esac`,
		`expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"`,
		`expected_manifest=${shellQuote(artifact.sha256)}`,
		`[ "$expected" = "$expected_manifest" ] || fail 'checksum metadata mismatch; refusing to execute or install the artifact'`,
		'if command -v sha256sum >/dev/null 2>&1; then',
		`\tactual="$(sha256sum "$binary" | awk '{print $1}')"`,
		'elif command -v shasum >/dev/null 2>&1; then',
		`\tactual="$(shasum -a 256 "$binary" | awk '{print $1}')"`,
		'else',
		`\tfail 'sha256sum or shasum is required'`,
		'fi',
		`if [ "$actual" != "$expected" ] || [ "$actual" != "$expected_manifest" ]; then`,
		`\tfail 'checksum mismatch; refusing to execute or install the artifact'`,
		'fi',
		'chmod 0755 "$binary"',
		`printf '%s\\n' ${shellQuote(expectedIdentity)} > "$expected_identity_file"`,
		`if ! "$binary" version > "$identity_file" 2>&1; then`,
		`\tfail 'the artifact could not report its version'`,
		'fi',
		`cmp -s "$expected_identity_file" "$identity_file" || fail 'version or commit mismatch; refusing to install the artifact'`,
		'destination_dir="$HOME/.local/bin"',
		'mkdir -p "$destination_dir"',
		'destination="$destination_dir/libredev"',
		'cp "$binary" "$destination"',
		'chmod 0755 "$destination"',
		`printf 'Installed LibreDev CLI %s at %s\\n' ${shellQuote(metadata.version)} "$destination"`,
		')',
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
	if (
		!metadata.available ||
		!origin ||
		!commit ||
		!safeReleaseComponent(metadata.version) ||
		!safeReleaseComponent(commit) ||
		parseOrigin(origin) !== origin ||
		!artifact ||
		artifact.os !== 'windows' ||
		artifact.platform !== platformKey(artifact.os, artifact.arch) ||
		artifact.url !== `/cli/${metadata.version}/${commit}/${artifact.platform}/libredev.exe` ||
		!/^[0-9a-f]{64}$/i.test(artifact.sha256)
	) {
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
		`$expectedManifest = ${powerShellQuote(artifact.sha256.toLowerCase())}`,
		`Invoke-WebRequest -MaximumRedirection 0 -Uri ($origin + $artifactUrl) -OutFile $binary`,
		`Invoke-WebRequest -MaximumRedirection 0 -Uri ($origin + $artifactUrl + '.sha256') -OutFile $checksum`,
		`$checksumLines = @(Get-Content -LiteralPath $checksum)`,
		`if ($checksumLines.Count -ne 1) { throw 'Invalid SHA-256 metadata; refusing to install.' }`,
		`$expected = $checksumLines[0].Trim().Split()[0].ToLowerInvariant()`,
		`if ($expected -notmatch '^[0-9a-f]{64}$') { throw 'Invalid SHA-256 metadata; refusing to install.' }`,
		`$actual = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()`,
		`if ($expected -cne $expectedManifest -or $actual -cne $expected -or $actual -cne $expectedManifest) { throw 'Checksum mismatch; refusing to install.' }`,
		`$expectedIdentity = 'libredev v' + $version + ' (' + $commit + ')'`,
		`$output = @(& $binary version 2>&1)`,
		`if ($LASTEXITCODE -ne 0 -or $output.Count -ne 1 -or $output[0] -cne $expectedIdentity) {`,
		`  throw 'Version or commit mismatch; refusing to install.'`,
		`}`,
		`$destinationDirectory = Join-Path $env:LOCALAPPDATA 'libredev'`,
		`New-Item -ItemType Directory -Force -Path $destinationDirectory | Out-Null`,
		`$destination = Join-Path $destinationDirectory 'libredev.exe'`,
		`Copy-Item -LiteralPath $binary -Destination $destination -Force`,
		`Write-Output "Installed LibreDev CLI $version at $destination"`,
	].join('\n');
}
