import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
	artifactPlatform,
	detectPlatform,
	parseInstallMetadata,
	unixInstallCommands,
	windowsInstallCommand,
	type InstallArtifact,
	type InstallMetadata,
} from './install';

const script = readFileSync(new URL('../../../static/install.sh', import.meta.url), 'utf8');
const publish = readFileSync(
	new URL('../../../../.github/workflows/publish-image.yml', import.meta.url),
	'utf8'
);
const ci = readFileSync(new URL('../../../../.github/workflows/ci.yml', import.meta.url), 'utf8');

function metadata(overrides: Partial<InstallMetadata> = {}): InstallMetadata {
	return {
		origin: 'https://canonical.example',
		version: '1.2.3',
		commit: 'abc123',
		available: true,
		reason: null,
		artifacts: [
			{
				platform: 'linux-x86_64',
				os: 'linux',
				arch: 'x86_64',
				url: '/cli/1.2.3/abc123/linux-x86_64/libredev',
				sha256: 'a'.repeat(64),
			},
			{
				platform: 'windows-aarch64',
				os: 'windows',
				arch: 'aarch64',
				url: '/cli/1.2.3/abc123/windows-aarch64/libredev.exe',
				sha256: 'b'.repeat(64),
			},
		],
		...overrides,
	};
}

function artifact(overrides: Partial<InstallArtifact> = {}): InstallArtifact {
	return { ...metadata().artifacts[0], ...overrides };
}

function metadataWithArtifact(value: InstallArtifact): InstallMetadata {
	const base = metadata();
	return { ...base, artifacts: [value, base.artifacts[1]] };
}

describe('CLI installation platform mapping', () => {
	it.each([
		['Linux', 'amd64', 'linux-x86_64'],
		['linux', 'aarch64', 'linux-aarch64'],
		['Darwin', 'x64', 'macos-x86_64'],
		['macOS', 'arm64', 'macos-aarch64'],
		['Windows', 'x86_64', 'windows-x86_64'],
		['win32', 'ARM64', 'windows-aarch64'],
	])('maps %s/%s to %s', (os, arch, expected) => {
		expect(artifactPlatform(os, arch)).toBe(expected);
	});

	it('rejects unsupported platforms and detects browser hosts', () => {
		expect(artifactPlatform('plan9', 'x86_64')).toBeNull();
		expect(artifactPlatform('linux', 'mips')).toBeNull();
		expect(detectPlatform('Mozilla/5.0 (Windows NT 10.0; Win64; ARM64)', 'Win64')).toEqual({
			os: 'windows',
			arch: 'aarch64',
		});
		expect(detectPlatform('Mozilla/5.0 (X11; Linux x86_64)')).toEqual({
			os: 'linux',
			arch: 'x86_64',
		});
	});
});

describe('installation command safety', () => {
	it('uses verified manual binary installation and never recommends install.sh', () => {
		const value = metadata();
		const selected = value.artifacts[0];
		const commands = unixInstallCommands(value, selected).join('\n');
		expect(commands).toContain(`https://canonical.example${selected.url}`);
		expect(commands).toContain(`https://canonical.example${selected.url}.sha256`);
		expect(commands).toContain(selected.sha256);
		expect(commands).toContain('expected_manifest');
		expect(commands).toContain('cmp -s "$expected_identity_file" "$identity_file"');
		expect(commands).toContain('libredev v1.2.3 (abc123)');
		expect(commands).not.toContain('/install.sh');
		expect(commands).not.toMatch(/curl[^\n]*\|\s*(sh|bash)/);
		const hashCheck = commands.indexOf('if [ "$actual" != "$expected" ]');
		const execute = commands.indexOf('"$binary" version');
		const copy = commands.indexOf('cp "$binary"');
		expect(hashCheck).toBeGreaterThan(-1);
		expect(execute).toBeGreaterThan(hashCheck);
		expect(copy).toBeGreaterThan(execute);
	});

	it('verifies the Windows hash and exact release identity before installation', () => {
		const value = metadata();
		const command = windowsInstallCommand(value, value.artifacts[1]);
		expect(command).toContain('Get-FileHash');
		expect(command).toContain('$checksumLines.Count -ne 1');
		expect(command).toContain('$actual -cne $expectedManifest');
		expect(command).toContain('$output.Count -ne 1');
		expect(command).toContain('$output[0] -cne $expectedIdentity');
		expect(command).toContain("$expectedIdentity = 'libredev v' + $version + ' (' + $commit + ')'");
		expect(command).toContain('Checksum mismatch');
		expect(command).toContain('Version or commit mismatch');
		expect(command!.indexOf('Get-FileHash')).toBeLessThan(command!.indexOf('@(& $binary version'));
		expect(command!.indexOf('@(& $binary version')).toBeLessThan(command!.indexOf('Copy-Item'));
		expect(command).not.toContain('"$output" -notmatch');
		expect(command).not.toContain('Invoke-Expression');
	});

	it('does not render commands for unavailable or mismatched metadata', () => {
		const value = metadata({ available: false, artifacts: [] });
		expect(unixInstallCommands(value, undefined)).toEqual([]);
		expect(windowsInstallCommand(value, undefined)).toBeNull();
		const wrong = artifact({ url: '/cli/9.9.9/abc123/linux-x86_64/libredev' });
		expect(unixInstallCommands(metadata(), wrong)).toEqual([]);
	});

	it('parses only the public metadata projection', () => {
		const parsed = parseInstallMetadata({
			...metadata(),
			token: 'must-not-be-retained',
		});
		expect(parsed).not.toBeNull();
		expect(parsed).not.toHaveProperty('token');
		expect(parseInstallMetadata({ ...metadata(), origin: 'https://user:pass@example.com' })).toBeNull();
		expect(parseInstallMetadata({ ...metadata(), artifacts: [{}] })).toBeNull();
		expect(
			parseInstallMetadata({ ...metadata(), origin: 'HTTPS://CANONICAL.EXAMPLE:443/' })?.origin
		).toBe('https://canonical.example');
	});
});

describe('CLI metadata validation contract', () => {
	it('rejects wrong version, commit, platform, and filename', () => {
		const base = metadata();
		const wrongPlatformUrl = artifact({
			url: '/cli/1.2.3/abc123/linux-aarch64/libredev',
		});
		const wrongPlatformKey = artifact({ platform: 'linux-aarch64' });
		const wrongWindowsFilename = {
			...base.artifacts[1],
			url: '/cli/1.2.3/abc123/windows-aarch64/libredev',
		};
		for (const value of [
			metadataWithArtifact(artifact({ url: '/cli/9.9.9/abc123/linux-x86_64/libredev' })),
			metadataWithArtifact(artifact({ url: '/cli/1.2.3/wrong/linux-x86_64/libredev' })),
			metadataWithArtifact(wrongPlatformUrl),
			metadataWithArtifact(wrongPlatformKey),
			{ ...base, artifacts: [base.artifacts[0], wrongWindowsFilename] },
		]) {
			expect(parseInstallMetadata(value)).toBeNull();
		}
	});

	it('rejects inconsistent availability, reason, and artifacts', () => {
		const base = metadata();
		expect(parseInstallMetadata({ ...base, reason: 'artifacts-unavailable' })).toBeNull();
		expect(parseInstallMetadata({ ...base, origin: null })).toBeNull();
		expect(parseInstallMetadata({ ...base, commit: null })).toBeNull();
		expect(parseInstallMetadata({ ...base, artifacts: [] })).toBeNull();
		expect(
			parseInstallMetadata({ ...base, available: false, reason: null, artifacts: [] })
		).toBeNull();
		expect(
			parseInstallMetadata({ ...base, available: false, reason: 'artifacts-unavailable' })
		).toBeNull();
		expect(
			parseInstallMetadata({
				...base,
				available: false,
				reason: 'artifacts-unavailable',
				artifacts: [],
			})
		).not.toBeNull();
	});

	it('rejects traversal and hostileURL artifact and origin values', () => {
		for (const url of [
			'/cli/1.2.3/abc123/linux-x86_64/../libredev',
			'/cli/1.2.3/abc123/linux-x86_64/%2e%2e/libredev',
			'/cli/1.2.3/abc123/linux-x86_64/libredev?token=secret',
			'/cli/1.2.3/abc123/linux-x86_64/libredev#fragment',
			'/cli/1.2.3/abc123/linux-x86_64\\..\\libredev',
			'https://evil.example/libredev',
			'//evil.example/libredev',
		]) {
			expect(parseInstallMetadata(metadataWithArtifact(artifact({ url })))).toBeNull();
		}
		for (const origin of [
			'https://user:pass@canonical.example',
			'https://canonical.example/private',
			'https://canonical.example/?token=secret',
			'https://canonical.example/#fragment',
			'//evil.example',
			'javascript:alert(1)',
			'https://',
		]) {
			expect(parseInstallMetadata({ ...metadata(), origin })).toBeNull();
		}
	});

	it('rejects duplicate platforms, unsafe identities, and case-variant metadata aliases', () => {
		const base = metadata();
		expect(
			parseInstallMetadata({ ...base, artifacts: [base.artifacts[0], artifact()] })
		).toBeNull();
		expect(parseInstallMetadata({ ...base, version: '../1.2.3' })).toBeNull();
		expect(parseInstallMetadata({ ...base, version: '.' })).toBeNull();
		expect(parseInstallMetadata({ ...base, commit: 'abc/123' })).toBeNull();
		expect(
			parseInstallMetadata({
				...base,
				artifacts: [{ ...base.artifacts[0], os: 'LINUX' }, base.artifacts[1]],
			})
		).toBeNull();
	});

	it('matches CLI defaults for absent optional unavailable fields', () => {
		expect(
			parseInstallMetadata({
				version: '1.2.3',
				available: false,
				reason: 'artifacts-unavailable',
			})
		).toMatchObject({ origin: null, commit: null, artifacts: [] });
	});
});

describe('install script source review', () => {
	const executable = script.replace(/^\s*#.*$/gm, '');

	it('requires sidecar, manifest, and actual hashes before executing the binary', () => {
		const manifestCheck = executable.indexOf('[ "$expected" = "$expected_manifest" ]');
		const checksumCheck = executable.indexOf('if [ "$actual" != "$expected" ]');
		const execute = executable.indexOf('"$binary" version >');
		expect(manifestCheck).toBeGreaterThan(-1);
		expect(checksumCheck).toBeGreaterThan(manifestCheck);
		expect(execute).toBeGreaterThan(checksumCheck);
		expect(executable).toContain('[ "$actual" != "$expected_manifest" ]');
		expect(executable).toContain('checksum mismatch');
		expect(executable).toContain('version or commit mismatch');
	});

	it('compares the complete exact identity and rejects extra output', () => {
		expect(executable).toContain('printf \'%s\\n\' "libredev v${VERSION} (${COMMIT})"');
		expect(executable).toContain('cmp -s "$expected_identity_file" "$identity_file"');
		expect(executable).not.toContain('*"$VERSION"*"$COMMIT"*');
		for (const platform of [
			'LINUX_X86_64',
			'LINUX_AARCH64',
			'MACOS_X86_64',
			'MACOS_AARCH64',
			'WINDOWS_X86_64',
			'WINDOWS_AARCH64',
		]) {
			expect(script).toContain(`__LIBREDEV_SHA256_${platform}__`);
		}
	});

	it('has no credential exfiltration, eval, or hidden download pipeline', () => {
		expect(executable).not.toMatch(/curl[^\n]*\|\s*(sh|bash)/);
		expect(executable).not.toContain('eval ');
		expect(executable).not.toContain('printenv');
		expect(executable).not.toContain('Authorization');
		expect(executable).not.toContain('session_token');
		expect(executable).toContain('MINGW*');
		expect(executable).toContain('linux-x86_64');
		expect(executable).toContain('macos-aarch64');
		expect(executable).toContain('windows-x86_64');
		expect(executable).toContain('LOCALAPPDATA');
	});
});

describe('release workflow invariants', () => {
	it('keeps the full reusable CI gate before artifact and image publication', () => {
		expect(ci).toContain('workflow_call:');
		expect(publish).toMatch(/cli-artifacts:\n[\s\S]*?needs: ci/);
		expect(publish).toMatch(/publish:\n[\s\S]*?needs: \[ci, cli-artifacts\]/);
		expect(publish).toContain('cancel-in-progress: false');
	});

	it('preserves all immutable image tags and verifies before latest promotion', () => {
		for (const tag of ['sha-${{ github.sha }}', 'provisionerd-sha-${{ github.sha }}', 'workspace-sha-${{ github.sha }}']) {
			expect(publish).toContain(tag);
		}
		expect(publish).toContain('target: workspace-image');
		const verify = publish.indexOf('  verify:');
		const promote = publish.indexOf('  promote:');
		expect(verify).toBeGreaterThan(-1);
		expect(promote).toBeGreaterThan(verify);
		expect(publish.slice(promote)).toContain('needs: verify');
		expect(publish.slice(promote)).toContain('latest');
	});

	it('builds and stages checksummed versioned CLI artifacts', () => {
		expect(publish).toContain('cli-artifacts:');
		expect(publish).toContain('SHA256SUMS');
		expect(publish).toContain('site/static/cli');
		expect(publish).toContain('manifest.json');
	});
});
