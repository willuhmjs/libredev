import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
	artifactPlatform,
	detectPlatform,
	parseInstallMetadata,
	unixInstallCommands,
	windowsInstallCommand,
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
	it('uses a downloaded script rather than curl piped to a shell', () => {
		const commands = unixInstallCommands(metadata(), metadata().artifacts[0]);
		expect(commands.join('\n')).toContain('https://canonical.example/install.sh');
		expect(commands.join('\n')).not.toMatch(/curl[^\n]*\|\s*(sh|bash)/);
	});

	it('verifies the Windows hash and release identity before installation', () => {
		const value = metadata();
		const command = windowsInstallCommand(value, value.artifacts[1]);
		expect(command).toContain('Get-FileHash');
		expect(command).toContain('Checksum mismatch');
		expect(command).toContain('Version or commit mismatch');
		expect(command!.indexOf('Get-FileHash')).toBeLessThan(command!.indexOf('& $binary version'));
		expect(command!.indexOf('& $binary version')).toBeLessThan(command!.indexOf('Copy-Item'));
		expect(command).not.toContain('Invoke-Expression');
	});

	it('does not render commands for unavailable metadata', () => {
		const value = metadata({ available: false, artifacts: [] });
		expect(unixInstallCommands(value, undefined)).toEqual([]);
		expect(windowsInstallCommand(value, undefined)).toBeNull();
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
	});
});

describe('install script source review', () => {
	const executable = script.replace(/^\s*#.*$/gm, '');

	it('checks the artifact checksum before executing the downloaded binary', () => {
		const checksumCheck = executable.indexOf('[ "$actual" = "$expected" ]');
		const execute = executable.indexOf('output="$("$binary" version');
		expect(checksumCheck).toBeGreaterThan(-1);
		expect(execute).toBeGreaterThan(checksumCheck);
		expect(executable).toContain('checksum mismatch');
		expect(executable).toContain('version or commit mismatch');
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
