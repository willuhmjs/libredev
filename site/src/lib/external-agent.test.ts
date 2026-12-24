import { describe, expect, it } from 'vitest';
import { ApiError } from './api/client';
import {
	binaryDownloadCommand,
	binaryFileName,
	CREDENTIALS_404_HINT,
	credentialsFailureHint,
	EXTERNAL_AGENT_ARCH_VALUES,
	EXTERNAL_AGENT_IDENTITY_PROVIDERS,
	EXTERNAL_AGENT_OS_VALUES,
	EXTERNAL_AGENT_RESOURCE_KINDS,
	externalAgentsFromResources,
	initScriptBinaryUrl,
	initScriptFetchCommand,
	initScriptUrl,
	installCommand,
	identityInstallCommand,
	isExternalAgentIdentityProvider,
	isServedPlatform,
	maskedInstallCommand,
	redactToken,
	REDACTION_MASK,
	type ExternalAgentResourceSource,
} from './external-agent';

const BASE = 'https://ldv.example.test';
const TOKEN = 'ldv_ag_T3st-T0ken_8dJ3qF';

function externalResource(
	kind: string,
	agents: {
		name: string;
		operating_system: string;
		architecture: string;
		parent_id?: string | null;
	}[]
): ExternalAgentResourceSource {
	return { kind, agents };
}

describe('platform matrix', () => {
	it('matches the provider enums and server script surface', () => {
		expect(EXTERNAL_AGENT_OS_VALUES).toEqual(['linux', 'windows', 'macos', 'freebsd', 'openbsd']);
		expect(EXTERNAL_AGENT_ARCH_VALUES).toEqual(['amd64', 'armv7', 'arm64']);
		expect(EXTERNAL_AGENT_RESOURCE_KINDS).toEqual([
			'libredev_external_agent',
			'coder_external_agent',
		]);
		for (const os of EXTERNAL_AGENT_OS_VALUES) {
			for (const arch of EXTERNAL_AGENT_ARCH_VALUES) {
				expect(isServedPlatform(os, arch)).toBe(true);
			}
		}
		expect(isServedPlatform('plan9', 'amd64')).toBe(false);
		expect(isServedPlatform('linux', 'sparc')).toBe(false);
		expect(isServedPlatform('..', 'amd64')).toBe(false);
	});
});

describe('install command shapes', () => {
	it('renders the POSIX pipe form for every non-windows platform', () => {
		for (const os of ['linux', 'macos', 'freebsd', 'openbsd']) {
			for (const arch of ['amd64', 'arm64', 'armv7']) {
				expect(installCommand({ os, arch, token: TOKEN, base: BASE })).toBe(
					`curl -fsSL "${BASE}/api/v1/init-script/${os}/${arch}" | ` +
						`LIBREDEV_AGENT_TOKEN="${TOKEN}" sh`
				);
			}
		}
	});

	it('renders the PowerShell form for windows', () => {
		expect(installCommand({ os: 'windows', arch: 'amd64', token: TOKEN, base: BASE })).toBe(
			`$env:LIBREDEV_AGENT_TOKEN="${TOKEN}"; ` +
				`iwr -useb "${BASE}/api/v1/init-script/windows/amd64" | iex`
		);
	});

	it('renders token-free identity commands with the exact provider and agent name', () => {
		for (const provider of EXTERNAL_AGENT_IDENTITY_PROVIDERS) {
			expect(
				identityInstallCommand({
					os: 'linux',
					arch: 'amd64',
					provider,
					agentName: 'metal',
					base: BASE,
				})
			).toBe(
				`curl -fsSL "${BASE}/api/v1/init-script/linux/amd64" | ` +
					`LIBREDEV_AGENT_AUTH="${provider}" LIBREDEV_AGENT_NAME="metal" sh`
			);
			expect(
				identityInstallCommand({
					os: 'windows',
					arch: 'amd64',
					provider,
					agentName: 'metal',
					base: BASE,
				})
			).toBe(
				`$env:LIBREDEV_AGENT_AUTH="${provider}"; $env:LIBREDEV_AGENT_NAME="metal"; ` +
					`iwr -useb "${BASE}/api/v1/init-script/windows/amd64" | iex`
			);
		}
		expect(isExternalAgentIdentityProvider('aws-instance-identity')).toBe(true);
		expect(isExternalAgentIdentityProvider('instance-id')).toBe(false);
		expect(isExternalAgentIdentityProvider(undefined)).toBe(false);
	});

	it('keeps the token out of every URL and out of the token-free commands', () => {
		const command = installCommand({ os: 'linux', arch: 'amd64', token: TOKEN, base: BASE });
		const url = initScriptUrl('linux', 'amd64', BASE);
		expect(url).not.toContain(TOKEN);
		expect(command.slice(command.indexOf('curl'), command.indexOf('|'))).not.toContain(TOKEN);
		expect(initScriptUrl('windows', 'arm64', BASE)).toBe(
			`${BASE}/api/v1/init-script/windows/arm64`
		);
		expect(initScriptBinaryUrl('linux', 'arm64', BASE)).toBe(
			`${BASE}/api/v1/init-script/linux/arm64/binary`
		);
		const script = initScriptFetchCommand({ os: 'linux', arch: 'amd64', base: BASE });
		const binary = binaryDownloadCommand({ os: 'linux', arch: 'amd64', base: BASE });
		expect(script).toBe(`curl -fsSL "${BASE}/api/v1/init-script/linux/amd64" -o install-agent.sh`);
		expect(binary).toBe(
			`curl -fsSL "${BASE}/api/v1/init-script/linux/amd64/binary" -o "libredev-agent-linux-amd64"`
		);
		expect(script).not.toContain(TOKEN);
		expect(binary).not.toContain(TOKEN);
	});

	it('renders windows token-free commands with PowerShell', () => {
		expect(initScriptFetchCommand({ os: 'windows', arch: 'amd64', base: BASE })).toBe(
			`iwr -useb "${BASE}/api/v1/init-script/windows/amd64" -OutFile install-agent.ps1`
		);
		expect(binaryFileName('windows', 'amd64')).toBe('libredev-agent-windows-amd64.exe');
		expect(binaryFileName('linux', 'arm64')).toBe('libredev-agent-linux-arm64');
	});
});

describe('externalAgentsFromResources', () => {
	it('extracts external agents of both spellings and ignores the rest', () => {
		const resources: ExternalAgentResourceSource[] = [
			externalResource('libredev_instance', [
				{ name: 'dev', operating_system: 'linux', architecture: 'amd64' },
			]),
			externalResource('libredev_external_agent', [
				{ name: 'metal', operating_system: 'linux', architecture: 'amd64' },
			]),
			externalResource('coder_external_agent', [
				{ name: 'vm', operating_system: 'windows', architecture: 'amd64' },
			]),
		];
		const agents = externalAgentsFromResources(resources);
		expect(agents.map((agent) => agent.name)).toEqual(['metal', 'vm']);
		expect(agents[0]).toEqual({
			name: 'metal',
			operatingSystem: 'linux',
			architecture: 'amd64',
			compat: false,
		});
		expect(agents[1].compat).toBe(true);
		expect(agents[1].operatingSystem).toBe('windows');
	});

	it('skips child agents, clamps unknown platforms, and tolerates empty input', () => {
		const resources: ExternalAgentResourceSource[] = [
			externalResource('libredev_external_agent', [
				{ name: 'host', operating_system: 'plan9', architecture: 'sparc' },
				{
					name: 'child',
					operating_system: 'linux',
					architecture: 'amd64',
					parent_id: 'parent-1',
				},
			]),
		];
		const agents = externalAgentsFromResources(resources);
		expect(agents).toHaveLength(1);
		expect(agents[0].operatingSystem).toBe('linux');
		expect(agents[0].architecture).toBe('amd64');
		expect(externalAgentsFromResources(undefined)).toEqual([]);
		expect(externalAgentsFromResources([])).toEqual([]);
	});
});

describe('token redaction', () => {
	it('masks every occurrence of the token', () => {
		expect(redactToken(`token ${TOKEN} again ${TOKEN}`, TOKEN)).toBe(
			`token ${REDACTION_MASK} again ${REDACTION_MASK}`
		);
		expect(redactToken('nothing secret', '')).toBe('nothing secret');
		expect(redactToken('nothing secret', undefined)).toBe('nothing secret');
	});

	it('masks the displayed command but never its shape', () => {
		const command = installCommand({ os: 'linux', arch: 'amd64', token: TOKEN, base: BASE });
		const masked = maskedInstallCommand(command, TOKEN);
		expect(masked).not.toContain(TOKEN);
		expect(masked).toContain(`LIBREDEV_AGENT_TOKEN="${REDACTION_MASK}"`);
		expect(masked).toContain(initScriptUrl('linux', 'amd64', BASE));
	});
});

describe('credentialsFailureHint', () => {
	it('renders the fixed combined hint for the existence-hiding 404', () => {
		const refusal = new ApiError(404, {
			message: 'Resource not found or you do not have access to this resource',
		});
		const hint = credentialsFailureHint(refusal, TOKEN);
		expect(hint).toBe(CREDENTIALS_404_HINT);
		// Names only access/existence causes; identity configuration errors are
		// returned separately to authorized callers.
		expect(hint).toContain('connect access');
		expect(hint).not.toContain('instance ID');
		expect(hint).toContain('no external agent of that name');
	});

	it('surfaces genuine failures with the token redacted', () => {
		const leaky = new ApiError(502, {
			message: `Upstream rejected LIBREDEV_AGENT_TOKEN=${TOKEN}`,
		});
		const hint = credentialsFailureHint(leaky, TOKEN);
		expect(hint).not.toBe(CREDENTIALS_404_HINT);
		expect(hint).not.toContain(TOKEN);
		expect(hint).toContain(REDACTION_MASK);
	});

	it('falls back to a stable message when the error carries none', () => {
		expect(credentialsFailureHint(new Error(''), TOKEN)).toBe(
			'Could not load the install credential.'
		);
		expect(credentialsFailureHint('not even an Error', TOKEN)).toBe(
			'Could not load the install credential.'
		);
	});
});
