/**
 * Pure helpers for the external (physical-machine / VM) agent install UI,
 * mirroring the delivered server module
 * `crates/libredev-server/src/workspaces/external_agent.rs`:
 *
 *   GET /workspaces/{id}/external-agent/{name}/credentials
 *       ({command, agent_token?, identity_provider?})
 *   GET /init-script/{os}/{arch}         (public installer script)
 *   GET /init-script/{os}/{arch}/binary  (agent binary, when configured)
 *
 * Everything here is pure and string-level so the wire shapes stay
 * testable: install-command shapes are pinned against the server handler's
 * `install_command`, the platform matrix against the provider's accepted
 * `os`/`arch` enums, and the binary file name against `binary_file_name`.
 *
 * Security posture (lane rule): the install token is secret material. It
 * appears ONLY in the rendered install command — never in a URL, never in
 * a log line, never in an error message. `redactToken` is the belt for
 * anything echoed back from the server.
 */

import { ApiError } from './api/client';

/** Resource kinds the projector uses for external agents (both spellings). */
export const EXTERNAL_AGENT_RESOURCE_KINDS: readonly string[] = [
	'libredev_external_agent',
	'coder_external_agent',
];

/** Operating systems the install-script surface renders (provider-matched). */
export const EXTERNAL_AGENT_OS_VALUES = [
	'linux',
	'windows',
	'macos',
	'freebsd',
	'openbsd',
] as const;

/** Architectures the install-script surface serves (provider-matched). */
export const EXTERNAL_AGENT_ARCH_VALUES = ['amd64', 'armv7', 'arm64'] as const;

export type ExternalAgentOs = (typeof EXTERNAL_AGENT_OS_VALUES)[number];
export type ExternalAgentArch = (typeof EXTERNAL_AGENT_ARCH_VALUES)[number];

/** Cloud providers supported by the instance-identity exchange. */
export const EXTERNAL_AGENT_IDENTITY_PROVIDERS = [
	'aws-instance-identity',
	'azure-instance-identity',
	'google-instance-identity',
] as const;

export type ExternalAgentIdentityProvider = (typeof EXTERNAL_AGENT_IDENTITY_PROVIDERS)[number];

export function isExternalAgentIdentityProvider(
	value: string | undefined
): value is ExternalAgentIdentityProvider {
	return Boolean(value && (EXTERNAL_AGENT_IDENTITY_PROVIDERS as readonly string[]).includes(value));
}

/** One external agent of the latest build, shaped for the picker. */
export interface ExternalAgentDescriptor {
	name: string;
	/** Declared OS; always one of `EXTERNAL_AGENT_OS_VALUES` (else linux). */
	operatingSystem: ExternalAgentOs;
	/** Declared arch; always one of `EXTERNAL_AGENT_ARCH_VALUES` (else amd64). */
	architecture: ExternalAgentArch;
	/** True when the row is the `coder_external_agent` compatibility kind. */
	compat: boolean;
}

/**
 * The structural slice of a projected `Resource` the extraction needs;
 * the generated `Resource`/`WorkspaceAgent` types satisfy it, tests can
 * supply fixtures without fabricating the full wire object.
 */
export interface ExternalAgentResourceSource {
	kind: string;
	agents?: {
		name: string;
		parent_id?: string | null;
		operating_system: string;
		architecture: string;
	}[];
}

function isOs(value: string): value is ExternalAgentOs {
	return (EXTERNAL_AGENT_OS_VALUES as readonly string[]).includes(value);
}

function isArch(value: string): value is ExternalAgentArch {
	return (EXTERNAL_AGENT_ARCH_VALUES as readonly string[]).includes(value);
}

/**
 * External agents of a build from its projected resources. Agents whose
 * declaration fell outside the served platform matrix are clamped to
 * linux/amd64 so every selection renders a command the server can serve.
 */
export function externalAgentsFromResources(
	resources: readonly ExternalAgentResourceSource[] | undefined
): ExternalAgentDescriptor[] {
	const found: ExternalAgentDescriptor[] = [];
	for (const resource of resources ?? []) {
		if (!EXTERNAL_AGENT_RESOURCE_KINDS.includes(resource.kind)) continue;
		for (const agent of resource.agents ?? []) {
			if (agent.parent_id) continue;
			found.push({
				name: agent.name,
				operatingSystem: isOs(agent.operating_system) ? agent.operating_system : 'linux',
				architecture: isArch(agent.architecture) ? agent.architecture : 'amd64',
				compat: resource.kind === 'coder_external_agent',
			});
		}
	}
	return found.sort((left, right) => left.name.localeCompare(right.name));
}

/** Origin the install URLs are built against (injectable for tests). */
export function defaultInstallBase(): string {
	return globalThis.location?.origin ?? '';
}

/** `GET /init-script/{os}/{arch}` — the public installer script URL. */
export function initScriptUrl(
	os: string,
	arch: string,
	base: string = defaultInstallBase()
): string {
	return `${base}/api/v1/init-script/${encodeURIComponent(os)}/${encodeURIComponent(arch)}`;
}

/** `GET /init-script/{os}/{arch}/binary` — the agent binary URL. */
export function initScriptBinaryUrl(
	os: string,
	arch: string,
	base: string = defaultInstallBase()
): string {
	return `${initScriptUrl(os, arch, base)}/binary`;
}

/** Binary file name served for a platform (server `binary_file_name`). */
export function binaryFileName(os: string, arch: string): string {
	return os === 'windows' ? `libredev-agent-${os}-${arch}.exe` : `libredev-agent-${os}-${arch}`;
}

/**
 * Shell-quoted string in the server's `%q`/`{:?}` form. Tokens are
 * `ldv_ag_` + base64url/base62 and URLs are deployment-built, so a plain
 * double quote reproduces the server output byte-for-byte.
 */
function quote(value: string): string {
	return `"${value.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`;
}

/**
 * The copyable install command (server `install_command`): POSIX shells
 * pipe the script with the token in the environment; Windows PowerShell
 * sets the variable and pipes to `iex`. The token appears only as the
 * environment value — the URL never carries it.
 */
export function installCommand(input: {
	os: string;
	arch: string;
	token: string;
	base?: string;
}): string {
	const url = initScriptUrl(input.os, input.arch, input.base ?? defaultInstallBase());
	if (input.os === 'windows') {
		return `$env:LIBREDEV_AGENT_TOKEN=${quote(input.token)}; iwr -useb ${quote(url)} | iex`;
	}
	return `curl -fsSL ${quote(url)} | LIBREDEV_AGENT_TOKEN=${quote(input.token)} sh`;
}

/** Token-free instance-identity command with the declared provider and agent selector. */
export function identityInstallCommand(input: {
	os: string;
	arch: string;
	provider: ExternalAgentIdentityProvider;
	agentName: string;
	base?: string;
}): string {
	if (!isExternalAgentIdentityProvider(input.provider)) {
		throw new Error('Unsupported instance-identity provider');
	}
	const url = initScriptUrl(input.os, input.arch, input.base ?? defaultInstallBase());
	if (input.os === 'windows') {
		return `$env:LIBREDEV_AGENT_AUTH=${quote(input.provider)}; $env:LIBREDEV_AGENT_NAME=${quote(input.agentName)}; iwr -useb ${quote(url)} | iex`;
	}
	return `curl -fsSL ${quote(url)} | LIBREDEV_AGENT_AUTH=${quote(input.provider)} LIBREDEV_AGENT_NAME=${quote(input.agentName)} sh`;
}

/** Token-free command that just fetches the platform's install script. */
export function initScriptFetchCommand(input: { os: string; arch: string; base?: string }): string {
	const url = initScriptUrl(input.os, input.arch, input.base ?? defaultInstallBase());
	if (input.os === 'windows') {
		return `iwr -useb ${quote(url)} -OutFile install-agent.ps1`;
	}
	return `curl -fsSL ${quote(url)} -o install-agent.sh`;
}

/** Token-free command that just downloads the platform's agent binary. */
export function binaryDownloadCommand(input: { os: string; arch: string; base?: string }): string {
	const url = initScriptBinaryUrl(input.os, input.arch, input.base ?? defaultInstallBase());
	const file = binaryFileName(input.os, input.arch);
	if (input.os === 'windows') {
		return `iwr -useb ${quote(url)} -OutFile ${quote(file)}`;
	}
	return `curl -fsSL ${quote(url)} -o ${quote(file)}`;
}

/** The mask `redactToken` substitutes for secret material. */
export const REDACTION_MASK = '\u00abredacted\u00bb';

/** Replace every occurrence of `token` in `text` (for logs/echoes). */
export function redactToken(text: string, token: string | undefined | null): string {
	if (!token) return text;
	return text.replaceAll(token, REDACTION_MASK);
}

/**
 * Mask a rendered install command for on-screen display: the token is
 * replaced between its quotes, the command shape stays legible and the
 * copy button still copies the real command.
 */
export function maskedInstallCommand(command: string, token: string): string {
	return redactToken(command, token);
}

/**
 * Whether a platform selection can be served by this deployment's script
 * surface (the provider matrix). Unknown spellings render no command.
 */
export function isServedPlatform(os: string, arch: string): boolean {
	return isOs(os) && isArch(arch);
}

/**
 * The combined explanation for the fixed existence-hiding 404 the server
 * answers for invisible workspaces, unknown agent names, and connect refusals.
 * The server deliberately does not say which case fired, so neither do we.
 */
export const CREDENTIALS_404_HINT =
	'No install command is available: this workspace has no external agent of ' +
	'that name or you do not have connect access to it.';

/**
 * Human copy for a failed credential load. 404 renders the fixed hint;
 * any other failure is a genuine error and surfaces the server message
 * with the token redacted (defensive: a proxy or gateway could echo
 * request data back into the body).
 */
export function credentialsFailureHint(error: unknown, token: string): string {
	if (error instanceof ApiError && error.status === 404) return CREDENTIALS_404_HINT;
	const message = error instanceof Error ? error.message : '';
	return redactToken(message || 'Could not load the install credential.', token);
}
