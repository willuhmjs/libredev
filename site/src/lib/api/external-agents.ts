/**
 * External (physical-machine / VM) agent install-credential API against
 * the delivered server module
 * `crates/libredev-server/src/workspaces/external_agent.rs`:
 *
 *   GET /workspaces/{id}/external-agent/{name}/credentials
 *       200 { command, agent_token? , identity_provider? } (Cache-Control: no-store)
 *       404 invisible workspace, no external agent, unknown name, or a connect
 *           denial. The fixed existence-hiding 404 carries no prose.
 *       400 an authorized caller receives a clear missing/unsupported provider
 *           configuration error; no token is returned on that path.
 *
 * Token authentication returns secret material. Identity authentication returns
 * only a token-free command and its non-secret provider declaration.
 */

import { api } from './client';
import type { ExternalAgentIdentityProvider } from '../external-agent';

/** 200 body of the credentials route. Only token authentication carries a secret. */
export interface ExternalAgentCredentials {
	/** Copy-paste install command for the declared platform. */
	command: string;
	/** Agent bearer token for legacy token authentication; absent for identity. */
	agent_token?: string;
	/** Exact cloud provider for token-free instance-identity commands. */
	identity_provider?: ExternalAgentIdentityProvider;
}

/** Route path for one agent's install credential (both segments escaped). */
export function externalAgentCredentialsPath(workspaceId: string, agentName: string): string {
	return `/workspaces/${encodeURIComponent(workspaceId)}/external-agent/${encodeURIComponent(agentName)}/credentials`;
}

/**
 * `GET /workspaces/{id}/external-agent/{name}/credentials`. Requires the
 * workspace `connect` permission (and a `connection:use`-scope token);
 * access denials reject with a 404 `ApiError`. Authorized configuration
 * errors remain visible so the panel can explain them.
 */
export function getExternalAgentCredentials(
	workspaceId: string,
	agentName: string,
	fetch?: typeof globalThis.fetch
): Promise<ExternalAgentCredentials> {
	return api<ExternalAgentCredentials>(externalAgentCredentialsPath(workspaceId, agentName), {
		method: 'GET',
		fetch,
	});
}
