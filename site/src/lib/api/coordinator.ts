/** Read-only live mesh-coordinator debug contract. These types are maintained
 * manually until the surface owner registers and generates the new schemas. */
import { api } from './client';

export const COORDINATOR_DEBUG_PATH = '/debug/coordinator';

const SENSITIVE_ENDPOINT_MARKER =
	/token|secret|nonce|credential|password|passwd|private_key|api_key|key|authorization|cookie|ldv_/i;

export type CoordinatorNodeStatus = 'live' | 'lost' | 'unknown';

export interface CoordinatorDebugNode {
	node_id: string;
	status: CoordinatorNodeStatus;
	endpoints: string[];
}

/** An authorized pair, not proof that data is currently flowing. */
export interface CoordinatorDebugTunnel {
	source_node_id: string;
	destination_node_id: string;
}

export interface CoordinatorDebugSnapshot {
	nodes: CoordinatorDebugNode[];
	tunnels: CoordinatorDebugTunnel[];
}

/** Read the deployment-administrator coordinator snapshot. The server answers
 * 401/403 for authentication/authorization and 503 for disabled or unwired mesh. */
export function getCoordinatorDebugSnapshot(): Promise<CoordinatorDebugSnapshot> {
	return api<CoordinatorDebugSnapshot>(COORDINATOR_DEBUG_PATH);
}

/**
 * Defense-in-depth display redaction for a malformed or older upstream payload.
 * The server already performs the authoritative sanitization. URLs are reduced
 * to scheme + host; direct endpoints must remain a host/IP and numeric port.
 */
export function coordinatorEndpointLabel(endpoint: string): string {
	const trimmed = endpoint.trim();
	if (!trimmed) return '[redacted]';

	try {
		if (trimmed.includes('://')) {
			const parsed = new URL(trimmed);
			return parsed.host &&
				!parsed.host.includes('%') &&
				!SENSITIVE_ENDPOINT_MARKER.test(parsed.host)
				? `${parsed.protocol}//${parsed.host}`
				: '[redacted]';
		}

		const withoutSuffix = trimmed.split(/[?#]/, 1)[0] ?? '';
		const at = withoutSuffix.lastIndexOf('@');
		const host = at === -1 ? withoutSuffix : withoutSuffix.slice(at + 1);
		if (host.includes('%') || SENSITIVE_ENDPOINT_MARKER.test(host)) return '[redacted]';
		const direct = /^(?:\[[0-9A-Fa-f:.%_-]+\]|[A-Za-z0-9._-]+):([0-9]+)$/.exec(host);
		if (!direct) return '[redacted]';
		const port = Number(direct[1]);
		return Number.isInteger(port) && port >= 0 && port <= 65_535 ? host : '[redacted]';
	} catch {
		return '[redacted]';
	}
}
