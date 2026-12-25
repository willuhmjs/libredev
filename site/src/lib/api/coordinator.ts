/** Read-only live mesh-coordinator debug contract. These types are maintained
 * manually until the surface owner registers and generates the new schemas. */
import { api } from './client';

export const COORDINATOR_DEBUG_PATH = '/debug/coordinator';

// Keep in sync with SENSITIVE_ENDPOINT_MARKERS in
// crates/libredev-mesh/src/coordinator.rs. Schemes, authorities, and hostnames
// all use this same case-insensitive substring policy.
const SENSITIVE_ENDPOINT_MARKERS = [
	'token',
	'secret',
	'nonce',
	'credential',
	'password',
	'passwd',
	'private_key',
	'api_key',
	'key',
	'authorization',
	'cookie',
	'ldv_',
] as const;
// Keep in sync with valid_endpoint_scheme in
// crates/libredev-mesh/src/coordinator.rs.
const VALID_ENDPOINT_SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*$/;

function hasSensitiveEndpointMarker(value: string): boolean {
	const lowercase = value.toLowerCase();
	return SENSITIVE_ENDPOINT_MARKERS.some((marker) => lowercase.includes(marker));
}

function validEndpointScheme(scheme: string): boolean {
	return VALID_ENDPOINT_SCHEME.test(scheme) && !hasSensitiveEndpointMarker(scheme);
}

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
		const schemeEnd = trimmed.indexOf('://');
		if (schemeEnd !== -1) {
			// Validate the input spelling as well as the WHATWG-normalized protocol.
			// This keeps the server's scheme grammar/marker policy authoritative even
			// though URL normalizes case and default ports in the returned label.
			if (!validEndpointScheme(trimmed.slice(0, schemeEnd))) return '[redacted]';
			const parsed = new URL(trimmed);
			const parsedScheme = parsed.protocol.slice(0, -1);
			return parsed.host &&
				!parsed.host.includes('%') &&
				!hasSensitiveEndpointMarker(parsed.host) &&
				validEndpointScheme(parsedScheme)
				? `${parsed.protocol}//${parsed.host}`
				: '[redacted]';
		}

		const withoutSuffix = trimmed.split(/[?#]/, 1)[0] ?? '';
		const at = withoutSuffix.lastIndexOf('@');
		const host = at === -1 ? withoutSuffix : withoutSuffix.slice(at + 1);
		if (host.includes('%') || hasSensitiveEndpointMarker(host)) return '[redacted]';
		const direct = /^(?:\[[0-9A-Fa-f:.%_-]+\]|[A-Za-z0-9._-]+):([0-9]+)$/.exec(host);
		if (!direct) return '[redacted]';
		const port = Number(direct[1]);
		return Number.isInteger(port) && port >= 0 && port <= 65_535 ? host : '[redacted]';
	} catch {
		return '[redacted]';
	}
}
