import { api } from './client';
import type { JsonValue } from './types.gen';

export type RegionHealthStatus = 'ok' | 'warning' | 'error' | 'unknown';

export interface RegionHealth {
	status: RegionHealthStatus;
	warnings: string[];
	connected_peers: number | null;
	expected_peers: number | null;
}

/** Browser-safe region projection. App URLs are bases, not app instances. */
export interface Region {
	id: string;
	name: string;
	display_name: string;
	icon_url: string;
	healthy: boolean;
	path_app_url: string;
	wildcard_hostname: string;
	subdomain_app_url: string | null;
	/** Optional for compatibility with older region projections. */
	token_handler_allowlist?: string[];
	code: string;
	health: RegionHealth;
}

export interface RegionsResponse {
	regions: Region[];
}

export interface DeploymentOption {
	name: string;
	type: string;
	value: JsonValue;
	description: string;
	redacted: boolean;
}

export interface DeploymentConfig {
	read_only: boolean;
	config: Record<string, JsonValue>;
	options: DeploymentOption[];
}

export interface WorkspaceConnectionLatencyMs {
	p50: number | null;
	p95: number | null;
}

export interface WorkspaceDeploymentStats {
	pending: number;
	building: number;
	running: number;
	failed: number;
	stopped: number;
	status_counts: Record<string, number>;
	connection_latency_ms: WorkspaceConnectionLatencyMs;
	rx_bytes: number | null;
	tx_bytes: number | null;
	traffic_partial: boolean;
}

export interface SessionCountApp {
	count: number;
	display_name: string;
	family: string | null;
	icon: string | null;
}

export interface SessionCountDeploymentStats {
	apps: Record<string, SessionCountApp>;
	ssh: number;
	reconnecting_pty: number;
	workspace_app: number;
	port_forwarding: number;
	tunnel: number;
	total: number;
}

export interface DeploymentStats {
	aggregated_from: string;
	collected_at: string;
	next_update_at: string;
	workspaces: WorkspaceDeploymentStats;
	session_count: SessionCountDeploymentStats;
	degraded: boolean;
	warnings: string[];
}

export interface SshConfigResponse {
	hostname_prefix: string;
	hostname_suffix: string;
	ssh_config_options: Record<string, string>;
}

export async function listRegions(): Promise<Region[]> {
	const response = await api<RegionsResponse>('/regions');
	return response.regions;
}

export function getDeploymentConfig(): Promise<DeploymentConfig> {
	return api<DeploymentConfig>('/deployment/config');
}

export function getDeploymentStats(): Promise<DeploymentStats> {
	return api<DeploymentStats>('/deployment/stats');
}

export function getDeploymentSshConfig(): Promise<SshConfigResponse> {
	return api<SshConfigResponse>('/deployment/ssh');
}

/** Reference-SDK-style alias. */
export const getDeploymentSSHConfig = getDeploymentSshConfig;
