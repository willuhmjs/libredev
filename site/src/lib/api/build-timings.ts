import { api } from './client';

export interface ProvisionerTiming {
	job_id: string;
	started_at: string;
	ended_at: string;
	stage: string;
	source: string;
	action: string;
	resource: string;
}

export interface AgentScriptTiming {
	started_at: string;
	ended_at: string;
	exit_code: number | null;
	stage: string;
	status: string;
	display_name: string;
	workspace_agent_id: string;
	workspace_agent_name: string;
}

export interface AgentConnectionTiming {
	started_at: string;
	ended_at: string;
	stage: string;
	workspace_agent_id: string;
	workspace_agent_name: string;
}

export interface BuildTimings {
	provisioner_timings: ProvisionerTiming[];
	agent_script_timings: AgentScriptTiming[];
	agent_connection_timings: AgentConnectionTiming[];
}

/** `GET /builds/{id}/timings`, authorized by the parent workspace. */
export function getBuildTimings(buildId: string): Promise<BuildTimings> {
	return api<BuildTimings>(`/builds/${encodeURIComponent(buildId)}/timings`);
}

/** `GET /workspaces/{id}/timings`, for the workspace's latest build. */
export function getWorkspaceTimings(workspaceId: string): Promise<BuildTimings> {
	return api<BuildTimings>(`/workspaces/${encodeURIComponent(workspaceId)}/timings`);
}
