import { api } from './client';
import type { App, AppOpenIn, AppSharingLevel, JsonValue } from './types.gen';

/** Healthcheck declaration accepted by the app registration and PATCH routes. */
export interface HealthcheckBody {
	url: string;
	interval_ms?: number | null;
	threshold?: number | null;
}

/**
 * Agent-declared registration body (`POST /agents/{agent_id}/apps`).
 *
 * This is a handwritten mirror of the server's local `RegisterBody`; the
 * generated catalog does not currently expose that request DTO. In
 * particular, sharing is deliberately not a registration field. The server
 * applies sharing through `UpdateBody` after registration.
 */
export interface RegisterBody {
	slug: string;
	display_name?: string | null;
	icon?: string | null;
	command?: string | null;
	url?: string | null;
	external?: boolean;
	subdomain?: boolean;
	healthcheck?: HealthcheckBody | null;
	headers?: JsonValue;
	tooltip?: string | null;
	hidden?: boolean;
	open_in?: AppOpenIn | null;
}

/**
 * User-managed app patch (`PATCH /agents/{agent_id}/apps/{slug}`).
 * Omitted fields retain their stored values. `group: null` is the explicit
 * clear-group operation; an empty string is a display value, not the clear
 * operation. As with the Rust `Option` fields, null on the other optional
 * fields is accepted by Serde but means no update.
 */
export interface UpdateBody {
	display_name?: string | null;
	icon?: string | null;
	share_level?: AppSharingLevel | null;
	healthcheck?: HealthcheckBody | null;
	open_in?: AppOpenIn | null;
	hidden?: boolean | null;
	tooltip?: string | null;
	group?: string | null;
	enabled?: boolean | null;
}

/** Descriptive aliases for consumers that prefer resource-qualified names. */
export type AppRegisterBody = RegisterBody;
export type AppUpdateBody = UpdateBody;
export type AppResponse = App;
export interface AppsResponse {
	apps: App[];
}

function appsPath(agentId: string): string {
	return `/agents/${encodeURIComponent(agentId)}/apps`;
}

function appPath(agentId: string, slug: string): string {
	return `${appsPath(agentId)}/${encodeURIComponent(slug)}`;
}

/** `GET /agents/{agent_id}/apps`: the server's `{ apps }` visibility envelope. */
export async function listApps(agentId: string): Promise<App[]> {
	const body = await api<AppsResponse>(appsPath(agentId));
	return body.apps;
}

/** `POST /agents/{agent_id}/apps`: register or re-declare one app. */
export function createApp(agentId: string, input: RegisterBody): Promise<App> {
	return api<App>(appsPath(agentId), { method: 'POST', body: input });
}

/** Alias matching the server handler's registration terminology. */
export const registerApp = createApp;

/** `GET /agents/{agent_id}/apps/{slug}`: the full management detail row. */
export function getApp(agentId: string, slug: string): Promise<App> {
	return api<App>(appPath(agentId, slug));
}

/** `PATCH /agents/{agent_id}/apps/{slug}`: update only the supplied fields. */
export function updateApp(agentId: string, slug: string, input: UpdateBody): Promise<App> {
	return api<App>(appPath(agentId, slug), { method: 'PATCH', body: input });
}

/** `DELETE /agents/{agent_id}/apps/{slug}`: soft-unregister one app. */
export function deleteApp(agentId: string, slug: string): Promise<void> {
	return api<void>(appPath(agentId, slug), { method: 'DELETE' });
}

/** Signed proxy grant for one wildcard app host (`POST /apps/host-token`). */
export interface AppHostToken {
	host_token: string;
}

/**
 * Mint the proxy-facing host grant for one app host (spec 09 "App tokens").
 * The caller authenticates with the dashboard session; the server re-checks
 * the app's sharing level and the workspace `connect` gate before signing,
 * and the grant is bound to the exact host, so this never widens access.
 */
export function mintAppHostToken(host: string): Promise<AppHostToken> {
	return api<AppHostToken>('/apps/host-token', { method: 'POST', body: { host } });
}
