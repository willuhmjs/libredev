/**
 * Deployment health settings: the muted (dismissed) health sections behind
 * the System Health mute controls (`GET/PUT /debug/health/settings`).
 * Reads require the site-scoped deployment read grant, writes the update
 * grant. The server persists the list as one document; each report then
 * marks the listed sections `dismissed` at serve time, so unmuting needs
 * no rebuild.
 *
 * The DTO is hand-declared here (not in the pruned `types.gen.ts`) until
 * the next `xtask openapi --write` regeneration publishes `HealthSettings`
 * into the snapshot; `HealthSection` is the generated vocabulary.
 */

import { api } from './client';
import type { HealthReport, HealthSection, HealthSectionReport } from './types.gen';

/** Mute list document (`healthsdk.HealthSettings` counterpart). */
export interface HealthSettings {
	/** Sections whose warnings operators have muted; empty when unset. */
	dismissed_sections: HealthSection[];
}

/** `GET /debug/health/settings`: the current mute list. */
export function getHealthSettings(): Promise<HealthSettings> {
	return api<HealthSettings>('/debug/health/settings');
}

/**
 * `PUT /debug/health/settings`: replace the whole mute list. Unmuting is
 * just omitting the section; unknown section names are rejected with a
 * validation envelope.
 */
export function updateHealthSettings(settings: HealthSettings): Promise<HealthSettings> {
	return api<HealthSettings>('/debug/health/settings', {
		method: 'PUT',
		body: settings,
	});
}

/**
 * `GET /health?force=true`: rebuild the report past the server-side cache,
 * re-running every active probe (the access-surface echo rounds and the
 * `/healthz` dial included) and returning the fresh report in the response.
 */
export function getHealthReport(force = false): Promise<HealthReport> {
	return api<HealthReport>(force ? '/health?force=true' : '/health');
}

/**
 * Stable, LibreDev-owned probe failure carried on a section's `failure`
 * detail: `code` is the contract (LWS01…, LAU01…), the rest is diagnostic
 * and sanitized server-side.
 */
export interface HealthProbeFailure {
	code: string;
	stage: string;
	round: number | null;
	status: number | null;
	detail: string | null;
}

/** Summary of one `websocket` section: the echo rounds through the access URL. */
export interface WebsocketProbeSummary {
	reachable: boolean;
	upgraded: boolean;
	roundsCompleted: number;
	roundsPlanned: number;
	roundRttMs: number[];
	failure: HealthProbeFailure | null;
}

/** Summary of one `access_url` section: the bounded `/healthz` dial. */
export interface AccessUrlProbeSummary {
	reachable: boolean;
	status: number | null;
	latencyMs: number | null;
	bodyBytes: number | null;
	bodyTruncated: boolean;
	failure: HealthProbeFailure | null;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
	return typeof value === 'object' && value !== null && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: undefined;
}

function readFailure(value: unknown): HealthProbeFailure | null {
	const record = asRecord(value);
	if (!record || typeof record.code !== 'string') return null;
	return {
		code: record.code,
		stage: typeof record.stage === 'string' ? record.stage : '',
		round: typeof record.round === 'number' ? record.round : null,
		status: typeof record.status === 'number' ? record.status : null,
		detail: typeof record.detail === 'string' ? record.detail : null,
	};
}

function readNumber(value: unknown): number | null {
	return typeof value === 'number' ? value : null;
}

/**
 * Extract the `websocket` section's echo-round summary from the flattened
 * section payload; `undefined` for any other section or a payload missing
 * the probe keys (a server older than the probes never renders a summary).
 */
export function websocketProbeSummary(
	section: HealthSectionReport
): WebsocketProbeSummary | undefined {
	if (section.section !== 'websocket') return undefined;
	const record = section as unknown as Record<string, unknown>;
	if (typeof record.reachable !== 'boolean' || typeof record.rounds_planned !== 'number') {
		return undefined;
	}
	return {
		reachable: record.reachable,
		upgraded: record.upgraded === true,
		roundsCompleted: readNumber(record.rounds_completed) ?? 0,
		roundsPlanned: record.rounds_planned,
		roundRttMs: Array.isArray(record.round_rtt_ms)
			? record.round_rtt_ms.filter((ms): ms is number => typeof ms === 'number')
			: [],
		failure: readFailure(record.failure),
	};
}

/**
 * Extract the `access_url` section's `/healthz` summary from the
 * flattened section payload; `undefined` for any other section or a
 * payload missing the probe keys.
 */
export function accessUrlProbeSummary(
	section: HealthSectionReport
): AccessUrlProbeSummary | undefined {
	if (section.section !== 'access_url') return undefined;
	const record = section as unknown as Record<string, unknown>;
	if (typeof record.reachable !== 'boolean') return undefined;
	return {
		reachable: record.reachable,
		status: readNumber(record.status),
		latencyMs: readNumber(record.latency_ms),
		bodyBytes: readNumber(record.body_bytes),
		bodyTruncated: record.body_truncated === true,
		failure: readFailure(record.failure),
	};
}
