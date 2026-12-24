import type {
	AgentConnectionTiming,
	AgentScriptTiming,
	BuildTimings,
	ProvisionerTiming,
} from './api/build-timings';

export interface TimelineBounds {
	start: Date;
	end: Date;
}

export interface TimelineEntry {
	id: string;
	kind: 'provisioner' | 'script' | 'connection';
	label: string;
	stage: string;
	startedAt: Date;
	endedAt: Date;
	durationMs: number;
	status?: string;
	exitCode?: number | null;
	agentId?: string;
	agentName?: string;
	resource?: string;
	action?: string;
	source?: string;
}

function validRange(startedAt: string, endedAt: string): { start: Date; end: Date } | null {
	const start = new Date(startedAt);
	const end = new Date(endedAt);
	if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || end < start) return null;
	return { start, end };
}

function entryDuration(start: Date, end: Date): number {
	return Math.max(0, end.getTime() - start.getTime());
}

/**
 * Build timeline entries in chronological order. As in the reference UI,
 * only start-script runs belong to the build; stop/cron runs can happen much
 * later. If an agent reports the same script more than once, the latest run
 * per agent/display name wins.
 */
export function buildTimelineEntries(timings: BuildTimings): TimelineEntry[] {
	const entries: TimelineEntry[] = [];
	timings.provisioner_timings.forEach((timing: ProvisionerTiming, index) => {
		const range = validRange(timing.started_at, timing.ended_at);
		if (!range) return;
		entries.push({
			id: `provisioner:${timing.job_id}:${timing.stage}:${timing.started_at}:${index}`,
			kind: 'provisioner',
			label: timing.resource || timing.action || timing.stage,
			stage: timing.stage,
			startedAt: range.start,
			endedAt: range.end,
			durationMs: entryDuration(range.start, range.end),
			resource: timing.resource,
			action: timing.action,
			source: timing.source,
		});
	});

	const latestScripts = new Map<string, AgentScriptTiming>();
	[...timings.agent_script_timings]
		.sort((left, right) => Date.parse(right.started_at) - Date.parse(left.started_at))
		.forEach((timing) => {
			if (timing.stage !== 'start' || !validRange(timing.started_at, timing.ended_at)) return;
			const key = `${timing.workspace_agent_id}:${timing.display_name}`;
			if (!latestScripts.has(key)) latestScripts.set(key, timing);
		});
	for (const timing of latestScripts.values()) {
		const range = validRange(timing.started_at, timing.ended_at);
		if (!range) continue;
		entries.push({
			id: `script:${timing.workspace_agent_id}:${timing.display_name}:${timing.started_at}`,
			kind: 'script',
			label: timing.display_name,
			stage: timing.stage,
			startedAt: range.start,
			endedAt: range.end,
			durationMs: entryDuration(range.start, range.end),
			status: timing.status,
			exitCode: timing.exit_code,
			agentId: timing.workspace_agent_id,
			agentName: timing.workspace_agent_name,
		});
	}

	timings.agent_connection_timings.forEach((timing: AgentConnectionTiming) => {
		const range = validRange(timing.started_at, timing.ended_at);
		if (!range) return;
		entries.push({
			id: `connection:${timing.workspace_agent_id}`,
			kind: 'connection',
			label: `${timing.workspace_agent_name} connection`,
			stage: timing.stage,
			startedAt: range.start,
			endedAt: range.end,
			durationMs: entryDuration(range.start, range.end),
			agentId: timing.workspace_agent_id,
			agentName: timing.workspace_agent_name,
		});
	});

	return entries.sort(
		(left, right) =>
			left.startedAt.getTime() - right.startedAt.getTime() ||
			left.endedAt.getTime() - right.endedAt.getTime() ||
			left.id.localeCompare(right.id)
	);
}

export function timelineBounds(entries: readonly TimelineEntry[]): TimelineBounds | null {
	if (entries.length === 0) return null;
	let start = entries[0].startedAt.getTime();
	let end = entries[0].endedAt.getTime();
	for (const entry of entries.slice(1)) {
		start = Math.min(start, entry.startedAt.getTime());
		end = Math.max(end, entry.endedAt.getTime());
	}
	return { start: new Date(start), end: new Date(end) };
}

export function timelinePosition(
	entry: TimelineEntry,
	bounds: TimelineBounds
): { left: number; width: number } {
	const total = bounds.end.getTime() - bounds.start.getTime();
	if (total <= 0) return { left: 0, width: 0 };
	const left = ((entry.startedAt.getTime() - bounds.start.getTime()) / total) * 100;
	const width = (entry.durationMs / total) * 100;
	return {
		left: Math.max(0, Math.min(100, left)),
		width: Math.max(0, Math.min(100 - Math.max(0, left), width)),
	};
}

export function formatDuration(durationMs: number): string {
	if (!Number.isFinite(durationMs) || durationMs <= 0) return '0 ms';
	if (durationMs < 1_000) return `${Math.round(durationMs)} ms`;
	if (durationMs < 60_000) {
		const seconds = durationMs / 1_000;
		return `${Number.isInteger(seconds) ? seconds : seconds.toFixed(1)} s`;
	}
	const totalSeconds = Math.round(durationMs / 1_000);
	const minutes = Math.floor(totalSeconds / 60);
	const seconds = totalSeconds % 60;
	return seconds === 0 ? `${minutes} min` : `${minutes} min ${seconds} s`;
}
