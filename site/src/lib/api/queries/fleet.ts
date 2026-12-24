/**
 * Fleet build-update queries (the `admin/fleet-build-updates` admin
 * monitoring lane). Mirrors the follow pattern in `queries/workspaces.ts`:
 * every stream frame is a wake carrying refetched state (spec 21 section
 * 2.1 rule 1), so frames feed a replace-by-build-id side table and
 * invalidate the shared workspace cache instead of patching it. The
 * stream itself is opened through `openEventStream`, which feature-detects
 * an unmounted route and degrades to `polling`.
 */

import { type QueryClient } from '@tanstack/svelte-query';
import { openEventStream, type StreamHandle, type StreamStatus } from '../stream';
import { authorizationCheckQueryOptions } from './auth';
import { workspaceKeys } from './workspaces';

/** The route this module consumes (server: `realtime::fleet_updates`). */
export const FLEET_BUILD_UPDATES_PATH = '/admin/fleet-build-updates';

export const fleetKeys = {
	all: ['fleet'] as const,
	builds: () => [...fleetKeys.all, 'builds'] as const,
};

/**
 * Gate for the fleet monitoring view. The necessary condition is the
 * type-set `workspace/read` check; the stream itself is the final
 * authority — the route answers the stricter site-scope-only question, so
 * an organization-only admin passes this check yet never receives a
 * frame (the stream reports `polling`, and the view says so honestly).
 */
export const fleetWatchPermissionQueryOptions = (enabled = true) =>
	authorizationCheckQueryOptions({ action: 'read', resource: 'workspace' }, enabled);

/** One refetched build fact as the fleet lane's frame carries it. */
export interface FleetBuildRow {
	buildId: string;
	workspaceId: string;
	workspaceName: string;
	buildNumber: number;
	transition: string;
	jobStatus: string;
	updatedAt: string;
}

const KNOWN_TRANSITIONS = new Set(['start', 'stop', 'delete']);
const KNOWN_JOB_STATUSES = new Set([
	'pending',
	'running',
	'succeeded',
	'canceling',
	'canceled',
	'failed',
]);

/**
 * Parse one fleet frame payload strictly (the server only ever sends
 * wire-vocabulary values; anything else is a contract violation and
 * renders as nothing rather than a half-row). Returns null for invalid
 * payloads, and for frames whose required display facts (build id,
 * workspace name, positive build number, known transition/job status)
 * are missing — those facts always ride the DB-refetched projection.
 */
export function parseFleetBuildFrame(data: string): FleetBuildRow | null {
	let value: Record<string, unknown>;
	try {
		value = JSON.parse(data) as Record<string, unknown>;
	} catch {
		return null;
	}
	const text = (key: string): string =>
		typeof value[key] === 'string' ? (value[key] as string) : '';
	const buildId = text('id');
	const workspaceName = text('workspace_name');
	const transition = text('transition');
	const buildNumber =
		typeof value.build_number === 'number' && value.build_number > 0
			? value.build_number
			: 0;
	const job = value.job;
	const jobStatus =
		job !== null && typeof job === 'object' && typeof (job as Record<string, unknown>).status === 'string'
			? ((job as Record<string, unknown>).status as string)
			: '';
	if (!buildId || !workspaceName || buildNumber === 0) return null;
	if (!KNOWN_TRANSITIONS.has(transition) || !KNOWN_JOB_STATUSES.has(jobStatus)) return null;
	return {
		buildId,
		workspaceId: text('workspace_id'),
		workspaceName,
		buildNumber,
		transition,
		jobStatus,
		updatedAt: text('updated_at'),
	};
}

// ---------------------------------------------------------------------------
// Replace-by-build-id side table (the frame feed's materialized view)
// ---------------------------------------------------------------------------

/** Frames are at-least-once under replace-by-build-id: newest wins. */
const builds = new Map<string, FleetBuildRow>();
const buildListeners = new Set<(rows: FleetBuildRow[]) => void>();

function publishBuilds(): void {
	const rows = fleetBuildRows();
	for (const listener of [...buildListeners]) listener(rows);
}

/** Newest-first snapshot of the observed builds (updated_at desc). */
export function fleetBuildRows(): FleetBuildRow[] {
	return [...builds.values()].sort((left, right) =>
		right.updatedAt.localeCompare(left.updatedAt) || right.buildNumber - left.buildNumber
	);
}

/** Observe snapshot changes; returns the unsubscribe function. */
export function subscribeFleetBuildRows(listener: (rows: FleetBuildRow[]) => void): () => void {
	buildListeners.add(listener);
	listener(fleetBuildRows());
	return () => buildListeners.delete(listener);
}

/** Replace the record of one build (at-least-once idempotent). */
export function applyFleetBuildRow(row: FleetBuildRow): void {
	builds.set(row.buildId, row);
	publishBuilds();
}

/** Drop every observed build (terminal resync: the client refetches). */
export function resetFleetBuildRows(): void {
	if (builds.size === 0) return;
	builds.clear();
	publishBuilds();
}

// ---------------------------------------------------------------------------
// Follow state (module singleton, like the workspace follow)
// ---------------------------------------------------------------------------

let fleetFollowHandle: StreamHandle | null = null;

/**
 * Follow (`follow = true`) or stop the fleet build-update stream. While
 * frames arrive they land in the replace-by-build-id table and invalidate
 * the shared workspace cache (the frames are wakes for the same
 * projections the per-workspace streams feed). A terminal `resync`
 * clears the table — the honest signal to refetch — and re-subscribes
 * from scratch (`openEventStream` owns the reconnect; the persisted
 * cursor makes it an exact resume).
 */
export function followFleetBuildUpdates(queryClient: QueryClient, follow: boolean): void {
	if (!follow) {
		fleetFollowHandle?.close();
		fleetFollowHandle = null;
		resetFleetBuildRows();
		return;
	}
	if (fleetFollowHandle) return;
	const invalidate = () => {
		void queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
	};
	fleetFollowHandle = openEventStream({
		path: FLEET_BUILD_UPDATES_PATH,
		key: FLEET_BUILD_UPDATES_PATH,
		persistCursor: true,
		onFrame: (frame) => {
			const row = parseFleetBuildFrame(frame.data);
			if (row) applyFleetBuildRow(row);
			// Even a frame this client cannot parse is an observed wake:
			// the workspace caches must refetch (rule 1's invalidate,
			// never patch).
			invalidate();
		},
		onResync: () => {
			resetFleetBuildRows();
			invalidate();
		},
	});
}

/** The fleet stream's status (`idle` when not followed). */
export function fleetBuildUpdatesStatus(): StreamStatus {
	return fleetFollowHandle?.status() ?? 'idle';
}
