import { ApiError } from './api/client';
import type {
	DausResponse,
	InsightsWindow,
	TemplateInsightsResponse,
	UserActivityResponse,
	UserLatencyResponse,
	UserStatusCountsResponse,
} from './api/insights';
import type { InsightsSummary } from './api/types.gen';

export const INSIGHTS_DAY_MS = 86_400_000;
export const DEFAULT_INSIGHTS_DAYS = 30;
export const MAX_INSIGHTS_DAYS = 365;

export interface InsightsFilters {
	organizationId?: string;
	templateIds?: string[];
}

/** Build a rolling window without asking the server to aggregate anything. */
export function makeInsightsWindow(
	days = DEFAULT_INSIGHTS_DAYS,
	end = new Date()
): InsightsWindow {
	const width = Math.max(1, Math.trunc(days));
	return {
		startTime: new Date(end.getTime() - width * INSIGHTS_DAY_MS).toISOString(),
		endTime: end.toISOString(),
	};
}

/** Apply only the filters supported by the report client, removing stale ones. */
export function withInsightsFilters(
	window: InsightsWindow,
	filters: InsightsFilters
): InsightsWindow {
	const organizationId = filters.organizationId?.trim() || undefined;
	const templateIds = [
		...new Set((filters.templateIds ?? []).map((id) => id.trim()).filter(Boolean)),
	];
	const result: InsightsWindow = {
		startTime: window.startTime,
		endTime: window.endTime,
	};
	if (organizationId) result.organizationId = organizationId;
	if (templateIds.length > 0) result.templateIds = templateIds;
	return result;
}

export function parseTemplateIds(value: string): string[] {
	return [...new Set(value.split(',').map((id) => id.trim()).filter(Boolean))];
}

function dateInput(value: string, endOfDay = false): Date | null {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
	const date = new Date(`${value}T${endOfDay ? '23:59:59.999' : '00:00:00.000'}Z`);
	if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== value) return null;
	return date;
}

/** Parse the UTC date inputs used by the monitoring filter form. */
export function parseInsightsWindow(startDate: string, endDate: string): InsightsWindow | null {
	const start = dateInput(startDate);
	const end = dateInput(endDate, true);
	if (
		!start ||
		!end ||
		end.getTime() < start.getTime() ||
		end.getTime() - start.getTime() > MAX_INSIGHTS_DAYS * INSIGHTS_DAY_MS
	) {
		return null;
	}
	return { startTime: start.toISOString(), endTime: end.toISOString() };
}

export function insightsPermissionDenied(error: unknown): boolean {
	return error instanceof ApiError && error.status === 403;
}

export function insightsErrorMessage(error: unknown, fallback = 'Could not load this report.'): string {
	return error instanceof Error ? error.message : fallback;
}

export function hasUsageData(data?: InsightsSummary): boolean {
	return Boolean(data && (data.active_user_count > 0 || data.workspace_count > 0));
}

export function hasDauData(data?: DausResponse): boolean {
	return Boolean(data?.entries.some((entry) => entry.amount > 0));
}

// Rows with a NULL user are recorded sessions with an unknown end user
// (0054): real activity, so they keep the report in the data state.
export function hasUserActivityData(data?: UserActivityResponse): boolean {
	return Boolean(data && data.report.users.length > 0);
}

export function hasLatencyData(data?: UserLatencyResponse): boolean {
	return Boolean(data && data.report.users.length > 0);
}

export function hasTemplateInsightsData(data?: TemplateInsightsResponse): boolean {
	const report = data?.report;
	return Boolean(
		report &&
			(report.active_users > 0 ||
				report.usage_total_seconds > 0 ||
				report.apps_usage.length > 0 ||
				report.parameters_usage.length > 0 ||
				data?.interval_reports?.some((interval) => interval.active_users > 0))
	);
}

export interface StatusCountRow {
	status: string;
	date: string;
	count: number;
}

/** Flatten the server's status map for a table; no counts are recomputed. */
export function statusCountRows(data?: UserStatusCountsResponse): StatusCountRow[] {
	return Object.entries(data?.status_counts ?? {}).flatMap(([status, counts]) =>
		counts.map((entry) => ({ status, date: entry.date, count: entry.count }))
	);
}

export function hasStatusCountData(data?: UserStatusCountsResponse): boolean {
	return statusCountRows(data).some((entry) => entry.count > 0);
}

export function formatLatencyMs(value: number): string {
	return Number.isFinite(value) && value >= 0 ? `${value.toFixed(1)} ms` : '—';
}

/**
 * NULL end-user attribution (connection-audit migration 0054).
 *
 * Connection-audit rows carry the *end user* resolved only from a
 * server-side attach grant. After 0054 that identity is nullable: `null`
 * means "unknown end user" and must never be replaced by the workspace
 * owner (or any other id) anywhere in the report stack. The per-user
 * reports (`user-activity`, `user-latency`) are the only reports whose
 * semantics have a per-user grouping, so they are the only ones that may
 * show an explicit `Unknown user` bucket. Count-style reports (usage
 * `active_user_count`, DAU series, template `active_users`) never gain such
 * a bucket — a NULL simply is not counted, which the server already does.
 *
 * Same contract as the connection-log site mirror
 * (`site/src/lib/api/connection-log.ts`): `user_id: string | null` passes
 * through the API layer unchanged, unknown rows are auditor/site-scope-only,
 * and no display path falls back to `workspace_owner` (or any other id).
 */

/** Explicit label for the unknown end-user bucket. */
export const UNKNOWN_INSIGHTS_USER_LABEL = 'Unknown user';

/**
 * Honest subtitle for a NULL-user row. It states the absence of
 * attribution instead of fabricating an identity.
 */
export const UNKNOWN_INSIGHTS_USER_NOTE = 'No end-user attribution';

/**
 * Disclosure shown alongside per-user reports that include unknown rows.
 * Unknown rows are auditor/site-scope-only; a member without that read
 * authority receives a 403 (a permission state), never a re-attributed row.
 */
export const UNKNOWN_INSIGHTS_VISIBILITY_NOTE =
	'Sessions with unknown end users are grouped under the Unknown user bucket and are shown only to auditor/site read scopes; they are never attributed to a workspace owner.';

/** Minimal shape both `UserActivity` and `UserLatency` satisfy. */
export interface InsightsUserRow {
	user_id: string | null;
	username: string | null;
}

/** A row with no end-user attribution (unknown end user). */
export function isUnknownInsightsUser(user: InsightsUserRow): boolean {
	return user.user_id === null;
}

/** Display label: the explicit unknown bucket, or the recorded username. */
export function insightsUserLabel(user: InsightsUserRow): string {
	if (user.user_id === null) return UNKNOWN_INSIGHTS_USER_LABEL;
	return user.username || user.user_id;
}

/**
 * A stable, non-null `#each` key. Named rows key on `user_id`; unknown rows
 * key on their position so several unknown rows never collide on `null`.
 */
export function insightsUserKey(user: InsightsUserRow, index: number): string {
	return user.user_id ?? `unknown-user:${index}`;
}

/** True when a report contains at least one unknown end-user row. */
export function hasUnknownInsightsUsers(users: InsightsUserRow[]): boolean {
	return users.some(isUnknownInsightsUser);
}
