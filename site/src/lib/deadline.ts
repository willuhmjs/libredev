/**
 * Pure logic for the workspace deadline-extension dialog, mirroring the
 * server rules in `crates/libredev-server/src/workspaces/scheduling.rs`
 * (`validate_extend` and the `extend` handler) so the form fails fast with
 * the same bounds. The server remains authoritative: these checks never
 * replace its 400/409 answers, they only explain them before the request.
 */

/** Server `MIN_TTL_MS`: one minute. */
export const EXTEND_MIN_MS = 60_000;
/** Server `MAX_TTL_MS`: thirty days. */
export const EXTEND_MAX_MS = 30 * 24 * 60 * 60 * 1000;

export type DurationUnit = 'minutes' | 'hours' | 'days';

export const DURATION_UNITS: DurationUnit[] = ['minutes', 'hours', 'days'];

const UNIT_MS: Record<DurationUnit, number> = {
	minutes: 60_000,
	hours: 3_600_000,
	days: 86_400_000,
};

/** Quick-pick durations offered by the dialog. */
export const EXTEND_PRESETS: { label: string; ms: number }[] = [
	{ label: '1 hour', ms: UNIT_MS.hours },
	{ label: '4 hours', ms: 4 * UNIT_MS.hours },
	{ label: '8 hours', ms: 8 * UNIT_MS.hours },
	{ label: '1 day', ms: UNIT_MS.days },
	{ label: '1 week', ms: 7 * UNIT_MS.days },
];

/** Convert a form value to milliseconds; null for non-finite/negative input. */
export function durationToMs(value: number, unit: DurationUnit): number | null {
	if (!Number.isFinite(value) || value <= 0) return null;
	const ms = Math.floor(value * UNIT_MS[unit]);
	return Number.isSafeInteger(ms) ? ms : null;
}

/**
 * Mirror of the server's extend validation. Returns a user-facing error for
 * the first violated rule, or null when the extension would be accepted.
 *
 * - duration must land in 1 minute..30 days (`validate_extend`);
 * - a running workspace without a deadline has nothing to extend
 *   (server: "Workspace shutdown is manual; enable a TTL before extending");
 * - the new deadline must stay at least one minute in the future;
 * - the new deadline may not pass the build's max deadline.
 */
export function validateExtension(input: {
	durationMs: number | null;
	currentDeadlineMs: number | null;
	maxDeadlineMs?: number | null;
	nowMs: number;
}): string | null {
	const { durationMs, currentDeadlineMs, maxDeadlineMs, nowMs } = input;
	if (durationMs === null) return 'Enter a positive duration.';
	if (!Number.isInteger(durationMs)) return 'Duration must be a whole number of milliseconds.';
	if (durationMs < EXTEND_MIN_MS) return 'Extension must be at least one minute.';
	if (durationMs > EXTEND_MAX_MS) return 'Extension must not exceed 30 days.';
	if (currentDeadlineMs === null) {
		return 'This build has no autostop deadline to extend; enable a TTL first.';
	}
	if (!Number.isFinite(currentDeadlineMs)) {
		return 'The current autostop deadline is not a valid timestamp.';
	}
	if (maxDeadlineMs !== null && maxDeadlineMs !== undefined && !Number.isFinite(maxDeadlineMs)) {
		return 'The template maximum is not a valid timestamp.';
	}
	const newDeadline = currentDeadlineMs + durationMs;
	if (!Number.isFinite(newDeadline)) {
		return 'The extended deadline is outside the supported timestamp range.';
	}
	if (newDeadline < nowMs + EXTEND_MIN_MS) {
		return 'The extended deadline must be at least one minute in the future.';
	}
	if (maxDeadlineMs !== null && maxDeadlineMs !== undefined && newDeadline > maxDeadlineMs) {
		return 'The extended deadline exceeds the template maximum for this build.';
	}
	return null;
}

/** Milliseconds left until the deadline from `nowMs`; null when unbounded. */
export function remainingMs(deadlineMs: number | null, nowMs: number): number | null {
	if (deadlineMs === null) return null;
	return deadlineMs - nowMs;
}

/**
 * Explain the deadline state in the dialog body. Only ever names times the
 * server actually served (`deadline_at`, `max_deadline_at`); it never
 * invents a maximum.
 */
export function describeDeadline(
	deadline: string | null | undefined,
	max: string | null | undefined
): string {
	if (!deadline) {
		return 'This build has no autostop deadline; shutdown is manual. Set an auto-stop TTL on the schedule page before extending.';
	}
	const base = `Autostop is scheduled for ${formatInstant(deadline)}.`;
	return max
		? `${base} The template caps this build at ${formatInstant(max)}; extensions stop there.`
		: `${base} This build carries no template maximum.`;
}

/** The previewed new stop time, or null when it cannot be computed yet. */
export function previewNewDeadline(
	deadline: string | null | undefined,
	durationMs: number | null
): string | null {
	if (!deadline || durationMs === null) return null;
	const base = Date.parse(deadline);
	const preview = base + durationMs;
	if (!Number.isFinite(base) || !Number.isFinite(preview)) return null;
	const date = new Date(preview);
	if (!Number.isFinite(date.getTime())) return null;
	return date.toISOString();
}

/** Deterministic UTC rendering (the app displays wire timestamps raw). */
export function formatInstant(iso: string): string {
	return `${iso.slice(0, 16).replace('T', ' ')} UTC`;
}
