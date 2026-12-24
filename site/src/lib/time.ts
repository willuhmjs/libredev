/**
 * Shared relative-time presentation for ISO timestamps.
 *
 * Every timestamp on the wire is an ISO 8601 string, but bare ISO strings are
 * hard to scan. This module renders a short relative label ("3 hours ago")
 * while carrying the full ISO timestamp in `title` (hover/assistive text) and
 * `datetime` (machine-readable `<time>` attribute).
 *
 * Honesty rules:
 * - Missing or unparseable values return `null` so callers fall back to the
 *   server's raw string instead of a fabricated time.
 * - Future timestamps (clock skew, next scheduled start) read "in …" rather
 *   than pretending they already happened; small future skew stays "just now".
 * - Beyond a month the label becomes the absolute ISO date rather than
 *   "412 days ago".
 */

export interface FormattedTime {
	/** Short human label, e.g. "3 hours ago", "in 5 minutes", "just now". */
	label: string;
	/** Normalized ISO timestamp for the `<time datetime>` attribute. */
	datetime: string;
	/** Full ISO timestamp for the hover/tooltip title. */
	title: string;
}

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

/** Day counts past this read as an absolute date instead of "N days ago". */
const RELATIVE_DAY_LIMIT = 30;

function pluralize(count: number, unit: string): string {
	return `${count} ${unit}${count === 1 ? '' : 's'}`;
}

function relativeLabel(deltaMs: number): string | null {
	const magnitude = Math.abs(deltaMs);
	if (magnitude < MINUTE_MS) return 'just now';
	const direction = deltaMs > 0 ? 'future' : 'past';
	let phrase: string | null;
	if (magnitude < HOUR_MS) phrase = pluralize(Math.floor(magnitude / MINUTE_MS), 'minute');
	else if (magnitude < DAY_MS) phrase = pluralize(Math.floor(magnitude / HOUR_MS), 'hour');
	else if (Math.floor(magnitude / DAY_MS) < RELATIVE_DAY_LIMIT)
		phrase = pluralize(Math.floor(magnitude / DAY_MS), 'day');
	else phrase = null;
	if (phrase === null) return null;
	return direction === 'future' ? `in ${phrase}` : `${phrase} ago`;
}

/**
 * Format `value` relative to `now`. Returns `null` when there is no honest
 * relative rendering (absent or unparseable input); the caller then shows the
 * raw value. Dates older than a month keep their full ISO date as the label.
 */
export function formatRelativeTime(
	value: string | null | undefined,
	now: Date = new Date()
): FormattedTime | null {
	if (typeof value !== 'string') return null;
	const trimmed = value.trim();
	if (trimmed === '') return null;
	const parsed = new Date(trimmed);
	if (Number.isNaN(parsed.getTime())) return null;
	const iso = parsed.toISOString();
	const label = relativeLabel(parsed.getTime() - now.getTime());
	return { label: label ?? iso.slice(0, 10), datetime: iso, title: iso };
}
