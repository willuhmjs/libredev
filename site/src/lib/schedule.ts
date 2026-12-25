export const MIN_TTL_MS = 60_000;
export const MAX_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;

const FIELDS = [
	{ name: 'minute', min: 0, max: 59 },
	{ name: 'hour', min: 0, max: 23 },
	{ name: 'day of month', min: 1, max: 31 },
	{ name: 'month', min: 1, max: 12 },
	{ name: 'day of week', min: 0, max: 7 },
] as const;

function parseValue(raw: string, field: (typeof FIELDS)[number]): number {
	if (!/^\d+$/.test(raw)) {
		throw new Error(`Invalid ${field.name} value “${raw}” in the autostart schedule.`);
	}
	const value = Number(raw);
	if (value < field.min || value > field.max) {
		throw new Error(
			`The ${field.name} value ${value} must be between ${field.min} and ${field.max}.`
		);
	}
	return value;
}

function validateField(raw: string, field: (typeof FIELDS)[number]): void {
	for (const item of raw.split(',')) {
		if (!item) throw new Error(`The ${field.name} field contains an empty list item.`);
		const parts = item.split('/');
		if (parts.length > 2) throw new Error(`Invalid ${field.name} step in “${item}”.`);
		const [base, rawStep] = parts;
		if (rawStep !== undefined && (!/^\d+$/.test(rawStep) || Number(rawStep) === 0)) {
			throw new Error(`The ${field.name} step must be a positive whole number.`);
		}
		if (base === '*') continue;
		const range = base.split('-');
		if (range.length > 2 || range.some((value) => !value)) {
			throw new Error(`Invalid ${field.name} range in “${item}”.`);
		}
		const start = parseValue(range[0], field);
		const end = range.length === 2 ? parseValue(range[1], field) : start;
		if (start > end) throw new Error(`The ${field.name} range starts after it ends.`);
	}
}

/**
 * Mirror the server's five-field UTC cron shape and normalize whitespace.
 * Empty input is returned as empty so callers can map it to a null schedule.
 */
export function normalizeAutostartCron(value: string): string {
	const normalized = value.trim().split(/\s+/).filter(Boolean).join(' ');
	if (!normalized) return '';
	const fields = normalized.split(' ');
	if (fields.length !== FIELDS.length) {
		throw new Error(
			'Autostart must be a five-field cron expression: minute hour day month weekday.'
		);
	}
	fields.forEach((field, index) => validateField(field, FIELDS[index]));
	return normalized;
}

/** Convert positive hours to the server's whole-minute, bounded TTL shape. */
export function ttlHoursToMs(value: string): number {
	const hours = Number(value.trim());
	if (!value.trim() || !Number.isFinite(hours) || hours <= 0) {
		throw new Error('Autostop TTL must be a positive number of hours.');
	}
	const milliseconds = Math.round(hours * HOUR_MS);
	const truncated = Math.floor(milliseconds / MIN_TTL_MS) * MIN_TTL_MS;
	if (truncated < MIN_TTL_MS) {
		throw new Error('Autostop TTL must be at least one minute.');
	}
	if (truncated > MAX_TTL_MS) {
		throw new Error('Autostop TTL must not exceed 30 days (720 hours).');
	}
	return truncated;
}

export type ScheduleTtlMode = 'inherit' | 'disabled' | 'enabled';

/** Preserve the stored TTL's three distinct policy states in the form model. */
export function autostopModeForTtl(ttlMs: number | null | undefined): ScheduleTtlMode {
	if (ttlMs === null || ttlMs === undefined) return 'inherit';
	return ttlMs === 0 ? 'disabled' : 'enabled';
}

/**
 * Convert the tri-state form model to its wire value: null inherits the
 * template, zero explicitly disables autostop, and a positive duration enables it.
 */
export function scheduleTtlMs(mode: ScheduleTtlMode, hours: string): number | null {
	if (mode === 'inherit') return null;
	if (mode === 'disabled') return 0;
	return ttlHoursToMs(hours);
}

export interface ScheduleTtlUpdate {
	ttl_ms?: number | null;
}

/**
 * Build only the TTL portion of a sparse merge document. Unchanged inheritance
 * is omitted (preserve), while deliberately selecting inheritance after an
 * override sends null (clear). Zero and positive durations remain distinct.
 */
export function buildScheduleTtlUpdate(
	mode: ScheduleTtlMode,
	hours: string,
	initialTtlMs: number | null | undefined
): ScheduleTtlUpdate {
	const nextTtlMs = scheduleTtlMs(mode, hours);
	const initialMode = autostopModeForTtl(initialTtlMs);
	if (mode === initialMode && (mode !== 'enabled' || nextTtlMs === initialTtlMs)) {
		return {};
	}
	return { ttl_ms: nextTtlMs };
}

/** Extract the optional CRON_TZ prefix, defaulting to UTC. */
export function scheduleTimezone(schedule: string, fallback = 'UTC'): string {
	const match = schedule.match(/^CRON_TZ=(\S+)\s+/);
	return match?.[1] || fallback;
}

/** Remove an existing timezone prefix before validating the cron fields. */
export function withoutScheduleTimezone(schedule: string): string {
	return schedule.replace(/^CRON_TZ=\S+\s+/, '');
}

/** Attach an IANA timezone to a five-field cron expression. */
export function withScheduleTimezone(schedule: string, timezone: string): string {
	const zone = timezone.trim();
	if (!zone) throw new Error('Enter an IANA timezone.');
	const cron = normalizeAutostartCron(withoutScheduleTimezone(schedule));
	if (!cron) throw new Error('Enter a cron expression or turn off automatic start.');
	return `CRON_TZ=${zone} ${cron}`;
}

/** Build the daily quiet-hours cron from an HH:mm local start time. */
export function quietHoursCron(time: string, timezone: string): string {
	const match = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(time);
	if (!match) throw new Error('Quiet hours start time must use HH:mm format.');
	const zone = timezone.trim();
	if (!zone) throw new Error('Enter an IANA timezone.');
	return `CRON_TZ=${zone} ${Number(match[2])} ${Number(match[1])} * * *`;
}

export interface ScheduleFormValues {
	autostartEnabled: boolean;
	autostartCron: string;
	autostopEnabled: boolean;
	ttlHours: string;
}

export interface ScheduleUpdate {
	autostart_schedule?: string | null;
	ttl_ms?: number;
}

/** Build a merge document containing only editable, semantically changed fields. */
export function buildScheduleUpdate(
	form: ScheduleFormValues,
	initialCron: string | null,
	initialEffectiveTtl: number,
	policy: { autostart: boolean; autostop: boolean }
): ScheduleUpdate {
	let nextCron = initialCron;
	if (policy.autostart) {
		if (!form.autostartEnabled) {
			nextCron = null;
		} else {
			const cron = normalizeAutostartCron(form.autostartCron);
			if (!cron) throw new Error('Enter a cron expression or turn off automatic start.');
			nextCron = cron;
		}
	}
	// The workspace-level form retains its boolean enabled/disabled model;
	// only the user-default form needs the additional inheritance state.
	const nextTtl = policy.autostop
		? form.autostopEnabled
			? ttlHoursToMs(form.ttlHours)
			: 0
		: initialEffectiveTtl;
	const update: ScheduleUpdate = {};
	if (policy.autostart && nextCron !== initialCron) update.autostart_schedule = nextCron;
	if (policy.autostop && nextTtl !== initialEffectiveTtl) update.ttl_ms = nextTtl;
	return update;
}
