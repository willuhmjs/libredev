import { describe, expect, it } from 'vitest';
import { formatRelativeTime } from './time';

// Fixed clock so every expectation is deterministic; all inputs are UTC ISO.
const now = new Date('2026-03-05T12:00:00.000Z');

function shifted(offsetMs: number): string {
	return new Date(now.getTime() + offsetMs).toISOString();
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

describe('formatRelativeTime', () => {
	it('renders past timestamps as "N units ago" with the ISO timestamp alongside', () => {
		expect(formatRelativeTime(shifted(-45 * MINUTE), now)).toEqual({
			label: '45 minutes ago',
			datetime: shifted(-45 * MINUTE),
			title: shifted(-45 * MINUTE),
		});
		expect(formatRelativeTime(shifted(-3 * HOUR - 20 * MINUTE), now)?.label).toBe('3 hours ago');
		expect(formatRelativeTime(shifted(-2 * DAY), now)?.label).toBe('2 days ago');
		expect(formatRelativeTime(shifted(-29 * DAY - HOUR), now)?.label).toBe('29 days ago');
	});

	it('folds sub-minute past and future drift into "just now"', () => {
		expect(formatRelativeTime(shifted(-59_000), now)?.label).toBe('just now');
		// Clock skew: a server a few seconds ahead must not claim a future time.
		expect(formatRelativeTime(shifted(30_000), now)?.label).toBe('just now');
	});

	it('renders future timestamps honestly as "in N units"', () => {
		expect(formatRelativeTime(shifted(2 * MINUTE), now)?.label).toBe('in 2 minutes');
		expect(formatRelativeTime(shifted(5 * HOUR), now)?.label).toBe('in 5 hours');
		expect(formatRelativeTime(shifted(3 * DAY), now)?.label).toBe('in 3 days');
	});

	it('switches to the absolute ISO date past the relative day limit', () => {
		expect(formatRelativeTime(shifted(-31 * DAY), now)?.label).toBe('2026-02-02');
		expect(formatRelativeTime(shifted(60 * DAY), now)?.label).toBe('2026-05-04');
		// The full timestamp still rides along in datetime/title.
		const far = formatRelativeTime(shifted(-31 * DAY), now);
		expect(far?.title).toBe(shifted(-31 * DAY));
	});

	it('normalizes parseable non-UTC timestamps to UTC ISO', () => {
		const formatted = formatRelativeTime('2026-03-05T14:10:00+02:00', now);
		expect(formatted?.datetime).toBe('2026-03-05T12:10:00.000Z');
		expect(formatted?.label).toBe('in 10 minutes');
	});

	it('returns null for absent or unparseable values so callers stay honest', () => {
		expect(formatRelativeTime(undefined, now)).toBeNull();
		expect(formatRelativeTime(null, now)).toBeNull();
		expect(formatRelativeTime('', now)).toBeNull();
		expect(formatRelativeTime('   ', now)).toBeNull();
		expect(formatRelativeTime('yesterday-ish', now)).toBeNull();
		expect(formatRelativeTime('2026-13-45T99:99:99Z', now)).toBeNull();
	});

	it('defaults the clock to the current time when none is given', () => {
		const formatted = formatRelativeTime(new Date().toISOString());
		expect(formatted?.label).toBe('just now');
	});
});
