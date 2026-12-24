import { describe, expect, it } from 'vitest';
import {
	EXTEND_MAX_MS,
	EXTEND_MIN_MS,
	EXTEND_PRESETS,
	describeDeadline,
	durationToMs,
	formatInstant,
	previewNewDeadline,
	remainingMs,
	validateExtension,
} from './deadline';

const NOW = Date.parse('2026-01-01T12:00:00Z');
const DEADLINE = Date.parse('2026-01-01T18:00:00Z');

function validate(overrides: Partial<Parameters<typeof validateExtension>[0]> = {}) {
	return validateExtension({
		durationMs: 3_600_000,
		currentDeadlineMs: DEADLINE,
		maxDeadlineMs: null,
		nowMs: NOW,
		...overrides,
	});
}

describe('durationToMs', () => {
	it('converts each unit', () => {
		expect(durationToMs(90, 'minutes')).toBe(90 * 60_000);
		expect(durationToMs(4, 'hours')).toBe(4 * 3_600_000);
		expect(durationToMs(2, 'days')).toBe(2 * 86_400_000);
	});

	it('rejects nonsense input as null instead of a bogus duration', () => {
		expect(durationToMs(0, 'hours')).toBeNull();
		expect(durationToMs(-5, 'hours')).toBeNull();
		expect(durationToMs(Number.NaN, 'hours')).toBeNull();
		expect(durationToMs(Number.POSITIVE_INFINITY, 'hours')).toBeNull();
		expect(durationToMs(Number.MAX_VALUE, 'days')).toBeNull();
	});
});

describe('validateExtension mirrors the server bounds', () => {
	it('accepts a plain in-bounds extension', () => {
		expect(validate()).toBeNull();
	});

	it('names the null duration', () => {
		expect(validate({ durationMs: null })).toMatch(/positive duration/i);
	});

	it('enforces the one minute floor and thirty day ceiling', () => {
		expect(validate({ durationMs: EXTEND_MIN_MS - 1 })).toMatch(/at least one minute/i);
		expect(validate({ durationMs: EXTEND_MAX_MS + 1 })).toMatch(/exceed 30 days/i);
		expect(validate({ durationMs: EXTEND_MIN_MS })).toBeNull();
		expect(validate({ durationMs: EXTEND_MAX_MS })).toBeNull();
	});

	it('explains a missing deadline as a missing TTL', () => {
		expect(validate({ currentDeadlineMs: null })).toMatch(/no autostop deadline/i);
	});

	it('refuses a new deadline already in the past', () => {
		// Deadline already elapsed and the extension cannot lift it a minute
		// past now: the server would answer "deadline must be in the future".
		expect(
			validate({
				currentDeadlineMs: NOW - 10 * 60_000,
				durationMs: EXTEND_MIN_MS,
			})
		).toMatch(/in the future/i);
	});

	it('refuses to pass the template maximum', () => {
		expect(validate({ maxDeadlineMs: DEADLINE + 30 * 60_000 })).toMatch(/template maximum/i);
		expect(validate({ maxDeadlineMs: DEADLINE + 3_600_000 })).toBeNull();
	});

	it('rejects invalid served timestamps instead of accepting a NaN preview', () => {
		expect(validate({ currentDeadlineMs: Number.NaN })).toMatch(/valid timestamp/i);
		expect(validate({ maxDeadlineMs: Number.NaN })).toMatch(/maximum.*valid timestamp/i);
	});
});

describe('deadline copy never invents facts', () => {
	it('explains the no-deadline state honestly', () => {
		expect(describeDeadline(null, null)).toMatch(/shutdown is manual/i);
	});

	it('names the maximum only when the server served one', () => {
		const withMax = describeDeadline('2026-01-01T18:00:00Z', '2026-01-02T00:00:00Z');
		expect(withMax).toContain('2026-01-01 18:00 UTC');
		expect(withMax).toContain('2026-01-02 00:00 UTC');
		const withoutMax = describeDeadline('2026-01-01T18:00:00Z', null);
		expect(withoutMax).toMatch(/no template maximum/i);
	});
});

describe('preview and remaining', () => {
	it('previews the new deadline from the served one', () => {
		expect(previewNewDeadline('2026-01-01T18:00:00Z', 3_600_000)).toBe('2026-01-01T19:00:00.000Z');
		expect(previewNewDeadline(null, 3_600_000)).toBeNull();
		expect(previewNewDeadline('not-a-date', 3_600_000)).toBeNull();
	});

	it('counts down from the served deadline', () => {
		expect(remainingMs(DEADLINE, NOW)).toBe(6 * 3_600_000);
		expect(remainingMs(null, NOW)).toBeNull();
	});
});

describe('EXTEND_PRESETS', () => {
	it('stays inside the server bounds so a preset can never pre-fill an invalid form', () => {
		for (const preset of EXTEND_PRESETS) {
			expect(preset.ms).toBeGreaterThanOrEqual(EXTEND_MIN_MS);
			expect(preset.ms).toBeLessThanOrEqual(EXTEND_MAX_MS);
		}
	});

	it('renders instants deterministically in UTC', () => {
		expect(formatInstant('2026-01-01T18:00:00.123Z')).toBe('2026-01-01 18:00 UTC');
	});
});
