import { describe, expect, it } from 'vitest';
import {
	MAX_TTL_MS,
	MIN_TTL_MS,
	autostopModeForTtl,
	buildScheduleTtlUpdate,
	buildScheduleUpdate,
	normalizeAutostartCron,
	quietHoursCron,
	scheduleTimezone,
	scheduleTtlMs,
	withScheduleTimezone,
	ttlHoursToMs,
} from './schedule';

describe('normalizeAutostartCron', () => {
	it('normalizes whitespace and accepts the server cron syntax', () => {
		expect(normalizeAutostartCron('  30   9 * * 1-5 ')).toBe('30 9 * * 1-5');
		expect(normalizeAutostartCron('*/15 8-17 * * 0,7')).toBe('*/15 8-17 * * 0,7');
		expect(normalizeAutostartCron('5/10 * * * *')).toBe('5/10 * * * *');
		expect(normalizeAutostartCron('')).toBe('');
	});

	it.each([
		'* * * *',
		'* * * * * *',
		'60 * * * *',
		'* 24 * * *',
		'*/0 * * * *',
		'5-1 * * * *',
		'a * * * *',
		'* * * * 8',
		'1,,2 * * * *',
		'1/2/3 * * * *',
	])('rejects malformed expression %s', (expression) => {
		expect(() => normalizeAutostartCron(expression)).toThrow();
	});
});

describe('workspace TTL validation', () => {
	it('converts hours and truncates to whole minutes like the server', () => {
		expect(ttlHoursToMs('8')).toBe(8 * 60 * 60 * 1000);
		expect(ttlHoursToMs('0.025')).toBe(MIN_TTL_MS); // 1.5 minutes -> 1 minute
		expect(ttlHoursToMs('720')).toBe(MAX_TTL_MS);
	});

	it.each(['', '0', '-1', 'nope', '0.001', '721'])('rejects invalid hours %s', (hours) => {
		expect(() => ttlHoursToMs(hours)).toThrow();
	});

	it('preserves inheritance, explicit disable, and enabled duration as distinct states', () => {
		expect(autostopModeForTtl(null)).toBe('inherit');
		expect(autostopModeForTtl(undefined)).toBe('inherit');
		expect(autostopModeForTtl(0)).toBe('disabled');
		expect(autostopModeForTtl(MIN_TTL_MS)).toBe('enabled');
		expect(scheduleTtlMs('inherit', '')).toBeNull();
		expect(scheduleTtlMs('disabled', '')).toBe(0);
		expect(scheduleTtlMs('enabled', '2')).toBe(2 * 60 * 60 * 1000);
		expect(() => scheduleTtlMs('enabled', '')).toThrow(/positive number/i);
	});
});

describe('buildScheduleTtlUpdate', () => {
	const eightHours = 8 * 60 * 60 * 1000;

	it('omits unchanged TTL state so unrelated saves preserve inheritance and overrides', () => {
		expect(buildScheduleTtlUpdate('inherit', '', null)).toEqual({});
		expect(buildScheduleTtlUpdate('inherit', '', undefined)).toEqual({});
		expect(buildScheduleTtlUpdate('disabled', '', 0)).toEqual({});
		expect(buildScheduleTtlUpdate('enabled', '8', eightHours)).toEqual({});
	});

	it('sends null only for an intentional clear back to template inheritance', () => {
		expect(buildScheduleTtlUpdate('inherit', '', eightHours)).toEqual({ ttl_ms: null });
		expect(buildScheduleTtlUpdate('inherit', '', 0)).toEqual({ ttl_ms: null });
	});

	it('keeps explicit zero and enabled duration changes distinct from clearing', () => {
		expect(buildScheduleTtlUpdate('disabled', '', eightHours)).toEqual({ ttl_ms: 0 });
		expect(buildScheduleTtlUpdate('enabled', '2', null)).toEqual({
			ttl_ms: 2 * 60 * 60 * 1000,
		});
		expect(buildScheduleTtlUpdate('enabled', '4', eightHours)).toEqual({
			ttl_ms: 4 * 60 * 60 * 1000,
		});
	});
});

describe('buildScheduleUpdate', () => {
	const unchanged = {
		autostartEnabled: true,
		autostartCron: '30 9 * * 1-5',
		autostopEnabled: true,
		ttlHours: '8',
	};

	it('omits unchanged and template-managed fields', () => {
		expect(
			buildScheduleUpdate(unchanged, '30 9 * * 1-5', 8 * 60 * 60 * 1000, {
				autostart: true,
				autostop: true,
			})
		).toEqual({});
		expect(
			buildScheduleUpdate(
				{ ...unchanged, autostartCron: '0 10 * * *', ttlHours: '4' },
				'30 9 * * 1-5',
				8 * 60 * 60 * 1000,
				{ autostart: false, autostop: false }
			)
		).toEqual({});
	});

	it('sends only changes and uses null/zero to disable', () => {
		expect(
			buildScheduleUpdate(
				{ ...unchanged, autostartEnabled: false, autostopEnabled: false },
				'30 9 * * 1-5',
				8 * 60 * 60 * 1000,
				{ autostart: true, autostop: true }
			)
		).toEqual({ autostart_schedule: null, ttl_ms: 0 });
		expect(
			buildScheduleUpdate({ ...unchanged, ttlHours: '4' }, '30 9 * * 1-5', 8 * 60 * 60 * 1000, {
				autostart: true,
				autostop: true,
			})
		).toEqual({ ttl_ms: 4 * 60 * 60 * 1000 });
	});

	it('requires a cron when the enabled toggle is on', () => {
		expect(() =>
			buildScheduleUpdate({ ...unchanged, autostartCron: '' }, null, 0, {
				autostart: true,
				autostop: false,
			})
		).toThrow(/enter a cron/i);
	});
});

describe('default schedule timezone helpers', () => {
	it('extracts and attaches CRON_TZ without changing the cron fields', () => {
		expect(scheduleTimezone('CRON_TZ=Europe/Amsterdam 30 9 * * 1-5')).toBe('Europe/Amsterdam');
		expect(scheduleTimezone('30 9 * * 1-5')).toBe('UTC');
		expect(withScheduleTimezone('30 9 * * 1-5', 'Europe/Amsterdam')).toBe(
			'CRON_TZ=Europe/Amsterdam 30 9 * * 1-5'
		);
		expect(withScheduleTimezone('CRON_TZ=UTC 30 9 * * 1-5', 'Europe/Amsterdam')).toBe(
			'CRON_TZ=Europe/Amsterdam 30 9 * * 1-5'
		);
	});

	it('builds a daily quiet-hours schedule with a single local time', () => {
		expect(quietHoursCron('02:30', 'Europe/Amsterdam')).toBe('CRON_TZ=Europe/Amsterdam 30 2 * * *');
		expect(quietHoursCron('23:05', 'UTC')).toBe('CRON_TZ=UTC 5 23 * * *');
		expect(() => quietHoursCron('24:00', 'UTC')).toThrow(/HH:mm/);
		expect(() => quietHoursCron('02:30', '')).toThrow(/timezone/i);
	});
});
