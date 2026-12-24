import { describe, expect, it } from 'vitest';
import { prebuildScheduleTimezoneStatus } from './prebuild-schedule';

describe('prebuild schedule timezone status', () => {
	it('discloses the effective IANA zone and its legacy UTC default', () => {
		expect(prebuildScheduleTimezoneStatus('Europe/Amsterdam', 'healthy')).toMatchObject({
			effectiveTimezone: 'Europe/Amsterdam',
			invalid: false,
			degraded: false,
			message: 'Effective timezone: Europe/Amsterdam.',
		});
		expect(prebuildScheduleTimezoneStatus('', 'healthy')).toMatchObject({
			storedTimezone: 'UTC',
			effectiveTimezone: 'UTC',
		});
		expect(prebuildScheduleTimezoneStatus(null)).toMatchObject({ effectiveTimezone: 'UTC' });
	});

	it('accepts fixed-offset IANA zones without presenting numeric offsets as IANA names', () => {
		expect(prebuildScheduleTimezoneStatus('Etc/GMT+2', 'healthy')).toMatchObject({
			effectiveTimezone: 'Etc/GMT+2',
			invalid: false,
		});
		expect(prebuildScheduleTimezoneStatus('+02:00')).toMatchObject({
			invalid: true,
			effectiveTimezone: null,
			degraded: true,
		});
	});

	it('marks invalid stored zones degraded instead of falling back to UTC', () => {
		const status = prebuildScheduleTimezoneStatus('Not/AZone', 'healthy');
		expect(status).toMatchObject({
			storedTimezone: 'Not/AZone',
			effectiveTimezone: null,
			invalid: true,
			degraded: true,
		});
		expect(prebuildScheduleTimezoneStatus(' Europe/Amsterdam ')).toMatchObject({
			invalid: true,
			effectiveTimezone: null,
			degraded: true,
		});
		expect(status.message).toContain('no UTC fallback');
	});

	it('does not claim an effective zone while the pool is validation-failed', () => {
		const status = prebuildScheduleTimezoneStatus('Europe/Amsterdam', 'validation_failed');
		expect(status).toMatchObject({
			effectiveTimezone: null,
			invalid: false,
			degraded: true,
		});
		expect(status.message).toContain('validation-failed');
	});
});
