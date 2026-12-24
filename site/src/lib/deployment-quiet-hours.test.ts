import { describe, expect, it, vi } from 'vitest';
import type { DeploymentQuietHoursView } from '$lib/api/workspaces';
import {
	buildDeploymentQuietHoursUpdate,
	deploymentQuietHoursFormFromView,
	isValidIanaTimezone,
	saveDeploymentQuietHours,
	type DeploymentQuietHoursFormValues,
} from './deployment-quiet-hours';

function view(overrides: Partial<DeploymentQuietHoursView> = {}): DeploymentQuietHoursView {
	return {
		raw_schedule: 'CRON_TZ=UTC 0 2 * * *',
		allow_custom: true,
		...overrides,
	};
}

function form(overrides: Partial<DeploymentQuietHoursFormValues> = {}): DeploymentQuietHoursFormValues {
	return {
		schedule: '0 2 * * *',
		timezone: 'UTC',
		allowCustom: true,
		...overrides,
	};
}

describe('deployment quiet-hours form values', () => {
	it('splits CRON_TZ from the editable daily cron and preserves allow_custom', () => {
		expect(
			deploymentQuietHoursFormFromView(
				view({ raw_schedule: 'CRON_TZ=Europe/Amsterdam  30   2 * * *', allow_custom: false })
			)
		).toEqual({
			schedule: '30 2 * * *',
			timezone: 'Europe/Amsterdam',
			allowCustom: false,
		});
	});

	it('uses UTC and an empty schedule for an unset deployment default', () => {
		expect(deploymentQuietHoursFormFromView(view({ raw_schedule: '' }))).toEqual({
			schedule: '',
			timezone: 'UTC',
			allowCustom: true,
		});
	});
});

describe('deployment quiet-hours exact updates', () => {
	it('builds a default schedule edit with the selected IANA zone', () => {
		expect(
			buildDeploymentQuietHoursUpdate(
				form({ schedule: '  30   3 * * * ', timezone: 'Europe/Amsterdam' })
			)
		).toEqual({
			schedule: 'CRON_TZ=Europe/Amsterdam 30 3 * * *',
			allow_custom: true,
		});
	});

	it('sends allow_custom toggles in both directions', () => {
		const initial = form();
		const toggledOff = !initial.allowCustom;
		const toggledOn = !toggledOff;
		expect(buildDeploymentQuietHoursUpdate(form({ allowCustom: toggledOff }))).toEqual({
			schedule: 'CRON_TZ=UTC 0 2 * * *',
			allow_custom: false,
		});
		expect(buildDeploymentQuietHoursUpdate(form({ allowCustom: toggledOn }))).toEqual({
			schedule: 'CRON_TZ=UTC 0 2 * * *',
			allow_custom: true,
		});
		expect(buildDeploymentQuietHoursUpdate(form({ schedule: '', allowCustom: toggledOff }))).toEqual({
			schedule: '',
			allow_custom: false,
		});
	});

	it('clears the default with an empty schedule instead of sending raw_schedule', () => {
		const input = buildDeploymentQuietHoursUpdate(form({ schedule: '   ' }));
		expect(input).toEqual({ schedule: '', allow_custom: true });
		expect(input).not.toHaveProperty('raw_schedule');
	});

	it('accepts fixed-offset IANA names but not numeric offsets', () => {
		expect(isValidIanaTimezone('Etc/GMT+2')).toBe(true);
		expect(
			buildDeploymentQuietHoursUpdate(form({ timezone: 'Etc/GMT+2' })).schedule
		).toBe('CRON_TZ=Etc/GMT+2 0 2 * * *');
	});

	it.each(['', 'Not/AZone', '+02:00', 'UTC+02:00', 'Europe/ Amsterdam'])(
		'rejects invalid IANA timezone %s before sending a request',
		(timezone) => {
			expect(() => buildDeploymentQuietHoursUpdate(form({ timezone }))).toThrow(/IANA timezone/);
		}
	);

	it.each([
		'* * * *',
		'0 2 1 * *',
		'0 2 * * 1',
		'0-30 2 * * *',
		'60 2 * * *',
		'0 24 * * *',
		'0 2 * * * extra',
		'CRON_TZ=UTC 0 2 * * *',
	])('rejects invalid daily cron %s', (schedule) => {
		expect(() => buildDeploymentQuietHoursUpdate(form({ schedule }))).toThrow();
	});
});

describe('deployment quiet-hours save sequence', () => {
	it('invalidates dependent queries only after a successful update', async () => {
		const input = { schedule: 'CRON_TZ=UTC 0 2 * * *', allow_custom: true };
		const saved = { raw_schedule: input.schedule, allow_custom: true };
		const update = vi.fn(async () => saved);
		const invalidate = vi.fn(async () => undefined);

		await expect(saveDeploymentQuietHours(input, update, invalidate)).resolves.toEqual(saved);
		expect(update).toHaveBeenCalledWith(input);
		expect(invalidate).toHaveBeenCalledOnce();
	});

	it('propagates save failures without invalidating dependent queries', async () => {
		const update = vi.fn(async () => {
			throw new Error('Forbidden');
		});
		const invalidate = vi.fn(async () => undefined);

		await expect(
			saveDeploymentQuietHours({ schedule: '', allow_custom: false }, update, invalidate)
		).rejects.toThrow('Forbidden');
		expect(invalidate).not.toHaveBeenCalled();
	});
});
