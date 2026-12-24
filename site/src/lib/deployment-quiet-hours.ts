import type {
	DeploymentQuietHoursView,
	UpdateDeploymentQuietHoursRequest,
} from '$lib/api/workspaces';
import { scheduleTimezone, withoutScheduleTimezone } from '$lib/schedule';

export interface DeploymentQuietHoursFormValues {
	/** Five cron fields without a CRON_TZ prefix; empty means no default. */
	schedule: string;
	timezone: string;
	allowCustom: boolean;
}

/** Split the API's raw CRON_TZ schedule into editable form fields. */
export function deploymentQuietHoursFormFromView(
	value: DeploymentQuietHoursView
): DeploymentQuietHoursFormValues {
	const raw = value.raw_schedule.trim();
	if (!raw) {
		return { schedule: '', timezone: 'UTC', allowCustom: value.allow_custom };
	}
	return {
		schedule: withoutScheduleTimezone(raw).trim().replace(/\s+/g, ' '),
		timezone: scheduleTimezone(raw),
		allowCustom: value.allow_custom,
	};
}

/**
 * Intl recognizes IANA names but also accepts numeric offsets. Reject those
 * explicitly: quiet hours require a named zone, matching the server's Tz parser.
 * The server remains authoritative for any alias differences between runtimes.
 */
export function isValidIanaTimezone(timezone: string): boolean {
	if (!/^[A-Za-z][A-Za-z0-9_+\-/]*$/.test(timezone)) return false;
	try {
		return Boolean(
			new Intl.DateTimeFormat('en-US', { timeZone: timezone }).resolvedOptions().timeZone
		);
	} catch {
		return false;
	}
}

function parseDailyCron(schedule: string): { minute: number; hour: number } {
	if (schedule.startsWith('CRON_TZ=')) {
		throw new Error('Enter only the five cron fields; use the Timezone field for CRON_TZ.');
	}
	const fields = schedule.split(/\s+/);
	if (
		fields.length !== 5 ||
		fields[2] !== '*' ||
		fields[3] !== '*' ||
		fields[4] !== '*'
	) {
		throw new Error('Quiet hours must use a daily cron: minute hour * * *.');
	}
	const [rawMinute, rawHour] = fields;
	if (!/^\d+$/.test(rawMinute) || Number(rawMinute) > 59) {
		throw new Error('The quiet-hours minute must be a single value from 0 to 59.');
	}
	if (!/^\d+$/.test(rawHour) || Number(rawHour) > 23) {
		throw new Error('The quiet-hours hour must be a single value from 0 to 23.');
	}
	return { minute: Number(rawMinute), hour: Number(rawHour) };
}

/** Update first, then invalidate dependent queries; failures never invalidate. */
export async function saveDeploymentQuietHours(
	input: UpdateDeploymentQuietHoursRequest,
	update: (input: UpdateDeploymentQuietHoursRequest) => Promise<DeploymentQuietHoursView>,
	invalidate: () => Promise<void>
): Promise<DeploymentQuietHoursView> {
	const saved = await update(input);
	await invalidate();
	return saved;
}

/**
 * Build the exact full-replace PUT document. An empty schedule clears the
 * deployment default; otherwise the timezone is encoded as CRON_TZ exactly as
 * `DailySchedule::parse` expects. `allow_custom` is always sent, including false.
 */
export function buildDeploymentQuietHoursUpdate(
	form: DeploymentQuietHoursFormValues
): UpdateDeploymentQuietHoursRequest {
	const schedule = form.schedule.trim().replace(/\s+/g, ' ');
	if (!schedule) return { schedule: '', allow_custom: form.allowCustom };

	const { minute, hour } = parseDailyCron(schedule);
	const timezone = form.timezone.trim();
	if (!isValidIanaTimezone(timezone)) {
		throw new Error('Enter a valid IANA timezone, such as UTC or Europe/Amsterdam.');
	}
	return {
		schedule: `CRON_TZ=${timezone} ${minute} ${hour} * * *`,
		allow_custom: form.allowCustom,
	};
}
