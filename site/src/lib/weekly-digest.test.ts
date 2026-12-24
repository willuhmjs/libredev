import { describe, expect, it } from 'vitest';
import type { NotificationPreference, NotificationTemplate } from './api/notifications';
import {
	WEEKLY_FAILED_BUILD_DIGEST_KIND,
	isWeeklyDigestRow,
	parseWeeklyDigest,
	weeklyDigestPreferencePatch,
	weeklyDigestPreferenceState,
	weeklyDigestTemplate,
} from './weekly-digest';

const digestTemplate: NotificationTemplate = {
	id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
	name: WEEKLY_FAILED_BUILD_DIGEST_KIND,
	group_name: 'Workspace Events',
	enabled_by_default: true,
	methods: ['inbox'],
};

const otherTemplate: NotificationTemplate = {
	id: 'other-id',
	name: 'workspace-build-failed',
	group_name: 'Workspace Events',
	enabled_by_default: true,
	methods: ['inbox'],
};

function preference(disabled: boolean): NotificationPreference {
	return {
		id: digestTemplate.id,
		notification_template_id: digestTemplate.id,
		disabled,
		updated_at: '2026-01-08T00:00:00Z',
	};
}

const SAMPLE = [
	'Template gpu: 15 failed build(s) this week.',
	'Window 2026-01-01T00:00:00+00:00 to 2026-01-08T00:00:00+00:00; 2 version(s), 3 workspace(s) affected.',
	'Version v2: 12 failed build(s)',
	'- research-a build #42 (start, reason initiator) at 2026-01-07T10:00:00+00:00',
	'- research-b build #7 (start, reason autostart) at 2026-01-06T09:30:00+00:00',
	'- 10 more failure(s) for this version omitted; the digest lists the 10 most recent.',
	'Version v1: 3 failed build(s)',
	'- solo build #3 (stop, reason initiator) at 2026-01-03T08:00:00+00:00',
].join('\n');

describe('digest row detection', () => {
	it('recognizes only the digest kind', () => {
		expect(isWeeklyDigestRow(WEEKLY_FAILED_BUILD_DIGEST_KIND)).toBe(true);
		expect(isWeeklyDigestRow('workspace-build-failed')).toBe(false);
	});
});

describe('weekly digest content parser', () => {
	it('splits summary lines from per-version sections', () => {
		const parsed = parseWeeklyDigest(SAMPLE);
		expect(parsed.summary).toHaveLength(2);
		expect(parsed.summary[0]).toContain('15 failed build(s) this week');
		expect(parsed.versions.map((version) => version.versionName)).toEqual(['v2', 'v1']);
		expect(parsed.versions[0].failedBuilds).toBe(12);
	});

	it('parses failure entries with all four fields', () => {
		const parsed = parseWeeklyDigest(SAMPLE);
		const first = parsed.versions[0].entries[0];
		expect(first).toEqual({
			kind: 'failure',
			workspace: 'research-a',
			buildNumber: 42,
			transition: 'start',
			reason: 'initiator',
			failedAt: '2026-01-07T10:00:00+00:00',
		});
	});

	it('keeps the bounded-list omission honest', () => {
		const parsed = parseWeeklyDigest(SAMPLE);
		const omission = parsed.versions[0].entries.at(-1);
		expect(omission).toEqual({ kind: 'omission', omitted: 10 });
		// The exact total (12) exceeds the two listed failures: the parser
		// never lets the bounded tail overwrite the count.
		expect(parsed.versions[0].entries.filter((entry) => entry.kind === 'failure')).toHaveLength(2);
		expect(parsed.versions[1].entries.every((entry) => entry.kind === 'failure')).toBe(true);
	});

	it('degrades unknown lines into the summary instead of fabricating rows', () => {
		const parsed = parseWeeklyDigest('Template x: 1 failed build(s) this week.\nsome future line\n');
		expect(parsed.versions).toEqual([]);
		expect(parsed.summary).toEqual([
			'Template x: 1 failed build(s) this week.',
			'some future line',
		]);
	});
});

describe('weekly digest preference state', () => {
	it('defaults to enabled with no explicit row', () => {
		expect(weeklyDigestPreferenceState([digestTemplate], [])).toEqual({
			status: 'enabled',
			template: digestTemplate,
		});
	});

	it('honors the explicit opt-out and explicit opt-in rows', () => {
		expect(weeklyDigestPreferenceState([digestTemplate], [preference(true)]).status).toBe(
			'disabled'
		);
		expect(weeklyDigestPreferenceState([digestTemplate], [preference(false)]).status).toBe(
			'enabled'
		);
	});

	it('reports unavailable before migration 0057 lands', () => {
		expect(weeklyDigestPreferenceState([otherTemplate], [preference(true)])).toEqual({
			status: 'unavailable',
		});
		expect(weeklyDigestTemplate([otherTemplate])).toBeUndefined();
	});

	it('writes the digest toggle as a sparse disabled map', () => {
		expect(weeklyDigestPreferencePatch(digestTemplate.id, false)).toEqual({
			[digestTemplate.id]: true,
		});
		expect(weeklyDigestPreferencePatch(digestTemplate.id, true)).toEqual({
			[digestTemplate.id]: false,
		});
	});
});
