import { describe, expect, it } from 'vitest';
import type { TemplateRecord } from './api/templates';
import type { TemplateScheduleView } from './api/workspaces';
import {
	MAX_POLICY_MS,
	POLICY_FIELD_META,
	buildTemplatePoliciesUpdate,
	cancelJobsLabel,
	policiesSavedNotice,
	policyStatusFromRow,
	policyStatusFromSchedule,
	templatePoliciesForm,
	validatePolicyMs,
	type TemplatePoliciesForm,
} from './template-policies';

function template(overrides: Partial<TemplateRecord> = {}): TemplateRecord {
	return {
		id: '01890a5c-45d7-7e89-8f3a-bcf4c924f302',
		organization_id: '01890a5c-45d7-7e89-8f3a-bcf4c924f301',
		name: 'docker',
		display_name: 'Docker',
		description: '',
		icon: '',
		provisioner: 'terraform',
		active_version_id: '01890a5c-45d7-7e89-8f3a-bcf4c924f321',
		created_by: '01890a5c-45d7-7e89-8f3a-bcf4c924f303',
		deprecated_reason: '',
		allow_renames: false,
		failure_ttl_ms: 86_400_000,
		dormant_after_ms: 604_800_000,
		auto_delete_when_dormant_ms: 0,
		activity_bump_ms: 3_600_000,
		allow_user_cancel_jobs: true,
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
		...overrides,
	};
}

function form(overrides: Partial<TemplatePoliciesForm> = {}): TemplatePoliciesForm {
	return {
		failure_ttl_ms: '86400000',
		dormant_after_ms: '604800000',
		auto_delete_when_dormant_ms: '0',
		activity_bump_ms: '3600000',
		allow_user_cancel_jobs: true,
		...overrides,
	};
}

describe('templatePoliciesForm', () => {
	it('seeds every stored value, zero included, as an editable string', () => {
		const seeded = templatePoliciesForm(template());
		expect(seeded.failure_ttl_ms).toBe('86400000');
		expect(seeded.auto_delete_when_dormant_ms).toBe('0');
		expect(seeded.allow_user_cancel_jobs).toBe(true);
	});

	it('treats a pre-column row as blank-but-allowed and default-allows cancellation', () => {
		const seeded = templatePoliciesForm(
			template({
				failure_ttl_ms: undefined,
				dormant_after_ms: undefined,
				auto_delete_when_dormant_ms: undefined,
				activity_bump_ms: undefined,
				allow_user_cancel_jobs: undefined,
			})
		);
		expect(seeded.failure_ttl_ms).toBe('');
		expect(seeded.allow_user_cancel_jobs).toBe(true);
		// Absence is unknown, never "restricted": a seed with false sticks.
		expect(templatePoliciesForm(template({ allow_user_cancel_jobs: false })).allow_user_cancel_jobs).toBe(
			false
		);
	});
});

describe('validatePolicyMs', () => {
	it('accepts empty, zero, and whole positive numbers', () => {
		expect(validatePolicyMs('')).toBeNull();
		expect(validatePolicyMs('0')).toBeNull();
		expect(validatePolicyMs('3600000')).toBeNull();
		expect(validatePolicyMs(' 42 ')).toBeNull();
	});

	it('rejects negatives, decimals, and non-numbers', () => {
		expect(validatePolicyMs('-1')).toMatch(/whole number/);
		expect(validatePolicyMs('1.5')).toMatch(/whole number/);
		expect(validatePolicyMs('abc')).toMatch(/whole number/);
		expect(validatePolicyMs('1e9')).toMatch(/whole number/);
	});

	it('enforces the shared 100-year ceiling, including i64::MAX-shaped input', () => {
		expect(validatePolicyMs(String(MAX_POLICY_MS))).toBeNull();
		expect(validatePolicyMs(String(MAX_POLICY_MS + 1))).toMatch(/range.*100 years/);
		expect(validatePolicyMs('9223372036854775807')).toMatch(/range/);
		expect(validatePolicyMs('9007199254740992')).toMatch(/range/);
	});
});

describe('buildTemplatePoliciesUpdate', () => {
	it('returns null when nothing changed — zero re-entered is not a change', () => {
		expect(buildTemplatePoliciesUpdate(form(), template())).toBeNull();
		// Empty inputs mean "leave unchanged", even next to a stored value.
		expect(
			buildTemplatePoliciesUpdate(form({ failure_ttl_ms: '', activity_bump_ms: '' }), template())
		).toBeNull();
	});

	it('sends only changed keys — zero is an explicit disabled write', () => {
		const patch = buildTemplatePoliciesUpdate(
			form({ dormant_after_ms: '0', allow_user_cancel_jobs: false }),
			template()
		);
		expect(patch).toEqual({ dormant_after_ms: 0, allow_user_cancel_jobs: false });
	});

	it('records every changed key of a full policy edit', () => {
		const patch = buildTemplatePoliciesUpdate(
			form({
				failure_ttl_ms: '1',
				dormant_after_ms: '2',
				auto_delete_when_dormant_ms: '3',
				activity_bump_ms: '0',
				allow_user_cancel_jobs: false,
			}),
			template()
		);
		expect(patch).toEqual({
			failure_ttl_ms: 1,
			dormant_after_ms: 2,
			auto_delete_when_dormant_ms: 3,
			activity_bump_ms: 0,
			allow_user_cancel_jobs: false,
		});
	});

	it('treats any explicit value on a pre-column row as a change', () => {
		const old = template({
			failure_ttl_ms: undefined,
			dormant_after_ms: undefined,
			auto_delete_when_dormant_ms: undefined,
			activity_bump_ms: undefined,
			allow_user_cancel_jobs: undefined,
		});
		expect(buildTemplatePoliciesUpdate(form({ failure_ttl_ms: '0' }), old)).toEqual({
			failure_ttl_ms: 0,
		});
		// Toggling the flag against an unknown (undefined) row: undefined
		// reads as the schema default (true), so only false is a change.
		expect(buildTemplatePoliciesUpdate(form({ allow_user_cancel_jobs: false }), old)).toEqual({
			allow_user_cancel_jobs: false,
		});
		expect(buildTemplatePoliciesUpdate(form(), old)).toBeNull();
	});

	it('throws with the field label on malformed input', () => {
		expect(() => buildTemplatePoliciesUpdate(form({ activity_bump_ms: '-5' }), template())).toThrow(
			/Activity extends autostop by.*whole number/
		);
	});
});

describe('status projections', () => {
	it('marks zero Disabled, real durations human, and absence Unknown', () => {
		const rows = policyStatusFromRow(template({ dormant_after_ms: undefined }));
		const byField = Object.fromEntries(rows.map((row) => [row.field, row]));
		expect(byField['failure_ttl_ms']).toMatchObject({ disabled: false, unknown: false });
		expect(byField['failure_ttl_ms'].value).toContain('day');
		expect(byField['auto_delete_when_dormant_ms'].disabled).toBe(true);
		expect(byField['auto_delete_when_dormant_ms'].value).toMatch(/Disabled/);
		expect(byField['dormant_after_ms'].unknown).toBe(true);
		expect(byField['dormant_after_ms'].value).toBe('Unknown');
	});

	it('projects the schedule contract (all keys present) without Unknown rows', () => {
		const view: TemplateScheduleView = {
			autostop_requirement_days_of_week: 0,
			autostop_requirement_weeks: 0,
			autostart_block_days_of_week: 0,
			allow_user_autostart: true,
			allow_user_autostop: true,
			failure_ttl_ms: 0,
			dormant_after_ms: 60_000,
			auto_delete_when_dormant_ms: 0,
			activity_bump_ms: 3_600_000,
			allow_user_cancel_jobs: false,
			can_update: true,
		};
		const rows = policyStatusFromSchedule(view);
		expect(rows.every((row) => !row.unknown)).toBe(true);
		expect(rows.find((row) => row.field === 'dormant_after_ms')?.value).toContain('minute');
	});

	it('labels the cancellation flag for both states and for old rows', () => {
		expect(cancelJobsLabel(true)).toMatch(/may cancel/);
		const restricted = cancelJobsLabel(false);
		expect(restricted).toMatch(/restricted/);
		expect(restricted).toMatch(/ONLY the deployment owner role/);
		expect(restricted).toMatch(/workspace ownership alone does not/);
		expect(restricted).toMatch(/pending jobs remain exempt/);
		expect(cancelJobsLabel(undefined)).toMatch(/Unknown/);
	});

	it('documents ordinary activity windows and strict-crossing effective-TTL refinement', () => {
		const help = POLICY_FIELD_META.activity_bump_ms.help;
		expect(help).toMatch(/ordinary target is now \+ this window/);
		expect(help).toMatch(/strictly crosses a future autostart/);
		expect(help).toMatch(/autostart \+ effective TTL/);
		expect(help).toMatch(/move forward only/);
		expect(help).toMatch(/capped at the build maximum/);
	});
});

describe('policiesSavedNotice', () => {
	it('is honest about live propagation and the one-way caveats', () => {
		const notice = policiesSavedNotice();
		expect(notice).toMatch(/existing workspaces/);
		expect(notice).toMatch(/stay dormant/);
		expect(notice).toMatch(/deletion time/);
	});
});
