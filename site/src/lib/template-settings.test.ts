import { describe, expect, it } from 'vitest';
import type { TemplateRecord } from './api/templates';
import {
	archiveNeedsConfirmation,
	buildTemplateUpdate,
	PORT_SHARE_LEVELS,
	portShareCapExplanation,
	portShareLevelAllowed,
	isTemplateWorkspaceConflict,
	templateDeleteConfirmationMatches,
	templateSettingsForm,
	validateTemplateName,
} from './template-settings';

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
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
		...overrides,
	};
}

describe('validateTemplateName', () => {
	it('accepts server-shaped names', () => {
		for (const name of ['docker', 'go-2024', 'a1', 'ab', 'a_b']) {
			expect(validateTemplateName(name)).toBeNull();
		}
	});

	it('rejects names the server would refuse', () => {
		expect(validateTemplateName('Docker')).toMatch(/2-64/);
		expect(validateTemplateName('a')).toMatch(/2-64/);
		expect(validateTemplateName('')).toMatch(/2-64/);
		expect(validateTemplateName('-docker')).toMatch(/2-64/);
		expect(validateTemplateName('docker-')).toMatch(/2-64/);
		expect(validateTemplateName('docker!')).toMatch(/2-64/);
		expect(validateTemplateName('d'.repeat(65))).toMatch(/2-64/);
	});
});

describe('templateSettingsForm', () => {
	it('seeds every editable field from the row', () => {
		const form = templateSettingsForm(template({ deprecated_reason: 'use k8s' }));
		expect(form).toEqual({
			name: 'docker',
			display_name: 'Docker',
			description: '',
			icon: '',
			deprecation_message: 'use k8s',
			allow_renames: false,
			max_port_share_level: 'owner',
			// Absent on the row (pre-column deployment) seeds as unrestricted.
			browser_only: false,
		});
	});

	it('seeds a stored browser-only restriction as checked', () => {
		const form = templateSettingsForm(template({ browser_only: true }));
		expect(form.browser_only).toBe(true);
	});
});

describe('port sharing cap choices', () => {
	it('exposes every level in narrow-to-broad order', () => {
		expect(PORT_SHARE_LEVELS).toEqual(['owner', 'organization', 'authenticated', 'public']);
	});
});

describe('buildTemplateUpdate', () => {
	it('returns null when nothing changed', () => {
		const record = template();
		expect(buildTemplateUpdate(templateSettingsForm(record), record)).toBeNull();
	});

	it('sends only changed keys', () => {
		const record = template();
		const form = templateSettingsForm(record);
		form.description = 'Updated';
		form.icon = '/icon/docker.svg';
		expect(buildTemplateUpdate(form, record)).toEqual({
			description: 'Updated',
			icon: '/icon/docker.svg',
		});
	});

	it('includes the rename and gate toggle together when both changed', () => {
		const record = template();
		const form = templateSettingsForm(record);
		form.name = 'docker-ce';
		form.allow_renames = true;
		expect(buildTemplateUpdate(form, record)).toEqual({
			name: 'docker-ce',
			allow_renames: true,
		});
	});

	it('treats the same name as no change (case differences are renames)', () => {
		const record = template();
		const form = templateSettingsForm(record);
		form.name = 'Docker';
		expect(() => buildTemplateUpdate(form, record)).toThrow(/2-64/);
	});

	it('rejects invalid renames before the request', () => {
		const record = template();
		const form = templateSettingsForm(record);
		form.name = 'no good!';
		expect(() => buildTemplateUpdate(form, record)).toThrow(/2-64/);
	});

	it('sends cap changes and explains every level', () => {
		const record = template({ max_port_share_level: 'public' });
		const form = templateSettingsForm(record);
		expect(form.max_port_share_level).toBe('public');
		for (const level of ['owner', 'organization', 'authenticated', 'public'] as const) {
			form.max_port_share_level = level;
			expect(buildTemplateUpdate(form, record)).toEqual(
				level === 'public' ? null : { max_port_share_level: level }
			);
			expect(portShareCapExplanation(level).length).toBeGreaterThan(20);
		}
		expect(portShareCapExplanation('owner')).toContain('removed');
		expect(portShareCapExplanation('public')).toContain('connect');
	});

	it('checks the complete cap matrix without widening access', () => {
		const levels = ['owner', 'organization', 'authenticated', 'public'] as const;
		for (const [maxIndex, max] of levels.entries()) {
			for (const [levelIndex, level] of levels.entries()) {
				expect(portShareLevelAllowed(level, max)).toBe(levelIndex <= maxIndex);
			}
		}
		expect(portShareLevelAllowed('public', 'unknown')).toBe(false);
		expect(portShareLevelAllowed('unknown', 'public')).toBe(false);
	});

	it('sends an empty deprecation message to clear the mark', () => {
		const record = template({ deprecated_reason: 'use k8s' });
		const form = templateSettingsForm(record);
		form.deprecation_message = '';
		expect(buildTemplateUpdate(form, record)).toEqual({ deprecation_message: '' });
	});

	it('sends browser_only alone when only the checkbox moved', () => {
		const record = template();
		const form = templateSettingsForm(record);
		form.browser_only = true;
		expect(buildTemplateUpdate(form, record)).toEqual({ browser_only: true });
	});

	it('sends an explicit false to restore every connection path', () => {
		// false is a real write (not an omitted key): the restriction was
		// stored and must be cleared on the server.
		const record = template({ browser_only: true });
		const form = templateSettingsForm(record);
		expect(buildTemplateUpdate(form, record)).toBeNull();
		form.browser_only = false;
		expect(buildTemplateUpdate(form, record)).toEqual({ browser_only: false });
	});
});

describe('templateDeleteConfirmationMatches', () => {
	it('requires the exact name', () => {
		expect(templateDeleteConfirmationMatches('docker', 'docker')).toBe(true);
		expect(templateDeleteConfirmationMatches('Docker', 'docker')).toBe(false);
		expect(templateDeleteConfirmationMatches(' docker', 'docker')).toBe(false);
		expect(templateDeleteConfirmationMatches('', 'docker')).toBe(false);
		expect(templateDeleteConfirmationMatches('docker', undefined)).toBe(false);
	});
});

describe('isTemplateWorkspaceConflict', () => {
	it('recognizes the delete 409 by status', () => {
		expect(isTemplateWorkspaceConflict({ status: 409 })).toBe(true);
		expect(isTemplateWorkspaceConflict({ status: 403 })).toBe(false);
		expect(isTemplateWorkspaceConflict(new Error('boom'))).toBe(false);
		expect(isTemplateWorkspaceConflict(null)).toBe(false);
	});
});

describe('archiveNeedsConfirmation', () => {
	const record = template();
	it('asks before archiving an inactive, unarchived version', () => {
		expect(archiveNeedsConfirmation({ id: 'version-one', archived: false }, record)).toBe(true);
	});
	it('never asks for unarchive or the active version', () => {
		expect(archiveNeedsConfirmation({ id: 'v', archived: true }, record)).toBe(false);
		expect(
			archiveNeedsConfirmation({ id: record.active_version_id ?? '', archived: false }, record)
		).toBe(false);
		expect(archiveNeedsConfirmation(undefined, record)).toBe(false);
	});
});
