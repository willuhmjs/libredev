import { describe, expect, it } from 'vitest';
import type { NotificationPreference, NotificationTemplate } from './api/notifications';
import type { User } from './api/types.gen';
import {
	NOTIFICATION_EVENT_METHODS,
	canManageNotificationSettings,
	groupNotificationTemplates,
	isNotificationDisabled,
	notificationMethodLabel,
	notificationMethodOptions,
	notificationTemplateLabel,
	notificationTemplateMethod,
	preferenceMap,
	unconfiguredNotificationMethods,
} from './notification-settings';

const template: NotificationTemplate = {
	id: 'template-1',
	name: 'workspace-created',
	group_name: 'Workspace Events',
	enabled_by_default: true,
	methods: ['inbox'],
};

function preference(disabled: boolean): NotificationPreference {
	return { id: template.id, disabled, updated_at: '2026-01-01T00:00:00Z' };
}

describe('notification preference state', () => {
	it('uses the enabled template default when there is no explicit row', () => {
		expect(isNotificationDisabled([], template)).toBe(false);
		expect(isNotificationDisabled([], { ...template, enabled_by_default: false })).toBe(true);
	});

	it('honors opt-out and explicit opt-in over the default', () => {
		expect(isNotificationDisabled([preference(true)], template)).toBe(true);
		expect(
			isNotificationDisabled([preference(false)], { ...template, enabled_by_default: false })
		).toBe(false);
	});

	it('builds the sparse API map from both DTO id spellings', () => {
		expect(
			preferenceMap([
				preference(true),
				{ id: '', notification_template_id: 'template-2', disabled: false, updated_at: '' },
			])
		).toEqual({ 'template-1': true, 'template-2': false });
	});

	it('formats stable template names for controls', () => {
		expect(notificationTemplateLabel('workspace-build-failed')).toBe('Workspace Build Failed');
	});
});

describe('notification event routing UI state', () => {
	it('uses the primary route and falls back to the first method or deployment default', () => {
		expect(notificationTemplateMethod({ ...template, method: 'smtp' })).toBe('smtp');
		expect(
			notificationTemplateMethod({ ...template, method: undefined, methods: ['webhook'] })
		).toBe('webhook');
		expect(
			notificationTemplateMethod({ ...template, method: undefined, methods: [] }, 'webhook')
		).toBe('webhook');
	});

	it('offers only completed external channels and groups rows deterministically', () => {
		expect(notificationMethodOptions(['smtp', 'slack', 'webhook', 'smtp'])).toEqual([
			'inbox',
			'smtp',
			'webhook',
		]);
		expect(NOTIFICATION_EVENT_METHODS).toEqual(['inbox', 'smtp', 'webhook']);
		const groups = groupNotificationTemplates([
			{ ...template, id: '2', name: 'z-event', group_name: 'Workspace Events' },
			{ ...template, id: '1', name: 'a-event', group_name: 'Workspace Events' },
			{ ...template, id: '3', name: 'custom', group_name: 'Notifications' },
		]);
		expect(groups.map((group) => group.group)).toEqual(['Notifications', 'Workspace Events']);
		expect(groups[1]?.templates.map((row) => row.id)).toEqual(['1', '2']);
	});

	it('warns only for selected external routes missing from deployment config', () => {
		const rows = [
			{ ...template, method: 'smtp', methods: ['smtp'] },
			{ ...template, id: 'template-2', method: 'inbox', methods: ['inbox'] },
		];
		expect(unconfiguredNotificationMethods(rows, [])).toEqual(['smtp']);
		expect(unconfiguredNotificationMethods(rows, ['smtp'])).toEqual([]);
		expect(unconfiguredNotificationMethods(rows, undefined)).toEqual([]);
		expect(notificationMethodLabel('smtp')).toBe('SMTP');
	});
});

describe('deployment pause UI authorization hint', () => {
	it('only offers the control to the site owner role', () => {
		const owner = {
			roles: [{ name: 'owner', organization_id: null, display_name: 'Owner' }],
		} as User;
		const member = {
			roles: [{ name: 'member', organization_id: 'org-1', display_name: 'Member' }],
		} as User;
		expect(canManageNotificationSettings(owner)).toBe(true);
		expect(canManageNotificationSettings(member)).toBe(false);
		expect(canManageNotificationSettings(null)).toBe(false);
	});
});
