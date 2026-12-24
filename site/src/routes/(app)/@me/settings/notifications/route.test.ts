import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(...segments: string[]): string {
	return readFileSync(new URL(segments.join('/'), import.meta.url), 'utf8');
}

const page = source('+page.svelte');
const component = source('../../../../../lib/components/notification-events.svelte');

describe('notification event routing administration UI', () => {
	it('mounts the event router with deployment permission and deployment config state', () => {
		expect(page).toContain('<NotificationEvents');
		expect(page).toContain('availableMethods={NOTIFICATION_EVENT_METHODS}');
		expect(page).toContain('configuredMethods={dispatchMethods.data?.available}');
		expect(page).toContain('canEdit={canManage}');
		expect(page).toContain('Only deployment administrators can change event routing.');
	});

	it('uses the template-method mutation and accessible grouped selectors', () => {
		expect(component).toContain('updateNotificationTemplateMethod(template.id, method)');
		expect(component).toContain('groupNotificationTemplates(templates)');
		expect(component).toContain('aria-label={`Notification method for ${template.name}`}');
		expect(component).toContain('disabled={!canEdit || saving === template.id}');
		expect(component).toContain('data-testid="notification-template-row"');
	});

	it('surfaces configuration warnings and mutation failures', () => {
		expect(component).toContain('unconfiguredNotificationMethods');
		expect(component).toContain('role="alert"');
		expect(component).toContain('Could not update the notification method.');
		expect(component).toContain('role="status"');
		expect(component).toContain('Notification method is already selected.');
	});
});
