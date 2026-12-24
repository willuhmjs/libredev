import type { NotificationPreference, NotificationTemplate } from './api/notifications';
import type { User } from './api/types.gen';

/** Methods with a completed delivery channel and an administration control. */
export const NOTIFICATION_EVENT_METHODS = ['inbox', 'smtp', 'webhook'] as const;

/** Convert explicit preference rows to the sparse map used by the API. */
export function preferenceMap(
	preferences: readonly NotificationPreference[]
): Record<string, boolean> {
	return Object.fromEntries(
		preferences.map((preference) => [
			preference.id || preference.notification_template_id || '',
			preference.disabled,
		])
	);
}

/** Effective state: an explicit row wins, otherwise the template default wins. */
export function isNotificationDisabled(
	preferences: readonly NotificationPreference[],
	template: NotificationTemplate
): boolean {
	const disabled = preferenceMap(preferences)[template.id];
	return disabled ?? !template.enabled_by_default;
}

/** Human-readable label without changing the stable template identifier. */
export function notificationTemplateLabel(name: string): string {
	return name
		.split(/[-_]/)
		.filter(Boolean)
		.map((part) => part.charAt(0).toUpperCase() + part.slice(1))
		.join(' ');
}

/** The site owner role is the UI hint; the server remains authoritative. */
export function canManageNotificationSettings(user: User | null | undefined): boolean {
	return Boolean(
		user?.roles.some((role) => role.organization_id === null && role.name === 'owner')
	);
}

/** Resolve the route shown by the single-route event administration UI. */
export function notificationTemplateMethod(
	template: NotificationTemplate,
	defaultMethod = 'inbox'
): string {
	return template.method || template.methods.find(Boolean) || defaultMethod;
}

/** Inbox is always available; external options are limited to completed channels. */
export function notificationMethodOptions(available: readonly string[]): string[] {
	return [
		'inbox',
		...available.filter((method) => method === 'smtp' || method === 'webhook'),
	].filter((method, index, methods) => methods.indexOf(method) === index);
}

/** Stable display label for method selectors and status messages. */
export function notificationMethodLabel(method: string): string {
	return method === 'inbox'
		? 'Inbox'
		: method === 'smtp'
			? 'SMTP'
			: method === 'webhook'
				? 'Webhook'
				: method;
}

export interface NotificationTemplateGroup {
	group: string;
	templates: NotificationTemplate[];
}

/** Group and sort event rows without changing their stable identifiers. */
export function groupNotificationTemplates(
	templates: readonly NotificationTemplate[]
): NotificationTemplateGroup[] {
	const groups = new Map<string, NotificationTemplate[]>();
	for (const template of templates) {
		const group = template.group_name || 'Notifications';
		groups.set(group, [...(groups.get(group) ?? []), template]);
	}
	return [...groups.entries()]
		.sort(([left], [right]) => left.localeCompare(right))
		.map(([group, rows]) => ({
			group,
			templates: [...rows].sort((left, right) => left.name.localeCompare(right.name)),
		}));
}

/** External routes selected by templates but not present in deployment config. */
export function unconfiguredNotificationMethods(
	templates: readonly NotificationTemplate[],
	configuredMethods: readonly string[] | undefined,
	defaultMethod = 'inbox'
): string[] {
	if (configuredMethods === undefined) return [];
	return [
		...new Set(
			templates
				.map((template) => notificationTemplateMethod(template, defaultMethod))
				.filter(
					(method) =>
						(method === 'smtp' || method === 'webhook') && !configuredMethods.includes(method)
				)
		),
	].sort();
}
