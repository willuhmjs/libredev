import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './client';
import {
	getDispatchMethods,
	getNotificationPreferences,
	getNotificationSettings,
	getUnreadCount,
	listInbox,
	listNotificationTemplates,
	markAllInboxRead,
	markNotificationsRead,
	sendCustomNotification,
	sendTestNotification,
	setNotificationRead,
	updateNotificationPreferences,
	updateNotificationSettings,
	updateNotificationTemplateMethod,
} from './notifications';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function page(items: unknown[], nextCursor: string | null) {
	return { items, next_cursor: nextCursor };
}

function inboxRow(id: string, read = false) {
	return {
		id,
		title: `Build failed for dev #3`,
		content: 'The latest build transitioned to failed.',
		created_at: '2026-01-01T00:00:00Z',
		read,
		template_name: 'workspace_manual_build_failed',
	};
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('notification inbox list contract', () => {
	it('requests the canonical path with limit/after/unread and no legacy cursor param', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(page([inboxRow('n1')], null)));
		vi.stubGlobal('fetch', fetchMock);

		await expect(listInbox({ limit: 25, after: 'cursor-1', unread: true })).resolves.toEqual(
			page([inboxRow('n1')], null)
		);

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.pathname).toBe('/api/v1/notifications');
		expect(url.searchParams.get('limit')).toBe('25');
		expect(url.searchParams.get('after')).toBe('cursor-1');
		expect(url.searchParams.get('unread')).toBe('true');
		expect(url.searchParams.has('cursor')).toBe(false);
	});

	it('omits unset filters entirely so server defaults apply', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(page([], null)));
		vi.stubGlobal('fetch', fetchMock);

		await listInbox();

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/notifications');
	});

	it('round-trips next_cursor into the after parameter for the older page', async () => {
		const fetchMock = vi.fn<Fetch>(async (input) => {
			const url = new URL(String(input), 'https://libredev.test');
			return url.searchParams.has('after')
				? jsonResponse(page([inboxRow('n2')], null))
				: jsonResponse(page([inboxRow('n1')], 'cursor-7'));
		});
		vi.stubGlobal('fetch', fetchMock);

		const first = await listInbox({ limit: 1 });
		expect(first.next_cursor).toBe('cursor-7');
		const second = await listInbox({ limit: 1, after: first.next_cursor ?? undefined });

		expect(second.items[0]?.id).toBe('n2');
		const secondUrl = new URL(String(fetchMock.mock.calls[1][0]), 'https://libredev.test');
		expect(secondUrl.searchParams.get('after')).toBe('cursor-7');
	});

	it('surfaces the spec-17 validation envelope from a rejected filter', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(
				{
					message: 'Invalid query parameters.',
					code: 'VALIDATION_FAILED',
					validations: [{ field: 'limit', detail: 'must be between 1 and 100' }],
					request_id: 'req-1',
				},
				400
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		const error = await listInbox({ limit: 500 }).catch((e: unknown) => e);
		expect(error).toBeInstanceOf(ApiError);
		expect((error as ApiError).status).toBe(400);
		expect((error as ApiError).code).toBe('VALIDATION_FAILED');
		expect((error as ApiError).validations?.[0]?.field).toBe('limit');
	});
});

describe('unread count contract', () => {
	it('reads the badge count from the dedicated endpoint', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ count: 7 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(getUnreadCount()).resolves.toEqual({ count: 7 });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/notifications/unread');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});
});

describe('mark-read contract', () => {
	it('sends the id list as PUT with a CSRF proof and returns the transitioned count', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ updated: 2 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(markNotificationsRead(['n1', 'n2'])).resolves.toEqual({ updated: 2 });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/notifications/read');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('PUT');
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
		expect(JSON.parse(String(init?.body))).toEqual({ ids: ['n1', 'n2'] });
	});

	it('resolves updated 0 when every id was already read (idempotent replay)', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ updated: 0 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(markNotificationsRead(['n1'])).resolves.toEqual({ updated: 0 });
	});
});

describe('inbox-wide and per-row read-state contracts', () => {
	it('marks the whole inbox server-side via PUT /notifications/inbox/read-all', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ updated: 12 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(markAllInboxRead()).resolves.toEqual({ updated: 12 });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/notifications/inbox/read-all');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('PUT');
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
	});

	it('marks one row read via PUT /notifications/inbox/{id}/read', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ updated: 1, read: true }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(setNotificationRead('n 1', true)).resolves.toEqual({ updated: 1, read: true });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/notifications/inbox/n%201/read');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual({ read: true });
	});

	it('marks one row unread again with the same verb (both directions)', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ updated: 1, read: false }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(setNotificationRead('n2', false)).resolves.toEqual({ updated: 1, read: false });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/notifications/inbox/n2/read');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body ?? ''))).toEqual({ read: false });
	});

	it('surfaces 404 for foreign or unknown rows without retrying', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ message: 'Not found.', code: 'NOT_FOUND' }, 404)
		);
		vi.stubGlobal('fetch', fetchMock);

		const error = await setNotificationRead('someone-elses-row', true).catch((e: unknown) => e);
		expect(error).toBeInstanceOf(ApiError);
		expect((error as ApiError).status).toBe(404);
	});
});

describe('notification preferences and deployment settings contracts', () => {
	it('reads explicit preferences for the current user', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([{ id: 'template-1', disabled: true, updated_at: '2026-01-01T00:00:00Z' }])
		);
		vi.stubGlobal('fetch', fetchMock);

		await getNotificationPreferences();
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/notifications/preferences');
	});

	it('sends a sparse template_disabled_map with CSRF and returns saved rows', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([{ id: 'template-1', disabled: true, updated_at: '2026-01-01T00:00:00Z' }])
		);
		vi.stubGlobal('fetch', fetchMock);

		await updateNotificationPreferences('me', { 'template-1': true });
		const init = fetchMock.mock.calls[0][1];
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/notifications/preferences');
		expect(init?.method).toBe('PUT');
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
		expect(JSON.parse(String(init?.body))).toEqual({
			template_disabled_map: { 'template-1': true },
		});
	});

	it('loads template metadata and the persisted pause state', async () => {
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(jsonResponse([{ id: 'template-1', name: 'workspace-created' }]))
			.mockResolvedValueOnce(jsonResponse({ notifier_paused: true }));
		vi.stubGlobal('fetch', fetchMock);

		await listNotificationTemplates();
		await expect(getNotificationSettings()).resolves.toEqual({ notifier_paused: true });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/notifications/templates');
		expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/notifications/settings');
	});

	it('saves global pause state through the admin endpoint', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ notifier_paused: true }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(updateNotificationSettings({ notifier_paused: true })).resolves.toEqual({
			notifier_paused: true,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/notifications/settings');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PUT');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			notifier_paused: true,
		});
	});
});

describe('notification event routing contract', () => {
	it('updates a template method and treats 304 as a successful no-change', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const updated = {
			id: 'template-1',
			name: 'workspace-created',
			group_name: 'Workspace Events',
			enabled_by_default: true,
			methods: ['smtp'],
		};
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(jsonResponse(updated))
			.mockResolvedValueOnce(new Response(null, { status: 304 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(updateNotificationTemplateMethod('template-1', 'smtp')).resolves.toEqual(updated);
		await expect(updateNotificationTemplateMethod('template-1', 'smtp')).resolves.toBeNull();

		for (const call of fetchMock.mock.calls) {
			expect(call[0]).toBe('/api/v1/notifications/templates/template-1/method');
			expect(call[1]?.method).toBe('PUT');
			expect(JSON.parse(String(call[1]?.body))).toEqual({ method: 'smtp' });
			expect(new Headers(call[1]?.headers).get('X-CSRF-Token')).toBe('proof');
		}
	});
});

describe('notification troubleshooting contracts', () => {
	it('reads dispatch methods and queues test/custom notifications with CSRF', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(jsonResponse({ available: ['smtp'], default: 'smtp' }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(getDispatchMethods()).resolves.toEqual({
			available: ['smtp'],
			default: 'smtp',
		});
		await sendTestNotification('smtp');
		await sendCustomNotification('Title', 'Message');

		expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/notifications/test');
		expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({ method: 'smtp' });
		expect(fetchMock.mock.calls[2][0]).toBe('/api/v1/notifications/custom');
		expect(JSON.parse(String(fetchMock.mock.calls[2][1]?.body))).toEqual({
			content: { title: 'Title', message: 'Message' },
		});
		for (const call of fetchMock.mock.calls.slice(1)) {
			expect(new Headers(call[1]?.headers).get('X-CSRF-Token')).toBe('proof');
		}
	});
});
