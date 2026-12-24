import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	createWebpushSubscription,
	deleteWebpushSubscription,
	getWebpushConfig,
	subscribeWebpush,
	subscriptionInput,
	testWebpush,
	unsubscribeWebpush,
	urlBase64ToUint8Array,
} from './webpush';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
type Subscribe = (options: {
	userVisibleOnly: boolean;
	applicationServerKey: Uint8Array;
}) => Promise<PushSubscription>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function browserSubscription(endpoint = 'https://push.example.com/one') {
	return {
		endpoint,
		options: { applicationServerKey: new Uint8Array([1, 2, 3]).buffer },
		toJSON: () => ({
			endpoint,
			keys: { auth: 'auth-secret', p256dh: 'p256dh-secret' },
		}),
		unsubscribe: vi.fn(async () => true),
	} as unknown as PushSubscription;
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('Web Push API contracts', () => {
	it('uses the authenticated config, subscription, and test routes with CSRF', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(jsonResponse({ enabled: true, public_key: 'AQID' }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(getWebpushConfig()).resolves.toEqual({ enabled: true, public_key: 'AQID' });
		await createWebpushSubscription('me', {
			endpoint: 'https://push.example.com/one',
			auth_key: 'auth',
			p256dh_key: 'p256dh',
		});
		await deleteWebpushSubscription('me', 'https://push.example.com/one');
		await testWebpush();

		expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
			'/api/v1/notifications/webpush',
			'/api/v1/users/me/webpush/subscription',
			'/api/v1/users/me/webpush/subscription',
			'/api/v1/users/me/webpush/test',
		]);
		expect(fetchMock.mock.calls[1][1]?.method).toBe('POST');
		expect(fetchMock.mock.calls[2][1]?.method).toBe('DELETE');
		expect(JSON.parse(String(fetchMock.mock.calls[2][1]?.body))).toEqual({
			endpoint: 'https://push.example.com/one',
		});
		for (const call of fetchMock.mock.calls.slice(1)) {
			expect(new Headers(call[1]?.headers).get('X-CSRF-Token')).toBe('proof');
		}
	});

	it('converts VAPID base64url keys and rejects incomplete browser subscriptions', () => {
		expect([...urlBase64ToUint8Array('AQID')]).toEqual([1, 2, 3]);
		expect(() => subscriptionInput({ toJSON: () => ({}) } as unknown as PushSubscription)).toThrow(
			'incomplete'
		);
	});
});

describe('browser subscription lifecycle', () => {
	it('requests permission, subscribes with the VAPID key, and saves the browser keys', async () => {
		const subscription = browserSubscription();
		const subscribe = vi.fn<Subscribe>(async () => subscription);
		const registration = {
			pushManager: { getSubscription: vi.fn(async () => null), subscribe },
		} as unknown as ServiceWorkerRegistration;
		vi.stubGlobal('window', { Notification: {} });
		vi.stubGlobal('navigator', {
			serviceWorker: {
				register: vi.fn(async () => registration),
				ready: Promise.resolve(registration),
			},
		});
		vi.stubGlobal('Notification', { requestPermission: vi.fn(async () => 'granted') });
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(jsonResponse({ enabled: true, public_key: 'AQID' }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(subscribeWebpush()).resolves.toBe(subscription);
		expect(subscribe).toHaveBeenCalledOnce();
		const options = subscribe.mock.calls[0]![0];
		expect(options.userVisibleOnly).toBe(true);
		expect([...(options.applicationServerKey as Uint8Array)]).toEqual([1, 2, 3]);
		expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({
			endpoint: 'https://push.example.com/one',
			auth_key: 'auth-secret',
			p256dh_key: 'p256dh-secret',
		});
	});

	it('keeps the browser subscription when the server delete fails', async () => {
		const subscription = browserSubscription();
		const registration = {
			pushManager: { getSubscription: vi.fn(async () => subscription) },
		} as unknown as ServiceWorkerRegistration;
		vi.stubGlobal('window', { Notification: {} });
		vi.stubGlobal('navigator', {
			serviceWorker: {
				register: vi.fn(async () => registration),
				ready: Promise.resolve(registration),
			},
		});
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () => jsonResponse({ message: 'no' }, 500))
		);

		await expect(unsubscribeWebpush()).rejects.toBeDefined();
		expect(subscription.unsubscribe).not.toHaveBeenCalled();
	});
});
