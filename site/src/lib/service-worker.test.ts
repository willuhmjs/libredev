import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { describe, expect, it, vi } from 'vitest';

const workerSource = readFileSync(
	new URL('../../static/serviceWorker.js', import.meta.url),
	'utf8'
);

type Listener = (event: Record<string, unknown>) => void;
type FetchHandler = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function harness(fetchMock = vi.fn()) {
	const listeners = new Map<string, Listener>();
	const showNotification = vi.fn(async () => undefined);
	const self = {
		location: { origin: 'https://libredev.test' },
		skipWaiting: vi.fn(async () => undefined),
		clients: {
			claim: vi.fn(async () => undefined),
			matchAll: vi.fn(async () => [] as Array<Record<string, unknown>>),
			openWindow: vi.fn(async () => undefined),
		},
		registration: {
			showNotification,
			pushManager: { subscribe: vi.fn() },
		},
		addEventListener: (name: string, listener: Listener) => listeners.set(name, listener),
	};
	runInNewContext(workerSource, {
		self,
		fetch: fetchMock,
		URL,
		console,
	});
	return {
		self,
		listeners,
		showNotification,
		fire: async (name: string, event: Record<string, unknown>) => {
			let pending: Promise<unknown> | undefined;
			event.waitUntil = (value: unknown) => {
				pending = Promise.resolve(value);
			};
			const listener = listeners.get(name);
			if (!listener) throw new Error(`missing ${name} listener`);
			listener(event);
			await pending;
		},
	};
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

describe('static Web Push service worker', () => {
	it('shows parsed push payloads and confines navigation to the origin', async () => {
		const { fire, showNotification } = harness();
		await fire('push', {
			data: {
				json: () => ({
					title: 'Build failed',
					body: 'Workspace dev',
					data: { url: 'https://attacker.example/steal' },
				}),
			},
		});
		expect(showNotification).toHaveBeenCalledOnce();
		const [title, options] = showNotification.mock.calls[0]! as unknown as [
			string,
			{ data: { url: string }; navigate: string },
		];
		expect(title).toBe('Build failed');
		expect(options.data.url).toBe('/notifications');
		expect(options.navigate).toBe('https://libredev.test/notifications?notification=1');
	});

	it('focuses an existing same-origin client on notification click', async () => {
		const { self, fire } = harness();
		const focus = vi.fn(async () => undefined);
		const navigate = vi.fn(async () => undefined);
		self.clients.matchAll.mockResolvedValue([
			{ url: 'https://libredev.test/notifications', focus, navigate },
		]);
		await fire('notificationclick', {
			notification: { data: { url: '/notifications' }, close: vi.fn() },
		});
		expect(focus).toHaveBeenCalledOnce();
	});

	it('rotates keys with CSRF and deletes only a distinct old endpoint', async () => {
		const fetchMock = vi.fn<FetchHandler>(async (input) => {
			if (String(input).endsWith('/notifications/webpush')) {
				return jsonResponse({
					enabled: true,
					public_key: 'AQID',
					csrf_token: 'proof',
				});
			}
			return new Response(null, { status: 204 });
		});
		const { fire } = harness(fetchMock);
		const newSubscription = {
			endpoint: 'https://push.example.com/new',
			options: { applicationServerKey: new Uint8Array([1, 2, 3]).buffer },
			toJSON: () => ({
				endpoint: 'https://push.example.com/new',
				keys: { auth: 'new-auth', p256dh: 'new-p256dh' },
			}),
		};
		await fire('pushsubscriptionchange', {
			newSubscription,
			oldSubscription: { endpoint: 'https://push.example.com/old' },
		});
		expect(fetchMock).toHaveBeenCalledTimes(3);
		const post = fetchMock.mock.calls[1];
		expect(String(post[0])).toBe('/api/v1/users/me/webpush/subscription');
		expect(post[1]?.method).toBe('POST');
		expect(new Headers(post[1]?.headers).get('X-CSRF-Token')).toBe('proof');
		expect(JSON.parse(String(post[1]?.body))).toEqual({
			endpoint: 'https://push.example.com/new',
			auth_key: 'new-auth',
			p256dh_key: 'new-p256dh',
		});
		const remove = fetchMock.mock.calls[2];
		expect(remove[1]?.method).toBe('DELETE');
		expect(JSON.parse(String(remove[1]?.body))).toEqual({
			endpoint: 'https://push.example.com/old',
		});
	});

	it('does not delete a new subscription when keys rotate on the same endpoint', async () => {
		const fetchMock = vi.fn<FetchHandler>(async (input) => {
			if (String(input).endsWith('/notifications/webpush')) {
				return jsonResponse({ enabled: true, public_key: 'AQID', csrf_token: 'proof' });
			}
			return new Response(null, { status: 204 });
		});
		const { fire } = harness(fetchMock);
		const subscription = {
			endpoint: 'https://push.example.com/same',
			options: { applicationServerKey: new Uint8Array([1, 2, 3]).buffer },
			toJSON: () => ({
				endpoint: 'https://push.example.com/same',
				keys: { auth: 'new-auth', p256dh: 'new-p256dh' },
			}),
		};
		await fire('pushsubscriptionchange', {
			newSubscription: subscription,
			oldSubscription: { endpoint: 'https://push.example.com/same' },
		});
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(fetchMock.mock.calls[1][1]?.method).toBe('POST');
	});
});
