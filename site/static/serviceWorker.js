/* Classic Web Push worker. Keep this file import-free: it is served directly
 * from /serviceWorker.js and must work without a bundler or module graph. */
const API_BASE = '/api/v1';
const DEFAULT_TARGET = '/notifications';
const LAUNCH_PARAM = 'notification';

function targetUrl(data) {
	try {
		const raw = data && typeof data.url === 'string' ? data.url : DEFAULT_TARGET;
		const target = new URL(raw, self.location.origin);
		if (target.origin !== self.location.origin) return DEFAULT_TARGET;
		return `${target.pathname}${target.search}${target.hash}`;
	} catch {
		return DEFAULT_TARGET;
	}
}

function launchUrl(data) {
	const target = new URL(targetUrl(data), self.location.origin);
	target.searchParams.set(LAUNCH_PARAM, '1');
	return target.href;
}

async function rotationConfig() {
	const response = await fetch(`${API_BASE}/notifications/webpush`, {
		credentials: 'include',
	});
	if (!response.ok) throw new Error('Could not load Web Push rotation settings.');
	const config = await response.json();
	if (!config.enabled || !config.public_key) {
		throw new Error('Web Push is not configured for this deployment.');
	}
	return config;
}

async function updateRotatedSubscription(event) {
	const config = await rotationConfig();
	const applicationServerKey =
		(event.newSubscription && event.newSubscription.options.applicationServerKey) ||
		(event.oldSubscription && event.oldSubscription.options.applicationServerKey) ||
		config.public_key;
	const subscription =
		event.newSubscription ||
		(await self.registration.pushManager.subscribe({
			userVisibleOnly: true,
			applicationServerKey,
		}));
	const json = subscription.toJSON();
	if (!json.endpoint || !json.keys || !json.keys.auth || !json.keys.p256dh) return;

	const headers = { 'Content-Type': 'application/json' };
	// The config endpoint returns only the already-readable double-submit
	// proof; the HttpOnly session token is never exposed to the worker.
	if (config.csrf_token) headers['X-CSRF-Token'] = config.csrf_token;
	const created = await fetch(`${API_BASE}/users/me/webpush/subscription`, {
		method: 'POST',
		headers,
		credentials: 'include',
		body: JSON.stringify({
			endpoint: json.endpoint,
			auth_key: json.keys.auth,
			p256dh_key: json.keys.p256dh,
		}),
	});
	if (!created.ok) throw new Error('Could not save the rotated push subscription.');

	// Do not delete a new subscription when a browser rotated keys in place
	// on the same endpoint; the POST above already replaced those keys.
	if (
		event.oldSubscription &&
		event.oldSubscription.endpoint &&
		event.oldSubscription.endpoint !== json.endpoint
	) {
		const removed = await fetch(`${API_BASE}/users/me/webpush/subscription`, {
			method: 'DELETE',
			headers,
			credentials: 'include',
			body: JSON.stringify({ endpoint: event.oldSubscription.endpoint }),
		});
		if (!removed.ok && removed.status !== 404) {
			throw new Error('Could not remove the old push subscription.');
		}
	}
}

self.addEventListener('install', (event) => {
	event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', (event) => {
	event.waitUntil(self.clients.claim());
});

self.addEventListener('push', (event) => {
	if (!event.data) return;
	event.waitUntil(
		(async () => {
			let payload;
			try {
				payload = event.data.json();
			} catch (error) {
				console.error('Could not parse Web Push payload', error);
				return;
			}
			if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return;
			const data =
				payload.data && typeof payload.data === 'object' && !Array.isArray(payload.data)
					? payload.data
					: {};
			await self.registration.showNotification(payload.title || 'libredev', {
				body: payload.body || '',
				icon: payload.icon || '/favicon.ico',
				tag: payload.tag,
				data: { ...data, url: targetUrl(data) },
				// Declarative Web Push uses this on browsers that support it;
				// notificationclick below covers the others.
				navigate: launchUrl(data),
			});
		})()
	);
});

self.addEventListener('notificationclick', (event) => {
	event.notification.close();
	const target = targetUrl(event.notification.data);
	event.waitUntil(
		(async () => {
			const clients = await self.clients.matchAll({
				type: 'window',
				includeUncontrolled: true,
			});
			for (const client of clients) {
				try {
					if (new URL(client.url).origin !== self.location.origin) continue;
				} catch {
					continue;
				}
				if (typeof client.navigate === 'function' && client.url !== target) {
					await client.navigate(target);
				}
				return client.focus();
			}
			return self.clients.openWindow(target);
		})()
	);
});

self.addEventListener('pushsubscriptionchange', (event) => {
	event.waitUntil(updateRotatedSubscription(event));
});
