/** Browser Web Push API client and subscription lifecycle helpers. */

import { api } from './api/client';

export interface WebpushConfig {
	enabled: boolean;
	public_key: string | null;
	/** Present only to authenticated same-origin callers for worker rotation. */
	csrf_token?: string | null;
}

export interface WebpushSubscriptionInput {
	endpoint: string;
	auth_key: string;
	p256dh_key: string;
}

export function getWebpushConfig(): Promise<WebpushConfig> {
	return api<WebpushConfig>('/notifications/webpush');
}

export function createWebpushSubscription(
	user: string,
	input: WebpushSubscriptionInput
): Promise<void> {
	return api<void>(`/users/${encodeURIComponent(user)}/webpush/subscription`, {
		method: 'POST',
		body: input,
	});
}

export function deleteWebpushSubscription(user: string, endpoint: string): Promise<void> {
	return api<void>(`/users/${encodeURIComponent(user)}/webpush/subscription`, {
		method: 'DELETE',
		body: { endpoint },
	});
}

export function testWebpush(user = 'me'): Promise<void> {
	return api<void>(`/users/${encodeURIComponent(user)}/webpush/test`, {
		method: 'POST',
		body: {},
	});
}

export function webpushSupported(): boolean {
	return (
		typeof window !== 'undefined' &&
		typeof navigator !== 'undefined' &&
		'Notification' in window &&
		'serviceWorker' in navigator
	);
}

/** Register the classic static worker and wait until it controls the origin. */
export async function registerWebpushWorker(): Promise<ServiceWorkerRegistration | null> {
	if (!webpushSupported()) return null;
	await navigator.serviceWorker.register('/serviceWorker.js', { scope: '/' });
	return navigator.serviceWorker.ready;
}

export async function currentWebpushSubscription(): Promise<PushSubscription | null> {
	const registration = await registerWebpushWorker();
	if (!registration) return null;
	return registration.pushManager.getSubscription();
}

/** Convert the VAPID base64url string to the PushManager key representation. */
export function urlBase64ToUint8Array(value: string): Uint8Array<ArrayBuffer> {
	const padded = value.replace(/-/g, '+').replace(/_/g, '/');
	const withPadding = padded.padEnd(Math.ceil(padded.length / 4) * 4, '=');
	const binary = atob(withPadding);
	const bytes = new Uint8Array(binary.length);
	for (let index = 0; index < binary.length; index += 1) {
		bytes[index] = binary.charCodeAt(index);
	}
	return bytes;
}

/** Subscribe or refresh the current browser's server-side subscription. */
export async function subscribeWebpush(): Promise<PushSubscription> {
	const registration = await registerWebpushWorker();
	if (!registration) throw new Error('This browser does not support Web Push.');
	const config = await getWebpushConfig();
	if (!config.enabled || !config.public_key) {
		throw new Error('Web Push is not configured for this deployment.');
	}

	let subscription = await registration.pushManager.getSubscription();
	if (subscription && !sameApplicationServerKey(subscription, config.public_key)) {
		// A VAPID rotation invalidates the old browser key. Replace it rather
		// than saving encryption keys for a subscription the server cannot use.
		await subscription.unsubscribe();
		subscription = null;
	}
	if (!subscription) {
		const permission = await Notification.requestPermission();
		if (permission !== 'granted') {
			throw new Error(
				'Notifications are blocked by your browser. Allow notifications for this site in your browser settings.'
			);
		}
		subscription = await registration.pushManager.subscribe({
			userVisibleOnly: true,
			applicationServerKey: urlBase64ToUint8Array(config.public_key),
		});
	}
	await createWebpushSubscription('me', subscriptionInput(subscription));
	return subscription;
}

/** Delete the server row first; a failed delete leaves the browser subscription intact. */
export async function unsubscribeWebpush(): Promise<void> {
	const registration = await registerWebpushWorker();
	if (!registration) return;
	const subscription = await registration.pushManager.getSubscription();
	if (!subscription) return;
	await deleteWebpushSubscription('me', subscription.endpoint);
	await subscription.unsubscribe();
}

export function subscriptionInput(subscription: PushSubscription): WebpushSubscriptionInput {
	const json = subscription.toJSON();
	if (!json.endpoint || !json.keys?.auth || !json.keys.p256dh) {
		throw new Error('The browser returned an incomplete push subscription.');
	}
	return {
		endpoint: json.endpoint,
		auth_key: json.keys.auth,
		p256dh_key: json.keys.p256dh,
	};
}

function sameApplicationServerKey(subscription: PushSubscription, expected: string): boolean {
	const current = subscription.options.applicationServerKey;
	if (!current) return false;
	const bytes = new Uint8Array(current);
	let binary = '';
	for (const byte of bytes) binary += String.fromCharCode(byte);
	const encoded = btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
	return encoded === expected.replace(/=+$/g, '');
}
