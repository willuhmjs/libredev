import { isUuid } from './protocol';

/** Ignore missing and non-canonical session parameters. */
export function reconnectSession(url: URL): string | null {
	const session = url.searchParams.get('session');
	return isUuid(session) ? session : null;
}

/** Create a missing or invalid session while preserving other URL state. */
export function persistReconnectSession(url: URL, replace: (next: URL) => void): string {
	const existing = reconnectSession(url);
	if (existing) return existing;
	const session = globalThis.crypto.randomUUID();
	if (!isUuid(session)) throw new Error('Could not create a terminal session UUID');
	const next = new URL(url.href);
	next.searchParams.set('session', session);
	replace(next);
	return session;
}
