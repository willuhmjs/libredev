import { afterEach, describe, expect, it, vi } from 'vitest';
import { persistReconnectSession, reconnectSession } from './reconnect';

const SESSION = '123e4567-e89b-42d3-a456-426614174000';
const GENERATED = '123e4567-e89b-42d3-a456-426614174001';

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('terminal reconnect URL persistence', () => {
	it('reuses a valid session without replacing the URL', () => {
		const url = new URL(`https://example.com/terminal?session=${SESSION}&app=code#output`);
		const replace = vi.fn();
		expect(reconnectSession(url)).toBe(SESSION);
		expect(persistReconnectSession(url, replace)).toBe(SESSION);
		expect(replace).not.toHaveBeenCalled();
		expect(url.href).toBe(`https://example.com/terminal?session=${SESSION}&app=code#output`);
	});

	it('creates or replaces missing and invalid sessions while preserving other URL state', () => {
		vi.stubGlobal('crypto', { randomUUID: () => GENERATED });
		for (const raw of [
			'https://example.com/terminal?app=code#output',
			'https://example.com/terminal?session=invalid&app=code#output',
		]) {
			const url = new URL(raw);
			const replace = vi.fn<(next: URL) => void>();
			expect(persistReconnectSession(url, replace)).toBe(GENERATED);
			expect(replace).toHaveBeenCalledOnce();
			const next = replace.mock.calls[0][0];
			expect(next.searchParams.get('session')).toBe(GENERATED);
			expect(next.searchParams.get('app')).toBe('code');
			expect(next.hash).toBe('#output');
			expect(url.searchParams.get('session')).not.toBe(GENERATED);
		}
	});

	it('rejects an invalid generated UUID without changing the URL', () => {
		vi.stubGlobal('crypto', { randomUUID: () => 'invalid' });
		const url = new URL('https://example.com/terminal?app=code');
		const replace = vi.fn();
		expect(() => persistReconnectSession(url, replace)).toThrow(
			'Could not create a terminal session UUID'
		);
		expect(replace).not.toHaveBeenCalled();
		expect(url.searchParams.has('session')).toBe(false);
	});
});
