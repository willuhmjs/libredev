import { describe, expect, it } from 'vitest';
import { terminalWebSocketUrl, type TerminalUrlInput } from './url';

const AGENT = '123e4567-e89b-42d3-a456-426614174000';
const SESSION = '123e4567-e89b-42d3-a456-426614174001';
const mockTerminalUrl: TerminalUrlInput = { agentId: AGENT, session: SESSION, cols: 120, rows: 40 };

describe('terminal WebSocket URLs', () => {
	it('builds a secure same-origin URL with dimensions and an allowed shell', () => {
		expect(
			terminalWebSocketUrl(
				{ ...mockTerminalUrl, shell: '/bin/zsh' },
				'https://example.com/a/path?discarded=true'
			)
		).toBe(
			`wss://example.com/api/v1/agents/${AGENT}/terminal?session=${SESSION}&cols=120&rows=40&shell=%2Fbin%2Fzsh`
		);
	});

	it('uses insecure WebSocket transport only for an HTTP base and encodes a trusted app', () => {
		const base = new URL('http://localhost:3000/terminal');
		expect(() => terminalWebSocketUrl(mockTerminalUrl, 'ftp://example.com')).toThrow(
			'Terminal URL base must use HTTP(S)'
		);
		expect(() => terminalWebSocketUrl({ ...mockTerminalUrl, app: 'code server' }, base)).toThrow(
			'Terminal shell and app selectors are invalid'
		);
		expect(terminalWebSocketUrl({ ...mockTerminalUrl, app: 'code-server' }, base)).toBe(
			`ws://localhost:3000/api/v1/agents/${AGENT}/terminal?session=${SESSION}&cols=120&rows=40&app=code-server`
		);
	});

	it('rejects invalid ids, dimensions, and ambiguous or malformed selectors', () => {
		const mockInvalidTerminalUrls: TerminalUrlInput[] = [
			{ ...mockTerminalUrl, agentId: 'invalid' },
			{ ...mockTerminalUrl, session: 'invalid' },
			{ ...mockTerminalUrl, cols: 0 },
			{ ...mockTerminalUrl, rows: 1001 },
			{ ...mockTerminalUrl, cols: 80.5 },
			{ ...mockTerminalUrl, shell: '/bin/sh', app: 'code' },
			{ ...mockTerminalUrl, shell: '', app: '' },
			{ ...mockTerminalUrl, shell: '' },
			{ ...mockTerminalUrl, app: 'code server' },
			{ ...mockTerminalUrl, shell: '/bin/sh\u0000' },
			{ ...mockTerminalUrl, app: 'x'.repeat(257) },
		];
		for (const input of mockInvalidTerminalUrls) {
			expect(() => terminalWebSocketUrl(input, 'https://example.com')).toThrow();
		}
	});
});
