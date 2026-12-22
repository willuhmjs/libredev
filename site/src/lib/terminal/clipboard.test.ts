import { afterEach, describe, expect, it, vi } from 'vitest';
import { decodeOsc52, writeClipboard } from './clipboard';
import { terminalKeyInput } from './keyboard';

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('terminal clipboard behavior', () => {
	it('decodes UTF-8 OSC 52 writes and rejects queries or invalid payloads', () => {
		const payload = globalThis.btoa(
			String.fromCharCode(...new globalThis.TextEncoder().encode('hello \u2603'))
		);
		expect(decodeOsc52(`c;${payload}`)).toBe('hello \u2603');
		expect(decodeOsc52('c;?')).toBeNull();
		expect(decodeOsc52('x;SGVsbG8=')).toBeNull();
		expect(decodeOsc52('c;%%%')).toBeNull();
		expect(decodeOsc52(`c;${globalThis.btoa(String.fromCharCode(0xff))}`)).toBeNull();
		expect(decodeOsc52('missing-separator')).toBeNull();
	});

	it('writes nonempty clipboard text and reports unavailable permission', async () => {
		const writeText = vi.fn().mockResolvedValue(undefined);
		vi.stubGlobal('navigator', { clipboard: { writeText } });
		await expect(writeClipboard('selected text')).resolves.toBe(true);
		expect(writeText).toHaveBeenCalledWith('selected text');
		await expect(writeClipboard('')).resolves.toBe(false);
		expect(writeText).toHaveBeenCalledOnce();
		writeText.mockRejectedValueOnce(new Error('denied'));
		await expect(writeClipboard('denied')).resolves.toBe(false);
	});

	it('maps only Shift+Enter to the literal ESC CR input sequence', () => {
		expect(terminalKeyInput({ type: 'keydown', key: 'Enter', shiftKey: true })).toBe('\u001b\r');
		expect(terminalKeyInput({ type: 'keydown', key: 'Enter', shiftKey: false })).toBeNull();
		expect(terminalKeyInput({ type: 'keyup', key: 'Enter', shiftKey: true })).toBeNull();
		expect(terminalKeyInput({ type: 'keydown', key: 'a', shiftKey: true })).toBeNull();
	});
});
