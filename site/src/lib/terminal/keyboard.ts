/** Keyboard fields used to identify terminal control sequences. */
export type TerminalKeyEvent = Pick<KeyboardEvent, 'type' | 'key' | 'shiftKey'>;

/** Return the literal newline sequence for Shift+Enter, or null for other keys. */
export function terminalKeyInput(event: TerminalKeyEvent): string | null {
	return event.type === 'keydown' && event.key === 'Enter' && event.shiftKey ? '\u001b\r' : null;
}
