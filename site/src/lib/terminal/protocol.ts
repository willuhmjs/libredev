/** JSON text messages carried alongside binary terminal output. */
export type TerminalControl =
	| { type: 'ready'; session: string }
	| { type: 'resize'; cols: number; rows: number }
	| { type: 'exit'; code: number | null };

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Accept only hyphenated UUIDs for terminal agent and session ids. */
export function isUuid(value: string | null): value is string {
	return value !== null && UUID_PATTERN.test(value);
}

/** Serialize a control as JSON, distinct from binary terminal output. */
export function encodeControl(control: TerminalControl): string {
	return JSON.stringify(control);
}

function hasFields(value: object, required: string[], optional: string[] = []): boolean {
	const allowed = new Set([...required, ...optional]);
	return (
		Object.keys(value).every((key) => allowed.has(key)) &&
		required.every((key) => Object.hasOwn(value, key))
	);
}

function isDimension(value: unknown): value is number {
	return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 1000;
}

/** Reject malformed JSON, unknown fields, and invalid control values. */
export function decodeControl(frame: string): TerminalControl {
	let value: unknown;
	try {
		value = JSON.parse(frame);
	} catch {
		throw new Error('Invalid terminal control frame');
	}
	if (typeof value !== 'object' || value === null || Array.isArray(value)) {
		throw new Error('Invalid terminal control frame');
	}
	const type = Reflect.get(value, 'type');
	switch (type) {
		case 'ready': {
			if (!hasFields(value, ['type', 'session'])) break;
			const session = Reflect.get(value, 'session');
			if (typeof session === 'string' && isUuid(session)) {
				return { type: 'ready', session };
			}
			break;
		}
		case 'resize': {
			if (!hasFields(value, ['type', 'cols', 'rows'])) break;
			const cols = Reflect.get(value, 'cols');
			const rows = Reflect.get(value, 'rows');
			if (isDimension(cols) && isDimension(rows)) {
				return { type: 'resize', cols, rows };
			}
			break;
		}
		case 'exit': {
			if (!hasFields(value, ['type'], ['code'])) break;
			const code = Reflect.get(value, 'code');
			if (code === undefined || code === null) return { type: 'exit', code: null };
			if (typeof code === 'number' && Number.isInteger(code)) {
				return { type: 'exit', code };
			}
			break;
		}
	}
	throw new Error('Invalid terminal control frame');
}
