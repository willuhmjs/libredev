/** Decode an OSC 52 clipboard payload, returning null for queries or invalid data. */
export function decodeOsc52(data: string): string | null {
	const separator = data.indexOf(';');
	if (separator < 0) return null;
	const target = data.slice(0, separator);
	const payload = data.slice(separator + 1);
	if (!/^[cps0-7]+$/.test(target) || payload.length === 0 || payload === '?') return null;
	try {
		const binary = globalThis.atob(payload);
		const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
		return new globalThis.TextDecoder('utf-8', { fatal: true }).decode(bytes);
	} catch {
		return null;
	}
}

/** Write nonempty text when clipboard permission is available. */
export async function writeClipboard(text: string): Promise<boolean> {
	const clipboard = globalThis.navigator.clipboard;
	if (!text || !clipboard) return false;
	try {
		await clipboard.writeText(text);
		return true;
	} catch {
		return false;
	}
}
