import {
	CONTAINER_USER_PATTERN,
	TERMINAL_CONTAINER_PARAM,
	TERMINAL_CONTAINER_USER_PARAM,
} from '../api/devcontainers';
import { isUuid } from './protocol';

/** Dimensions and trusted launch selectors for one terminal attach. */
export interface TerminalUrlInput {
	agentId: string;
	session: string;
	cols: number;
	rows: number;
	shell?: string;
	app?: string;
	/**
	 * DC-TERM exec target (spec 38 section 10): resolves server-side to a
	 * child of this parent agent by child id or name; unknown or foreign
	 * values answer 404 LDC20. Unset keeps the request byte-identical to the
	 * plain agent terminal.
	 */
	container?: string;
	/** User switch requested inside the child; pattern-enforced, LDC21 refusal if unavailable. */
	containerUser?: string;
}

/** Use WSS for HTTPS origins and WS only for HTTP origins. */
export function terminalWebSocketUrl(
	input: TerminalUrlInput,
	baseUrl: string | URL = globalThis.location.href
): string {
	if (!isUuid(input.agentId) || !isUuid(input.session)) {
		throw new Error('Terminal agent and session ids must be UUIDs');
	}
	if (input.shell !== undefined && input.app !== undefined) {
		throw new Error('Choose either a shell or an app');
	}
	for (const selector of [input.shell, input.app]) {
		if (
			selector !== undefined &&
			(selector.length === 0 ||
				selector.length > 256 ||
				selector.includes('\0') ||
				/\s/.test(selector))
		) {
			throw new Error('Terminal shell and app selectors are invalid');
		}
	}
	if (
		input.container !== undefined &&
		(input.container.length === 0 ||
			input.container.length > 256 ||
			input.container.includes('\0') ||
			/\s/.test(input.container))
	) {
		throw new Error('Terminal container selector is invalid');
	}
	if (input.containerUser !== undefined && !CONTAINER_USER_PATTERN.test(input.containerUser)) {
		throw new Error('Terminal container user must match [a-z0-9._-]{1,32}');
	}
	for (const dimension of [input.cols, input.rows]) {
		if (!Number.isInteger(dimension) || dimension < 1 || dimension > 1000) {
			throw new Error('Terminal dimensions are invalid');
		}
	}
	const base = typeof baseUrl === 'string' ? new URL(baseUrl) : new URL(baseUrl.href);
	if (base.protocol !== 'http:' && base.protocol !== 'https:') {
		throw new Error('Terminal URL base must use HTTP(S)');
	}
	const url = new URL(`/api/v1/agents/${encodeURIComponent(input.agentId)}/terminal`, base);
	url.protocol = base.protocol === 'https:' ? 'wss:' : 'ws:';
	url.searchParams.set('session', input.session);
	url.searchParams.set('cols', String(input.cols));
	url.searchParams.set('rows', String(input.rows));
	if (input.shell !== undefined) url.searchParams.set('shell', input.shell);
	if (input.app !== undefined) url.searchParams.set('app', input.app);
	// Spec 38 section 18: the terminal route keeps its shape and gains the
	// two container params; they are absent unless requested, so default
	// agent terminals stay byte-identical.
	if (input.container !== undefined) {
		url.searchParams.set(TERMINAL_CONTAINER_PARAM, input.container);
	}
	if (input.containerUser !== undefined) {
		url.searchParams.set(TERMINAL_CONTAINER_USER_PARAM, input.containerUser);
	}
	return url.href;
}
