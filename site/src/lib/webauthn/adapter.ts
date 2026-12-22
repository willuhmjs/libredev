/**
 * The site's only WebAuthn surface (spec 10, "WebAuthn / passkeys and MFA").
 *
 * The server hands back `PublicKeyCredentialCreationOptions` /
 * `...RequestOptions` JSON from `webauthn-rs`, where every byte field is a
 * base64url string; `navigator.credentials` wants `Uint8Array`s and answers
 * with `ArrayBuffer`s. This module converts both directions so API and page
 * code never touch binary data.
 *
 * Test seam: everything funnels through `globalThis.navigator.credentials`,
 * so tests stub that global instead of the module internals.
 */

import type { JsonValue } from '../api/types.gen';

/** Why a ceremony did not produce a credential, with honest prose. */
export type WebauthnFailureReason = 'unsupported' | 'dismissed' | 'rejected';

export class WebauthnError extends Error {
	readonly reason: WebauthnFailureReason;

	constructor(reason: WebauthnFailureReason, message: string) {
		super(message);
		this.name = 'WebauthnError';
		this.reason = reason;
	}
}

/** The serialized credential POSTed to the server as `credential`. */
export type SerializedCredential = {
	id: string;
	rawId: string;
	type: 'public-key';
	authenticatorAttachment?: string;
	response: Record<string, string | string[] | null>;
	/**
	 * Client extension outputs (`clientExtensionResults` on the WebAuthn
	 * JSON). The server's passkey finish policy reads the `credProps.rk`
	 * residency report out of this field, so it must survive serialization.
	 */
	clientExtensionResults?: Record<string, JsonValue>;
};

interface CredentialLike {
	id: string;
	rawId?: ArrayBuffer;
	type?: string;
	authenticatorAttachment?: string | null;
	getClientExtensionResults?: () => Record<string, unknown>;
	toJSON?: () => {
		id?: string;
		rawId?: string;
		authenticatorAttachment?: string;
		clientExtensionResults?: Record<string, unknown>;
		response?: Record<string, unknown>;
	};
	response: {
		getTransports?: () => string[];
		[key: string]: unknown;
	};
}

interface CredentialContainer {
	create?: (options: CredentialCreationOptions) => Promise<unknown>;
	get?: (options: CredentialRequestOptions) => Promise<unknown>;
}

function credentialContainer(): CredentialContainer | undefined {
	const nav = (globalThis as { navigator?: Navigator }).navigator;
	return nav?.credentials as CredentialContainer | undefined;
}

/** Base64url decode, padding-tolerant like the server's serde decoder. */
export function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
	const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
	const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
	const binary = atob(padded);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

/** Base64url encode without padding, matching `webauthn-rs` expectations. */
export function bytesToBase64Url(bytes: ArrayBuffer | Uint8Array): string {
	const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
	let binary = '';
	for (const byte of view) binary += String.fromCharCode(byte);
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function asRecord(value: JsonValue | undefined, what: string): Record<string, JsonValue> {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) {
		throw new WebauthnError('rejected', `The server sent an invalid ${what} payload.`);
	}
	return value as Record<string, JsonValue>;
}

function decodeAllowList(value: JsonValue | undefined): PublicKeyCredentialDescriptor[] {
	if (!Array.isArray(value)) return [];
	const out: PublicKeyCredentialDescriptor[] = [];
	for (const entry of value) {
		if (typeof entry !== 'object' || entry === null) continue;
		const record = entry as Record<string, JsonValue>;
		if (typeof record.id !== 'string') continue;
		out.push({
			type: 'public-key',
			id: base64UrlToBytes(record.id),
			transports: Array.isArray(record.transports)
				? (record.transports.filter((t) => typeof t === 'string') as AuthenticatorTransport[])
				: undefined,
		});
	}
	return out;
}

/** Convert a `PublicKeyCredentialCreationOptions` JSON payload. */
export function toCreationOptions(payload: JsonValue): PublicKeyCredentialCreationOptions {
	const value = asRecord(payload, 'registration challenge');
	const rp = asRecord(value.rp, 'relying party');
	const user = asRecord(value.user, 'user');
	const challenge = typeof value.challenge === 'string' ? value.challenge : null;
	if (!challenge) {
		throw new WebauthnError(
			'rejected',
			'The server sent a registration challenge without a challenge.'
		);
	}
	return {
		rp: {
			id: typeof rp.id === 'string' ? rp.id : undefined,
			name: typeof rp.name === 'string' ? rp.name : '',
		},
		user: {
			id: base64UrlToBytes(typeof user.id === 'string' ? user.id : ''),
			name: typeof user.name === 'string' ? user.name : '',
			displayName:
				typeof user.displayName === 'string'
					? user.displayName
					: typeof user.display_name === 'string'
						? user.display_name
						: '',
		},
		challenge: base64UrlToBytes(challenge),
		pubKeyCredParams: Array.isArray(value.pubKeyCredParams)
			? value.pubKeyCredParams.flatMap((param) => {
					if (typeof param !== 'object' || param === null) return [];
					const record = param as Record<string, JsonValue>;
					if (typeof record.type !== 'string' || typeof record.alg !== 'number') return [];
					return [{ type: record.type as PublicKeyCredentialType, alg: record.alg }];
				})
			: [
					{ type: 'public-key', alg: -7 },
					{ type: 'public-key', alg: -257 },
				],
		timeout: typeof value.timeout === 'number' ? value.timeout : undefined,
		excludeCredentials: decodeAllowList(value.excludeCredentials),
		authenticatorSelection:
			typeof value.authenticatorSelection === 'object' && value.authenticatorSelection !== null
				? (value.authenticatorSelection as AuthenticatorSelectionCriteria)
				: undefined,
		attestation:
			typeof value.attestation === 'string'
				? (value.attestation as AttestationConveyancePreference)
				: 'none',
		// JSON extension inputs pass through untouched (the server requests
		// `credProps` so finish can enforce its residency policy).
		extensions:
			typeof value.extensions === 'object' &&
			value.extensions !== null &&
			!Array.isArray(value.extensions)
				? (value.extensions as PublicKeyCredentialCreationOptions['extensions'])
				: undefined,
	} as PublicKeyCredentialCreationOptions;
}

/** Convert a `PublicKeyCredentialRequestOptions` JSON payload. */
export function toRequestOptions(payload: JsonValue): PublicKeyCredentialRequestOptions {
	const value = asRecord(payload, 'sign-in challenge');
	const challenge = typeof value.challenge === 'string' ? value.challenge : null;
	if (!challenge) {
		throw new WebauthnError('rejected', 'The server sent a sign-in challenge without a challenge.');
	}
	return {
		challenge: base64UrlToBytes(challenge),
		timeout: typeof value.timeout === 'number' ? value.timeout : undefined,
		rpId: typeof value.rpId === 'string' ? value.rpId : undefined,
		allowCredentials: decodeAllowList(value.allowCredentials),
		userVerification: 'required',
	};
}

/** Serialize a browser credential to the JSON body the API expects. */
export function serializeCredential(credential: CredentialLike): SerializedCredential {
	const json = credential.toJSON?.() ?? {};
	const source = json.response ?? credential.response;
	const response: Record<string, string | string[] | null> = {};
	// WebIDL attributes live on the response prototype, so Object.entries()
	// alone can silently omit every binary field. toJSON() covers modern
	// browsers; these explicit reads cover older implementations.
	const keys = new Set([
		...Object.keys(source),
		'clientDataJSON',
		'attestationObject',
		'authenticatorData',
		'signature',
		'userHandle',
	]);
	for (const key of keys) {
		const raw = source[key];
		if (typeof raw === 'function' || raw === undefined) continue;
		if (typeof raw === 'string') response[key] = raw;
		else if (raw instanceof ArrayBuffer) response[key] = bytesToBase64Url(raw);
		else if (ArrayBuffer.isView(raw)) response[key] = bytesToBase64Url(raw as Uint8Array);
		else if (raw === null) response[key] = null;
		else if (Array.isArray(raw) && raw.every((entry) => typeof entry === 'string')) {
			response[key] = raw as string[];
		}
	}
	if (typeof credential.response.getTransports === 'function') {
		response.transports = credential.response.getTransports();
	}
	const serialized: SerializedCredential = {
		id: json.id ?? credential.id,
		rawId: json.rawId ?? (credential.rawId ? bytesToBase64Url(credential.rawId) : credential.id),
		type: 'public-key',
		response,
	};
	// The WebAuthn JSON name is `clientExtensionResults`; the server parses
	// it as the registration extension outputs and enforces the passkey
	// residency policy from `credProps.rk`. Extension outputs are plain
	// JSON, which is exactly what `toJSON` and the WebIDL return.
	const extensionResults: Record<string, unknown> | undefined =
		credential.getClientExtensionResults?.() ?? json.clientExtensionResults;
	if (extensionResults && Object.keys(extensionResults).length > 0) {
		serialized.clientExtensionResults = extensionResults as Record<string, JsonValue>;
	}
	const attachment = json.authenticatorAttachment ?? credential.authenticatorAttachment;
	if (attachment) serialized.authenticatorAttachment = attachment;
	return serialized;
}

function mapCeremonyError(error: unknown, what: string): WebauthnError {
	const name = error instanceof DOMException || error instanceof Error ? error.name : '';
	if (name === 'NotAllowedError') {
		return new WebauthnError('dismissed', `The ${what} request was dismissed or timed out.`);
	}
	if (name === 'NotSupportedError' || name === 'InvalidStateError') {
		return new WebauthnError('unsupported', `This browser cannot complete the ${what} request.`);
	}
	return new WebauthnError('rejected', `The browser rejected the ${what} request.`);
}

/** Run `navigator.credentials.create` for a registration ceremony. */
export async function runPasskeyCreation(payload: JsonValue): Promise<SerializedCredential> {
	const container = credentialContainer();
	if (!container?.create) {
		throw new WebauthnError('unsupported', 'This browser does not support passkeys.');
	}
	let credential: unknown;
	try {
		credential = await container.create({ publicKey: toCreationOptions(payload) });
	} catch (error) {
		if (error instanceof WebauthnError) throw error;
		throw mapCeremonyError(error, 'passkey creation');
	}
	if (!credential || typeof credential !== 'object') {
		throw new WebauthnError('rejected', 'The browser returned no passkey to register.');
	}
	return serializeCredential(credential as CredentialLike);
}

/** Run `navigator.credentials.get` for a discoverable-credential assertion. */
export async function runPasskeyAssertion(payload: JsonValue): Promise<SerializedCredential> {
	const container = credentialContainer();
	if (!container?.get) {
		throw new WebauthnError('unsupported', 'This browser does not support passkeys.');
	}
	let credential: unknown;
	try {
		credential = await container.get({ publicKey: toRequestOptions(payload) });
	} catch (error) {
		if (error instanceof WebauthnError) throw error;
		throw mapCeremonyError(error, 'passkey sign-in');
	}
	if (!credential || typeof credential !== 'object') {
		throw new WebauthnError('dismissed', 'No passkey was selected.');
	}
	return serializeCredential(credential as CredentialLike);
}

/** Transports reported by the authenticator, for the finish request body. */
export function credentialTransports(credential: SerializedCredential): string[] {
	const transports = credential.response.transports;
	return Array.isArray(transports) ? transports : [];
}
