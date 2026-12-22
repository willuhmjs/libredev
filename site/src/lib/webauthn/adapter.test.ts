import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	base64UrlToBytes,
	bytesToBase64Url,
	credentialTransports,
	runPasskeyAssertion,
	runPasskeyCreation,
	serializeCredential,
	WebauthnError,
} from './adapter';
import type { JsonValue } from '../api/types.gen';

// webauthn-rs serializes every byte field as an unpadded base64url string;
// these fixtures mirror `POST /auth/{webauthn/passkeys,passkey}/begin`.
const CREATION_OPTIONS = {
	challenge: 'AAECAw',
	rp: { id: 'app.libre.dev', name: 'libredev' },
	user: { id: 'pXIRfw', name: 'dev@example.com', display_name: 'dev@example.com' },
	pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
	timeout: 60_000,
	excludeCredentials: [{ type: 'public-key', id: 'bG9jYWw', transports: ['internal'] }],
	authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
	attestation: 'none',
} satisfies Record<string, JsonValue>;

const REQUEST_OPTIONS = {
	challenge: 'BAUG',
	timeout: 60_000,
	rpId: 'app.libre.dev',
	allowCredentials: [],
	userVerification: 'required',
} satisfies Record<string, JsonValue>;

interface FakeCredentialInit {
	id: string;
	rawId: number[];
	clientDataJSON: number[];
	extra?: Record<string, unknown>;
	transports?: string[];
}

function fakeCredential(input: FakeCredentialInit) {
	// Browser responses carry binary fields as ArrayBuffer-backed values;
	// extra fields arrive in the same representation the browser uses.
	const extra: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(input.extra ?? {})) {
		extra[key] = Array.isArray(value) ? new Uint8Array(value).buffer : value;
	}
	return {
		id: input.id,
		rawId: new Uint8Array(input.rawId).buffer,
		type: 'public-key',
		authenticatorAttachment: 'platform',
		response: {
			clientDataJSON: new Uint8Array(input.clientDataJSON).buffer,
			...extra,
			getTransports: () => input.transports ?? [],
		},
	};
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('base64url conversion', () => {
	it('round-trips without padding like webauthn-rs serde', () => {
		expect(bytesToBase64Url(new Uint8Array([0, 1, 2, 3]))).toBe('AAECAw');
		expect(base64UrlToBytes('AAECAw')).toEqual(new Uint8Array([0, 1, 2, 3]));
		// Padding-free input of every remainder length decodes.
		expect(base64UrlToBytes('pXIRfw')).toEqual(new Uint8Array([165, 114, 17, 127]));
	});
});

describe('registration ceremony happy path', () => {
	it('converts options to binary, runs create, and serializes the response', async () => {
		const create = vi.fn(async (options: CredentialCreationOptions) => {
			const publicKey = options.publicKey as PublicKeyCredentialCreationOptions;
			expect(publicKey.challenge).toBeInstanceOf(Uint8Array);
			expect(Array.from(publicKey.challenge as Uint8Array)).toEqual([0, 1, 2, 3]);
			expect(Array.from(publicKey.user.id as Uint8Array)).toEqual([165, 114, 17, 127]);
			expect(publicKey.user.displayName).toBe('dev@example.com');
			expect(Array.from(publicKey.excludeCredentials?.[0]?.id as Uint8Array)).toEqual(
				Array.from(base64UrlToBytes('bG9jYWw'))
			);
			return fakeCredential({
				id: 'AAEC',
				rawId: [0, 1, 2],
				clientDataJSON: [4, 5, 6],
				extra: { attestationObject: [7, 8, 9] },
				transports: ['internal'],
			});
		});
		vi.stubGlobal('navigator', { credentials: { create } });

		const credential = await runPasskeyCreation(CREATION_OPTIONS);

		expect(create).toHaveBeenCalledTimes(1);
		expect(credential).toEqual({
			id: 'AAEC',
			rawId: 'AAEC',
			type: 'public-key',
			authenticatorAttachment: 'platform',
			response: {
				clientDataJSON: 'BAUG',
				attestationObject: 'BwgJ',
				transports: ['internal'],
			},
		});
		expect(credentialTransports(credential)).toEqual(['internal']);
	});
});

describe('credential serialization', () => {
	it('uses toJSON response fields already encoded by the browser', () => {
		const credential = {
			id: 'AAEC',
			response: {},
			toJSON: () => ({
				id: 'AAEC',
				rawId: 'AAEC',
				authenticatorAttachment: 'platform',
				response: { clientDataJSON: 'BAUG', attestationObject: 'BwgJ' },
			}),
		} as unknown as Parameters<typeof serializeCredential>[0];

		expect(serializeCredential(credential)).toEqual({
			id: 'AAEC',
			rawId: 'AAEC',
			type: 'public-key',
			authenticatorAttachment: 'platform',
			response: { clientDataJSON: 'BAUG', attestationObject: 'BwgJ' },
		});
	});

	it('passes the server extension requests through to create', async () => {
		const create = vi.fn(async (options: CredentialCreationOptions) => {
			const publicKey = options.publicKey as PublicKeyCredentialCreationOptions & {
				extensions?: Record<string, unknown>;
			};
			// The server's finish policy requires the client to report
			// credential properties, so the requested extension must survive
			// option conversion or the browser never answers with `credProps`.
			expect(publicKey.extensions).toEqual({ credProps: true });
			return fakeCredential({ id: 'AAEC', rawId: [0, 1, 2], clientDataJSON: [4, 5, 6] });
		});
		vi.stubGlobal('navigator', { credentials: { create } });
		await runPasskeyCreation({ ...CREATION_OPTIONS, extensions: { credProps: true } });
		expect(create).toHaveBeenCalledTimes(1);
	});

	it('keeps clientExtensionResults so the server can read credProps.rk', () => {
		const credential = {
			id: 'AAEC',
			response: {},
			getClientExtensionResults: () => ({ credProps: { rk: true } }),
			toJSON: () => ({
				id: 'AAEC',
				rawId: 'AAEC',
				clientExtensionResults: { credProps: { rk: true } },
				response: { clientDataJSON: 'BAUG', attestationObject: 'BwgJ' },
			}),
		} as unknown as Parameters<typeof serializeCredential>[0];

		expect(serializeCredential(credential)).toEqual({
			id: 'AAEC',
			rawId: 'AAEC',
			type: 'public-key',
			response: { clientDataJSON: 'BAUG', attestationObject: 'BwgJ' },
			clientExtensionResults: { credProps: { rk: true } },
		});
	});

	it('omits clientExtensionResults when the browser reports none', () => {
		const credential = {
			id: 'AAEC',
			response: {},
			getClientExtensionResults: () => ({}),
			toJSON: () => ({ id: 'AAEC', rawId: 'AAEC', response: { clientDataJSON: 'BAUG' } }),
		} as unknown as Parameters<typeof serializeCredential>[0];

		expect(serializeCredential(credential)).not.toHaveProperty('clientExtensionResults');
	});

	it('reads standard WebIDL response getters from the prototype', () => {
		const response = Object.create(
			{
				get clientDataJSON() {
					return new Uint8Array([4, 5, 6]).buffer;
				},
				get attestationObject() {
					return new Uint8Array([7, 8, 9]).buffer;
				},
			},
			{
				getTransports: { value: () => ['internal'] },
			}
		) as Record<string, unknown>;
		const credential = {
			id: 'AAEC',
			rawId: new Uint8Array([0, 1, 2]).buffer,
			response,
		} as unknown as Parameters<typeof serializeCredential>[0];

		expect(serializeCredential(credential).response).toEqual({
			clientDataJSON: 'BAUG',
			attestationObject: 'BwgJ',
			transports: ['internal'],
		});
	});
});

describe('assertion ceremony paths', () => {
	it('sends an empty allowCredentials discoverable assertion', async () => {
		const get = vi.fn(async (options: CredentialRequestOptions) => {
			const publicKey = options.publicKey as PublicKeyCredentialRequestOptions;
			expect(publicKey.allowCredentials).toEqual([]);
			expect(publicKey.userVerification).toBe('required');
			return fakeCredential({
				id: 'ZmxhZw',
				rawId: [102, 108, 97, 103],
				clientDataJSON: [4, 5, 6],
				extra: {
					authenticatorData: [1, 2],
					signature: [3, 4],
					userHandle: null,
				},
			});
		});
		vi.stubGlobal('navigator', { credentials: { get } });

		const credential = await runPasskeyAssertion(REQUEST_OPTIONS);

		expect(credential.response).toMatchObject({
			authenticatorData: 'AQI',
			signature: 'AwQ',
			userHandle: null,
		});
	});

	it('maps a dismissed prompt to an honest cancelled failure', async () => {
		const get = vi.fn(async () => {
			throw new DOMException('The operation timed out.', 'NotAllowedError');
		});
		vi.stubGlobal('navigator', { credentials: { get } });

		await expect(runPasskeyAssertion(REQUEST_OPTIONS)).rejects.toMatchObject({
			name: 'WebauthnError',
			reason: 'dismissed',
		});
		await expect(runPasskeyAssertion(REQUEST_OPTIONS)).rejects.toBeInstanceOf(WebauthnError);
	});

	it('reports unsupported browsers without throwing a TypeError', async () => {
		vi.stubGlobal('navigator', {});

		await expect(runPasskeyCreation(CREATION_OPTIONS)).rejects.toMatchObject({
			reason: 'unsupported',
		});
		await expect(runPasskeyAssertion(REQUEST_OPTIONS)).rejects.toMatchObject({
			reason: 'unsupported',
		});
	});

	it('rejects malformed server challenge payloads', async () => {
		vi.stubGlobal('navigator', { credentials: { get: vi.fn() } });

		await expect(runPasskeyAssertion({ nope: true })).rejects.toMatchObject({
			reason: 'rejected',
		});
	});
});
