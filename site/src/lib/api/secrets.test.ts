import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	createUserSecret,
	deleteUserSecret,
	getUserSecret,
	getUserSecretCapabilities,
	importUserSecrets,
	inferUserSecretImportFormat,
	listUserSecrets,
	summarizeUserSecretImport,
	updateUserSecret,
} from './secrets';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('user secret API', () => {
	it('lists value-free metadata in the selected organization', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{
					id: 'secret-id',
					name: 'API_KEY',
					description: '',
					env_name: 'API_KEY',
					file_path: '',
					enabled: true,
					created_at: '2026-01-01T00:00:00Z',
					updated_at: '2026-01-01T00:00:00Z',
				},
			])
		);
		vi.stubGlobal('fetch', fetchMock);

		const secrets = await listUserSecrets('org id');
		expect(secrets[0].name).toBe('API_KEY');
		expect(secrets[0]).not.toHaveProperty('value');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/secrets?organization=org%20id');
	});

	it('sends plaintext only in the create request and encodes the item name', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(
				{
					id: 'secret-id',
					name: 'API_KEY',
					description: '',
					env_name: 'API_KEY',
					file_path: '',
					enabled: true,
					created_at: '2026-01-01T00:00:00Z',
					updated_at: '2026-01-01T00:00:00Z',
				},
				201
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		const created = await createUserSecret('org-id', {
			name: 'API_KEY',
			value: 'plaintext-only-on-write',
			env_name: 'API_KEY',
		});
		expect(created).not.toHaveProperty('value');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({
			name: 'API_KEY',
			value: 'plaintext-only-on-write',
			env_name: 'API_KEY',
		});
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');

		await getUserSecret('org-id', 'API_KEY');
		expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/users/me/secrets/API_KEY?organization=org-id');
	});

	it('supports partial enable/disable updates and delete', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ enabled: false }));
		vi.stubGlobal('fetch', fetchMock);

		await updateUserSecret('org-id', 'API_KEY', { enabled: false, env_name: '' });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			enabled: false,
			env_name: '',
		});

		fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
		await deleteUserSecret('org-id', 'API_KEY');
		expect(fetchMock.mock.calls[1][1]?.method).toBe('DELETE');
	});

	it('posts the typed batch document and summarizes value-free created rows', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(
				[
					{
						id: 'secret-id',
						name: 'API_KEY',
						description: '',
						env_name: 'API_KEY',
						file_path: '',
						enabled: true,
						created_at: '2026-01-01T00:00:00Z',
						updated_at: '2026-01-01T00:00:00Z',
					},
					{
						id: 'secret-id-2',
						name: 'not-an-env-key',
						description: '',
						env_name: '',
						file_path: '',
						enabled: false,
						created_at: '2026-01-01T00:00:00Z',
						updated_at: '2026-01-01T00:00:00Z',
					},
				],
				201
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		const created = await importUserSecrets('org id', {
			format: 'yaml',
			content: 'API_KEY: plaintext-only-on-write',
		});
		expect(created).toHaveLength(2);
		expect(summarizeUserSecretImport(created)).toEqual({
			created: 2,
			warnings: ['not-an-env-key'],
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/secrets/batch?organization=org%20id');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			format: 'yaml',
			content: 'API_KEY: plaintext-only-on-write',
		});
	});

	it('infers only the three supported import formats', () => {
		expect(inferUserSecretImportFormat('secrets.env')).toBe('env');
		expect(inferUserSecretImportFormat('secrets.JSON')).toBe('json');
		expect(inferUserSecretImportFormat('secrets.yaml')).toBe('yaml');
		expect(inferUserSecretImportFormat('secrets.yml')).toBe('yaml');
		expect(inferUserSecretImportFormat('secrets.txt')).toBeNull();
		expect(inferUserSecretImportFormat('env')).toBeNull();
	});

	it('exposes only the safe file-delivery capability', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ file_path_delivery_enabled: false }));
		vi.stubGlobal('fetch', fetchMock);
		await expect(getUserSecretCapabilities()).resolves.toEqual({
			file_path_delivery_enabled: false,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/deployment/user-secrets/capabilities');
	});
});
