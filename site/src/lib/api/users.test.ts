import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	activateUser,
	createUser,
	deleteUser,
	getUser,
	listAssignableRoles,
	listUserOrganizations,
	listUsers,
	suspendUser,
	updateUser,
	updateUserPassword,
	updateUserSiteRoles,
} from './users';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const USER_ID = '018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55';

function userBody(overrides: Record<string, unknown> = {}): Response {
	return new Response(
		JSON.stringify({
			id: USER_ID,
			username: 'ada',
			name: 'Ada Lovelace',
			avatar_url: '',
			email: 'ada@example.com',
			created_at: '2026-01-01T00:00:00Z',
			updated_at: '2026-01-02T00:00:00Z',
			last_seen_at: null,
			status: 'dormant',
			login_type: 'password',
			is_service_account: false,
			organization_ids: ['org-1'],
			roles: [],
			...overrides,
		}),
		{ status: 200, headers: { 'Content-Type': 'application/json' } }
	);
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function stubCsrf(): void {
	vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('GET /users list contract', () => {
	it('sends only the set filters and pins the page path', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ items: [], next_cursor: null }));
		vi.stubGlobal('fetch', fetchMock);

		await listUsers({ q: 'ada', status: 'active', limit: 50 });

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.pathname).toBe('/api/v1/users');
		expect(url.searchParams.get('q')).toBe('ada');
		expect(url.searchParams.get('status')).toBe('active');
		expect(url.searchParams.has('after')).toBe(false);
	});

	it('pins the machine-principal filter', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ items: [], next_cursor: null }));
		vi.stubGlobal('fetch', fetchMock);

		await listUsers({ service_account: true });

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.searchParams.get('service_account')).toBe('true');
	});
});

describe('user lookup contract', () => {
	it('reads one user by username with the path segment encoded', async () => {
		const fetchMock = vi.fn<Fetch>(async () => userBody());
		vi.stubGlobal('fetch', fetchMock);

		await expect(getUser('ada lovelace/1')).resolves.toMatchObject({ username: 'ada' });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/ada%20lovelace%2F1');
	});
});

describe('POST /users create contract', () => {
	it('posts the create body with the CSRF proof and returns the created user', async () => {
		stubCsrf();
		const fetchMock = vi.fn<Fetch>(async () => userBody({ status: 'dormant' }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			createUser({
				username: 'ada',
				email: 'ada@example.com',
				name: 'Ada Lovelace',
				password: 's3cure-passphrase!',
				organization_ids: ['018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00'],
				status: 'active',
			})
		).resolves.toMatchObject({ username: 'ada' });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({
			username: 'ada',
			email: 'ada@example.com',
			name: 'Ada Lovelace',
			password: 's3cure-passphrase!',
			organization_ids: ['018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00'],
			status: 'active',
		});
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
	});

	it('creates a machine principal without email or password credentials', async () => {
		stubCsrf();
		const fetchMock = vi.fn<Fetch>(async () =>
			userBody({
				username: 'ci',
				email: '',
				login_type: 'none',
				is_service_account: true,
				status: 'active',
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		await createUser({
			username: 'ci',
			service_account: true,
			login_type: 'none',
			status: 'active',
			organization_ids: ['018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00'],
		});

		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			username: 'ci',
			service_account: true,
			login_type: 'none',
			status: 'active',
			organization_ids: ['018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00'],
		});
	});

	it('omits optional fields instead of sending empty placeholders', async () => {
		stubCsrf();
		const fetchMock = vi.fn<Fetch>(async () => userBody());
		vi.stubGlobal('fetch', fetchMock);

		await createUser({ username: 'ada', email: 'ada@example.com' });

		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			username: 'ada',
			email: 'ada@example.com',
		});
	});

	it('surfaces the 409 duplicate-field envelope', async () => {
		stubCsrf();
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse({ message: 'The username is already in use.', code: 'CONFLICT' }, 409)
			)
		);

		await expect(createUser({ username: 'ada', email: 'a@x.io' })).rejects.toMatchObject({
			status: 409,
			message: 'The username is already in use.',
		});
	});

	it('surfaces the 403 RBAC denial', async () => {
		stubCsrf();
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(
					{ message: 'You do not have permission to perform this action.', code: 'FORBIDDEN' },
					403
				)
			)
		);

		await expect(createUser({ username: 'ada', email: 'a@x.io' })).rejects.toMatchObject({
			status: 403,
		});
	});
});

describe('GET /users/roles catalog contract', () => {
	it('unwraps the { roles } envelope', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				roles: [
					{
						id: 'role-1',
						name: 'owner',
						display_name: 'Owner',
						organization_id: null,
						is_system: true,
						grants: [{ level: 'site', effect: 'allow', resource_type: '*', action: '*' }],
					},
					{
						id: 'role-2',
						name: 'org-admin',
						display_name: 'Organization Admin',
						organization_id: 'org-1',
						is_system: true,
						grants: [],
					},
				],
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const roles = await listAssignableRoles();
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/roles');
		expect(fetchMock.mock.calls[0][1]?.method ?? 'GET').toBe('GET');
		expect(roles.map((role) => role.name)).toEqual(['owner', 'org-admin']);
	});
});

describe('PATCH /users/{user} profile contract', () => {
	it('patches the given fields with the identifier encoded', async () => {
		stubCsrf();
		const fetchMock = vi.fn<Fetch>(async () => userBody({ username: 'ada2' }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			updateUser('ada lovelace', { username: 'ada2', avatar_url: '' })
		).resolves.toMatchObject({ username: 'ada2' });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/ada%20lovelace');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PATCH');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			username: 'ada2',
			avatar_url: '',
		});
	});

	it('surfaces the server validation envelope on a bad username', async () => {
		stubCsrf();
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(
					{
						message: 'Invalid request body.',
						code: 'VALIDATION',
						validations: [{ field: 'username', detail: 'must be 1-64 characters' }],
					},
					400
				)
			)
		);

		await expect(updateUser(USER_ID, { username: 'no good' })).rejects.toMatchObject({
			status: 400,
			validations: [{ field: 'username', detail: 'must be 1-64 characters' }],
		});
	});
});

describe('PUT /users/{user}/password contract', () => {
	it('sends an admin reset without old_password', async () => {
		stubCsrf();
		const fetchMock = vi.fn<Fetch>(async () => userBody());
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			updateUserPassword(USER_ID, { password: 'rotated-passphrase!' })
		).resolves.toMatchObject({ username: 'ada' });

		expect(fetchMock.mock.calls[0][0]).toBe(`/api/v1/users/${USER_ID}/password`);
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PUT');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			password: 'rotated-passphrase!',
		});
	});

	it('sends old_password for the self-service change', async () => {
		stubCsrf();
		const fetchMock = vi.fn<Fetch>(async () => userBody());
		vi.stubGlobal('fetch', fetchMock);

		await updateUserPassword('ada', { old_password: 'now', password: 'later' });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			old_password: 'now',
			password: 'later',
		});
	});

	it('surfaces the wrong-current-password 403', async () => {
		stubCsrf();
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse({ message: 'The provided password is incorrect.', code: 'FORBIDDEN' }, 403)
			)
		);

		await expect(
			updateUserPassword('ada', { old_password: 'wrong', password: 'fresh-pass-1234' })
		).rejects.toMatchObject({ status: 403, message: 'The provided password is incorrect.' });
	});
});

describe('PUT /users/{user}/roles contract', () => {
	it('replaces the site role set by name', async () => {
		stubCsrf();
		const fetchMock = vi.fn<Fetch>(async () => userBody());
		vi.stubGlobal('fetch', fetchMock);

		await expect(updateUserSiteRoles('ada', ['admin', 'template-admin'])).resolves.toMatchObject({
			username: 'ada',
		});

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/ada/roles');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PUT');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			roles: ['admin', 'template-admin'],
		});
	});

	it('surfaces the unknown-role validation on 400', async () => {
		stubCsrf();
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(
					{
						message: 'Invalid request body.',
						validations: [{ field: 'roles', detail: 'unknown site role "ghost"' }],
					},
					400
				)
			)
		);

		await expect(updateUserSiteRoles('ada', ['ghost'])).rejects.toMatchObject({
			status: 400,
		});
	});
});

describe('status transition contract', () => {
	it('activates with PUT /users/{user}/status/activate and no body', async () => {
		stubCsrf();
		const fetchMock = vi.fn<Fetch>(async () => userBody({ status: 'active' }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(activateUser('ada')).resolves.toMatchObject({ status: 'active' });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/ada/status/activate');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PUT');
		expect(fetchMock.mock.calls[0][1]?.body).toBeUndefined();
	});

	it('suspends with PUT /users/{user}/status/suspend', async () => {
		stubCsrf();
		const fetchMock = vi.fn<Fetch>(async () => userBody({ status: 'suspended' }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(suspendUser(USER_ID)).resolves.toMatchObject({ status: 'suspended' });
		expect(fetchMock.mock.calls[0][0]).toBe(`/api/v1/users/${USER_ID}/status/suspend`);
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PUT');
	});

	it('surfaces the self-suspension refusal (400 on the status field)', async () => {
		stubCsrf();
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(
					{
						message: 'Invalid request body.',
						validations: [{ field: 'status', detail: 'a user cannot suspend their own account' }],
					},
					400
				)
			)
		);

		await expect(suspendUser('me-self')).rejects.toMatchObject({
			status: 400,
			validations: [{ field: 'status', detail: 'a user cannot suspend their own account' }],
		});
	});

	it('surfaces the owner-protection refusal (400 on the status field)', async () => {
		stubCsrf();
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(
					{
						message: 'Invalid request body.',
						validations: [
							{ field: 'status', detail: 'a user holding the owner role cannot be suspended' },
						],
					},
					400
				)
			)
		);

		await expect(suspendUser('owner-ada')).rejects.toMatchObject({ status: 400 });
	});
});

describe('DELETE /users/{user} contract', () => {
	it('deletes by identifier and returns the acknowledgement', async () => {
		stubCsrf();
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ id: USER_ID, username: 'ada', deleted: true })
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(deleteUser('ada')).resolves.toEqual({
			id: USER_ID,
			username: 'ada',
			deleted: true,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/ada');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
	});

	it('surfaces the self-delete 403', async () => {
		stubCsrf();
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse({ message: 'You cannot delete your own account.', code: 'FORBIDDEN' }, 403)
			)
		);

		await expect(deleteUser('me-self')).rejects.toMatchObject({
			status: 403,
			message: 'You cannot delete your own account.',
		});
	});

	it('surfaces the owns-workspaces 409', async () => {
		stubCsrf();
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(
					{ message: 'This user still owns workspaces. Delete them first.', code: 'CONFLICT' },
					409
				)
			)
		);

		await expect(deleteUser('ada')).rejects.toMatchObject({ status: 409 });
	});
});

describe('GET /users/{user}/organizations contract', () => {
	it('unwraps the { organizations } envelope', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				organizations: [
					{
						id: 'org-1',
						name: 'default',
						display_name: 'Default',
						description: '',
						icon: '',
						is_default: true,
						default_member_roles: [],
						created_at: '2026-01-01T00:00:00Z',
						updated_at: '2026-01-01T00:00:00Z',
					},
				],
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const organizations = await listUserOrganizations('ada');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/ada/organizations');
		expect(organizations[0]?.name).toBe('default');
	});
});

describe('mounted-route contract', () => {
	it('pins every administered surface to its mounted path', () => {
		// Comments excluded on purpose: only executable paths may pin the
		// mounted surface. Every users route is served by
		// `crate::users::routes()` merged in `router.rs` — the old
		// "endpoints are not served yet" claims are false and must not return.
		const source = readFileSync(new URL('./users.ts', import.meta.url), 'utf8');
		const code = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
		expect(code).toContain("'/users', { method: 'POST'");
		expect(code).toContain("'/users/roles'");
		expect(code).toContain('`/users/${encodeURIComponent(identifier)}`');
		expect(code).toContain('/password`');
		expect(code).toContain('/roles`');
		expect(code).toContain('/status/activate`');
		expect(code).toContain('/status/suspend`');
		expect(code).toContain('/organizations`');
		expect(source).not.toMatch(/not (yet )?(served|mounted)/i);
	});
});
