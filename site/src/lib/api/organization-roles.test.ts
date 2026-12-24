import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Mock } from 'vitest';
import {
	createOrganizationRole,
	deleteOrganizationRole,
	getOrganizationRole,
	listOrganizationRoles,
	setOrganizationMemberRoles,
	updateOrganizationRole,
} from './organization-roles';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(body === null ? null : JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function stubFetch(body: unknown = {}, status = 200): Mock<Fetch> {
	const fetchMock = vi.fn<Fetch>(async () => jsonResponse(body, status));
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

function stubCsrf(): void {
	vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
}

afterEach(() => {
	vi.unstubAllGlobals();
});

const role = {
	id: 'role-1',
	name: 'reader',
	display_name: 'Reader',
	organization_id: 'org-1',
	is_system: false,
	grants: [{ level: 'org', effect: 'allow', resource_type: 'template', action: 'read' }],
	assignable: true,
	built_in: false,
};

describe('organization custom-role API', () => {
	it('loads the catalog and one role with organization-scoped paths', async () => {
		let fetchMock = stubFetch({ roles: [role], permission_catalog: [] });
		await expect(listOrganizationRoles('org 1')).resolves.toMatchObject({ roles: [role] });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org%201/members/roles');

		fetchMock = stubFetch(role);
		await expect(getOrganizationRole('org-1', 'role/1')).resolves.toMatchObject({ id: 'role-1' });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-1/members/roles/role%2F1');
	});

	it('creates and replaces roles with the strict grant payload', async () => {
		stubCsrf();
		const input = {
			name: 'reader',
			display_name: 'Reader',
			grants: [{ effect: 'allow', resource_type: 'template', action: 'read' }],
		};
		let fetchMock = stubFetch(role, 201);
		await expect(createOrganizationRole('org-1', input)).resolves.toMatchObject({ name: 'reader' });
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'POST' });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual(input);

		fetchMock = stubFetch(role);
		await updateOrganizationRole('org-1', input);
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'PUT' });
	});

	it('deletes by encoded role and replaces member assignments', async () => {
		stubCsrf();
		let fetchMock = stubFetch(null, 204);
		await deleteOrganizationRole('org-1', 'role/1');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-1/members/roles/role%2F1');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');

		fetchMock = stubFetch({ user_id: 'user-1', organization_id: 'org-1', roles: ['reader'] });
		await setOrganizationMemberRoles('org-1', 'user/1', ['reader']);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-1/members/user%2F1/roles');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ roles: ['reader'] });
	});

	it('keeps organization identifiers isolated on every call', async () => {
		stubCsrf();
		const fetchMock = stubFetch({ roles: [], permission_catalog: [] });
		await listOrganizationRoles('org-A');
		await listOrganizationRoles('org-B');
		expect(fetchMock.mock.calls.map((call) => String(call[0]))).toEqual([
			'/api/v1/organizations/org-A/members/roles',
			'/api/v1/organizations/org-B/members/roles',
		]);
	});
});
