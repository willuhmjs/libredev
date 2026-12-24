import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Mock } from 'vitest';
import {
	addOrganizationMember,
	createOrganization,
	deleteOrganization,
	getOrganization,
	getOrganizationMember,
	listAssignableMemberRoles,
	listOrganizationMembers,
	removeOrganizationMember,
	updateMemberRoles,
	updateOrganization,
} from './organizations';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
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

const ORG_ROWS = {
	id: 'org-1',
	name: 'alpha',
	display_name: 'Alpha',
	description: 'first',
	icon: '',
	is_default: false,
	default_member_roles: ['member'],
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-02T00:00:00Z',
};

describe('organization CRUD routes', () => {
	it('fetches one organization with an encoded identifier', async () => {
		const fetchMock = stubFetch(ORG_ROWS);
		await expect(getOrganization('default org')).resolves.toMatchObject({ id: 'org-1' });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/default%20org');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});

	it('creates an organization and unwraps the response row', async () => {
		stubCsrf();
		const fetchMock = stubFetch(ORG_ROWS, 201);
		await expect(
			createOrganization({ name: 'alpha', display_name: 'Alpha', description: 'first' })
		).resolves.toMatchObject({ id: 'org-1', default_member_roles: ['member'] });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations');
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'POST' });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			name: 'alpha',
			display_name: 'Alpha',
			description: 'first',
		});
	});

	it('patches only the fields the caller sent', async () => {
		stubCsrf();
		const fetchMock = stubFetch(ORG_ROWS);
		await updateOrganization('org-1', { display_name: 'Renamed' });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-1');
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'PATCH' });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			display_name: 'Renamed',
		});
	});

	it('sends default member roles as a whole-set replacement', async () => {
		stubCsrf();
		const fetchMock = stubFetch(ORG_ROWS);
		await updateOrganization('org-1', { default_member_roles: ['member', 'auditor'] });
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'PATCH' });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			default_member_roles: ['member', 'auditor'],
		});
		// The empty array is a real payload (clear the set), not an omission.
		await updateOrganization('org-1', { default_member_roles: [] });
		expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({
			default_member_roles: [],
		});
	});

	it('deletes an organization and returns the confirmation envelope', async () => {
		stubCsrf();
		const fetchMock = stubFetch({ id: 'org-1', deleted: true });
		await expect(deleteOrganization('org-1')).resolves.toEqual({ id: 'org-1', deleted: true });
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
	});
});

describe('organization membership routes', () => {
	it('unwraps the members envelope', async () => {
		const fetchMock = stubFetch({
			members: [
				{
					joined_at: '2026-02-01T00:00:00Z',
					roles: ['auditor'],
					user: { id: 'user-1', username: 'alice' },
				},
			],
		});
		const members = await listOrganizationMembers('org 1');
		expect(members).toHaveLength(1);
		expect(members[0]).toMatchObject({ roles: ['auditor'], user: { username: 'alice' } });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org%201/members');
	});

	it('fetches one member with encoded organization and user identifiers', async () => {
		const fetchMock = stubFetch({
			joined_at: '2026-02-01T00:00:00Z',
			roles: ['auditor'],
			user: { id: 'user-1', username: 'alice' },
		});
		await expect(getOrganizationMember('org 1', 'alice/1')).resolves.toMatchObject({
			roles: ['auditor'],
			user: { username: 'alice' },
		});
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/organizations/org%201/members/alice%2F1'
		);
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});

	it('posts a member with optional in-org roles', async () => {
		stubCsrf();
		const fetchMock = stubFetch({ user: { id: 'user-1' } }, 201);
		await expect(
			addOrganizationMember('org-1', { user_id: 'user-1', roles: ['auditor'] })
		).resolves.toEqual({ user: { id: 'user-1' } });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-1/members');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			user_id: 'user-1',
			roles: ['auditor'],
		});
	});

	it('removes one member inside exactly one organization', async () => {
		stubCsrf();
		const fetchMock = stubFetch({ user_id: 'u/2', organization_id: 'org-1', deleted: true });
		await expect(removeOrganizationMember('org-1', 'u/2')).resolves.toMatchObject({
			deleted: true,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-1/members/u%2F2');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
	});

	it('unwraps the assignable-role catalog', async () => {
		const fetchMock = stubFetch({
			roles: [
				{
					id: 'role-1',
					name: 'auditor',
					display_name: 'Auditor',
					organization_id: 'org-1',
					is_system: false,
					grants: [{ level: 'org', effect: 'allow', resource_type: '*', action: 'read' }],
				},
			],
		});
		const roles = await listAssignableMemberRoles('org-1');
		expect(roles).toMatchObject([{ name: 'auditor', organization_id: 'org-1' }]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-1/members/roles');
	});

	it('replaces a member role set with a whole-set PUT', async () => {
		stubCsrf();
		const fetchMock = stubFetch({ user_id: 'user-1', organization_id: 'org-1', roles: ['a'] });
		await updateMemberRoles('org-1', 'user-1', ['a']);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-1/members/user-1/roles');
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'PUT' });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ roles: ['a'] });
	});
});

describe('cross-organization isolation on the wire', () => {
	it('scopes every organization call to exactly the requested organization', async () => {
		stubCsrf();
		const fetchMock = stubFetch({ members: [], roles: [], user: null, deleted: true });
		await listOrganizationMembers('org-A');
		await listAssignableMemberRoles('org-B');
		await addOrganizationMember('org-A', { user_id: 'user-1' });
		const paths = fetchMock.mock.calls.map((call) => String(call[0]));
		expect(paths).toEqual([
			'/api/v1/organizations/org-A/members',
			'/api/v1/organizations/org-B/members/roles',
			'/api/v1/organizations/org-A/members',
		]);
	});
});
