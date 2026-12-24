import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	actionLabel,
	deleteTemplatePermission,
	deleteWorkspacePermission,
	getTemplatePermissions,
	getWorkspacePermissions,
	grantCovers,
	isAllActions,
	listTemplateEligiblePrincipals,
	putTemplatePermission,
	putWorkspacePermission,
	type PermissionMutation,
	type PermissionsView,
} from './sharing';

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function view(): PermissionsView {
	return {
		grants: [
			{
				principal_type: 'user',
				principal_id: 'u1',
				principal_name: 'alice',
				principal_display_name: 'Alice',
				actions: ['read'],
			},
		],
		can_manage: true,
		available_actions: ['read', 'update'],
	};
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('sharing routes', () => {
	it('reads the workspace permission view', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(view()));
		await expect(getWorkspacePermissions('ws id', fetchMock)).resolves.toMatchObject({
			can_manage: true,
		});
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v1/workspaces/ws%20id/permissions',
			expect.objectContaining({ method: 'GET' })
		);
	});

	it('reads the template permission view', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(view()));
		await getTemplatePermissions('tpl-1', fetchMock);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v1/templates/tpl-1/permissions',
			expect.objectContaining({ method: 'GET' })
		);
	});

	it('sends the mutation document with the CSRF proof on PUT/DELETE', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		// Typed against the real wire contract so the mock bodies stay
		// honest: `principal_type` must be the PrincipalType union, not a
		// widened string.
		const body: PermissionMutation = {
			principal_type: 'user',
			principal_id: 'u1',
			actions: ['read'],
		};
		const put = vi.fn(async () => jsonResponse(view()));
		await putWorkspacePermission('ws-1', body, put);
		const [putPath, putInit] = put.mock.calls[0] as unknown as [string, RequestInit];
		expect(putPath).toBe('/api/v1/workspaces/ws-1/permissions');
		expect(putInit.method).toBe('PUT');
		expect((putInit.headers as Headers).get('X-CSRF-Token')).toBe('proof');
		expect(putInit.body).toBe(JSON.stringify(body));

		const del = vi.fn(async () => jsonResponse(view()));
		await deleteTemplatePermission('tpl-1', body, del);
		const [, delInit] = del.mock.calls[0] as unknown as [string, RequestInit];
		expect(delInit.method).toBe('DELETE');
		expect(delInit.body).toBe(JSON.stringify(body));
	});

	it('supports whole-principal removal by omitting actions', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn(async () => jsonResponse(view()));
		await deleteWorkspacePermission(
			'ws-1',
			{ principal_type: 'group', principal_id: 'g1' },
			fetchMock
		);
		const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
		expect(JSON.parse(String(init.body))).toEqual({
			principal_type: 'group',
			principal_id: 'g1',
		});
	});

	it('propagates server validation envelopes as ApiError', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn(async () =>
			jsonResponse(
				{
					code: 'VALIDATION_FAILED',
					message: 'Invalid sharing request.',
					validations: [{ field: 'actions', detail: 'unknown action "teleport"' }],
				},
				400
			)
		);
		await expect(
			putTemplatePermission(
				'tpl-1',
				{ principal_type: 'user', principal_id: 'u1', actions: ['teleport'] },
				fetchMock
			)
		).rejects.toMatchObject({ status: 400, message: 'Invalid sharing request.' });
	});
});

describe('template eligible-principals route', () => {
	function principalPage(): unknown {
		return {
			items: [
				{
					principal_type: 'user',
					principal_id: 'u1',
					name: 'alice',
					display_name: 'Alice Chen',
				},
			],
			next_cursor: 'cursor-2',
		};
	}

	it('asks the scoped picker path with no query when defaults are used', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(principalPage()));
		const page = await listTemplateEligiblePrincipals('tpl-1', {}, fetchMock);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v1/templates/tpl-1/permissions/principals',
			expect.objectContaining({ method: 'GET' })
		);
		// The restricted projection rides through untouched.
		expect(page.items[0]).toEqual({
			principal_type: 'user',
			principal_id: 'u1',
			name: 'alice',
			display_name: 'Alice Chen',
		});
		expect(page.next_cursor).toBe('cursor-2');
	});

	it('sends only set, trimmed parameters', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(principalPage()));
		await listTemplateEligiblePrincipals(
			'tpl-1',
			{ kind: 'group', q: '  platform  ', limit: 10, after: 'cur-1' },
			fetchMock
		);
		const [url] = fetchMock.mock.calls[0] as unknown as [string];
		const search = new URL(url, 'http://control.plane').searchParams;
		expect([...search.entries()].sort()).toEqual([
			['after', 'cur-1'],
			['kind', 'group'],
			['limit', '10'],
			['q', 'platform'],
		]);

		// Blank search stays off the wire entirely.
		const quiet = vi.fn(async () => jsonResponse(principalPage()));
		await listTemplateEligiblePrincipals('tpl-1', { q: '   ' }, quiet);
		const [quietUrl] = quiet.mock.calls[0] as unknown as [string];
		expect(quietUrl).toBe('/api/v1/templates/tpl-1/permissions/principals');
	});

	it('surfaces the authority gate denials as ApiError', async () => {
		// Readable template without update authority: 403.
		const forbidden = vi.fn(async () =>
			jsonResponse({ code: 'FORBIDDEN', message: 'Cannot update this template.' }, 403)
		);
		await expect(listTemplateEligiblePrincipals('tpl-1', {}, forbidden)).rejects.toMatchObject({
			status: 403,
			code: 'FORBIDDEN',
		});
		// Invisible template: 404, never a disclosure 403.
		const missing = vi.fn(async () =>
			jsonResponse({ code: 'NOT_FOUND', message: 'Resource not found.' }, 404)
		);
		await expect(listTemplateEligiblePrincipals('tpl-1', {}, missing)).rejects.toMatchObject({
			status: 404,
			code: 'NOT_FOUND',
		});
	});
});

describe('action helpers', () => {
	it('labels known actions and passes unknown spellings through', () => {
		expect(actionLabel('read')).toBe('View');
		expect(actionLabel('connect')).toBe('Connect');
		expect(actionLabel('mystery')).toBe('mystery');
	});

	it('expands the all-actions aliases in grantCovers and isAllActions', () => {
		expect(grantCovers(['owner'], 'delete')).toBe(true);
		expect(grantCovers(['*'], 'anything')).toBe(true);
		expect(grantCovers(['read'], 'delete')).toBe(false);
		expect(isAllActions(['read', 'owner'])).toBe(true);
		expect(isAllActions(['read'])).toBe(false);
	});
});
