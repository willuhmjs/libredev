import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import {
	loadOlderUserPage,
	oldestUserCursor,
	REPEATED_USER_CURSOR_ERROR,
	type OlderUserPageResult,
	type UserPage,
} from './+page.svelte';

/**
 * Route contract tests for `(app)/users/**`. The pages are Svelte sources and
 * the suite runs in the node environment, so these tests pin the executable
 * contract of each page: which mounted endpoints it drives, which dialogs and
 * protections it wires, and that the stale "endpoints are not served"
 * placeholders never come back. The list page's exported pagination helpers
 * are also exercised with mocked page fetches. Behavioural coverage of the
 * endpoints themselves lives in `src/lib/api/users.test.ts` and
 * `src/lib/api/queries/users.test.ts`; the client rules live in
 * `src/lib/user-admin.test.ts`.
 */

function source(...segments: string[]): string {
	return readFileSync(new URL(`./${segments.join('/')}`, import.meta.url), 'utf8');
}

/** Strip comments so only executable code can pin the contract. */
function executable(text: string): string {
	return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
}

function userPage(ids: string[], nextCursor: string | null): UserPage {
	return {
		items: ids.map((id) => ({ id }) as UserPage['items'][number]),
		next_cursor: nextCursor,
	};
}

function requirePage(result: OlderUserPageResult): UserPage {
	if (result.status !== 'page') throw new Error(`Expected a page, received ${result.status}`);
	return result.page;
}

/** The stale placeholder copy that claimed unmounted endpoints. */
const FALSE_CLAIMS = [
	/lands with the users API/i,
	/endpoints are not served/i,
	/not served yet/i,
	/User creation unavailable/,
	/User editing unavailable/,
	/No user has been created or invited/,
];

describe('users list route', () => {
	const page = source('+page.svelte');

	it('enables Invite against the mounted create route', () => {
		expect(page).toContain('Invite user');
		expect(executable(page)).toContain("goto(resolve('/(app)/users/new'))");
		expect(executable(page)).toContain("{ action: 'create', resource: 'user' }");
	});

	it('keeps the permission gate honest: only a served denial disables Invite', () => {
		expect(page).toContain('createPermission.data?.allowed === false');
		expect(page).toContain('Your role does not allow creating users.');
	});

	it('drops the stale placeholder copy and keeps the delivered filters', () => {
		for (const claim of FALSE_CLAIMS) expect(page).not.toMatch(claim);
		expect(page).toContain('usersPageQueryOptions');
	});

	it('labels machine principals and links to service-account creation', () => {
		expect(page).toContain('accountLabel(user)');
		expect(page).toContain('Service account');
		expect(page).toContain('service_account=true');
	});
});

describe('users list cursor pagination', () => {
	const page = source('+page.svelte');

	it('stops at page two null without a third request, Load more control, or duplicate rows', async () => {
		const firstPage = userPage(['user-1'], 'cursor-a');
		const olderPages: UserPage[] = [];
		const fetchPage = vi.fn(async (after: string): Promise<UserPage> => {
			expect(after).toBe('cursor-a');
			return userPage(['user-2'], null);
		});

		const second = await loadOlderUserPage(firstPage, olderPages, fetchPage);
		olderPages.push(requirePage(second));

		expect(oldestUserCursor(firstPage, olderPages)).toBeNull();
		await expect(loadOlderUserPage(firstPage, olderPages, fetchPage)).resolves.toEqual({
			status: 'terminal',
		});
		expect(fetchPage).toHaveBeenCalledTimes(1);

		const ids = [...firstPage.items, ...olderPages.flatMap((entry) => entry.items)].map(
			(user) => user.id
		);
		expect(ids).toEqual(['user-1', 'user-2']);
		expect(new Set(ids).size).toBe(ids.length);
		// The route gates both the request and the control on this same cursor/error state.
		expect(executable(page)).toContain(
			'if (!oldestCursor || loadingMore || paginationError) return;'
		);
		expect(page).toContain('{#if oldestCursor && !paginationError}');
	});

	it('uses the first-page cursor only while no older page exists', async () => {
		const firstPage = userPage(['user-1'], 'cursor-a');
		const olderPages: UserPage[] = [];
		const fetchPage = vi.fn(async (_after: string): Promise<UserPage> =>
			userPage(['user-2'], 'cursor-b')
		);

		expect(oldestUserCursor(firstPage, olderPages)).toBe('cursor-a');
		const second = await loadOlderUserPage(firstPage, olderPages, fetchPage);
		olderPages.push(requirePage(second));

		expect(fetchPage).toHaveBeenCalledWith('cursor-a');
		expect(oldestUserCursor(firstPage, olderPages)).toBe('cursor-b');

		const terminalFirstPage = userPage(['user-1'], null);
		const unusedFetch = vi.fn(async (): Promise<UserPage> => userPage(['user-2'], null));
		await expect(loadOlderUserPage(terminalFirstPage, [], unusedFetch)).resolves.toEqual({
			status: 'terminal',
		});
		expect(unusedFetch).not.toHaveBeenCalled();
	});

	it('fails honestly on an A to B to A cursor cycle without appending the anomalous page', async () => {
		const firstPage = userPage(['user-1'], 'cursor-a');
		const olderPages: UserPage[] = [];
		const fetchPage = vi.fn<(after: string) => Promise<UserPage>>();
		fetchPage
			.mockResolvedValueOnce(userPage(['user-2'], 'cursor-b'))
			.mockResolvedValueOnce(userPage(['user-3'], 'cursor-a'));

		const second = await loadOlderUserPage(firstPage, olderPages, fetchPage);
		olderPages.push(requirePage(second));
		const repeated = await loadOlderUserPage(firstPage, olderPages, fetchPage);

		expect(repeated).toEqual({ status: 'repeated-cursor' });
		expect(fetchPage.mock.calls.map(([after]) => after)).toEqual(['cursor-a', 'cursor-b']);
		expect(olderPages).toHaveLength(1);
		expect(olderPages.flatMap((entry) => entry.items).map((user) => user.id)).toEqual(['user-2']);
		expect(page).toContain(REPEATED_USER_CURSOR_ERROR);
		expect(executable(page)).toContain('paginationError = REPEATED_USER_CURSOR_ERROR');
		expect(page).toContain('role="alert"');
		expect(executable(page)).toContain(
			'if (!oldestCursor || loadingMore || paginationError) return;'
		);
		expect(page).toContain('{#if oldestCursor && !paginationError}');
	});

	it('appends normal multi-page results in order and stops at the terminal page', async () => {
		const firstPage = userPage(['user-1'], 'cursor-a');
		const olderPages: UserPage[] = [];
		const fetchPage = vi.fn(async (after: string): Promise<UserPage> => {
			if (after === 'cursor-a') return userPage(['user-2'], 'cursor-b');
			if (after === 'cursor-b') return userPage(['user-3'], null);
			throw new Error(`Unexpected cursor ${after}`);
		});

		const second = await loadOlderUserPage(firstPage, olderPages, fetchPage);
		olderPages.push(requirePage(second));
		const third = await loadOlderUserPage(firstPage, olderPages, fetchPage);
		olderPages.push(requirePage(third));

		expect(fetchPage.mock.calls.map(([after]) => after)).toEqual(['cursor-a', 'cursor-b']);
		expect(oldestUserCursor(firstPage, olderPages)).toBeNull();
		const ids = [...firstPage.items, ...olderPages.flatMap((entry) => entry.items)].map(
			(user) => user.id
		);
		expect(ids).toEqual(['user-1', 'user-2', 'user-3']);
		expect(new Set(ids).size).toBe(ids.length);
	});
});

describe('create-user route', () => {
	const page = source('new/+page.svelte');

	it('drives the mounted create surface through the API layer', () => {
		const code = executable(page);
		expect(code).toContain('createUserMutationOptions');
		expect(code).toContain('organization_ids');
		expect(code).toContain("status: 'active' as const");
		expect(code).toContain('RolePicker');
	});

	it('offers a credential-free machine-principal mode', () => {
		const code = executable(page);
		expect(code).toContain('serviceAccount');
		expect(code).toContain("login_type: 'none'");
		expect(code).toContain('service_account: true');
		expect(page).toContain('Password and interactive OIDC login are disabled');
	});

	it('assigns initial site roles through PUT /users/{user}/roles when permitted', () => {
		const code = executable(page);
		expect(code).toContain('updateUserRolesMutationOptions');
		expect(code).toContain("{ action: 'assign', resource: 'assign_role' }");
		// Role assignment failure after a successful create must be reported,
		// not swallowed: the copy says the account exists.
		expect(page).toContain('was created, but role assignment failed');
	});

	it('validates fields and surfaces duplicate/permission failures', () => {
		expect(page).toContain('validateUsername');
		expect(page).toContain('validateEmail');
		expect(page).toContain('validateNewPassword');
		expect(page).toContain('error.status === 403');
		expect(page).toContain('Could not create the user.');
	});

	it('has loading and error affordances', () => {
		expect(page).toContain('loading={creation.isPending');
		expect(page).toContain('role="alert"');
	});

	it('drops the stale placeholder copy', () => {
		for (const claim of FALSE_CLAIMS) expect(page).not.toMatch(claim);
	});
});

describe('user detail route', () => {
	const page = source('[user]/+page.svelte');
	const code = executable(page);

	it('drives every administered endpoint through the API layer', () => {
		expect(code).toContain('updateUserMutationOptions'); // PATCH /users/{user}
		expect(code).toContain('updateUserRolesMutationOptions'); // PUT /users/{user}/roles
		expect(code).toContain('activateUserMutationOptions'); // PUT .../status/activate
		expect(code).toContain('suspendUserMutationOptions'); // PUT .../status/suspend
		expect(code).toContain('updateUserPasswordMutationOptions'); // PUT .../password
		expect(code).toContain('deleteUserMutationOptions'); // DELETE /users/{user}
		expect(code).toContain('userOrganizationsQueryOptions'); // GET .../organizations
	});

	it('labels machine principals and offers scoped token issuance instead of passwords', () => {
		expect(code).toContain('accountLabel(profile)');
		expect(code).toContain('createUserTokenMutationOptions');
		expect(code).toContain('profile.is_service_account');
		expect(page).toContain('API tokens');
		expect(page).toContain('Disable service account');
	});

	it('gates each operation on its RBAC check', () => {
		expect(code).toContain("{ action: 'update', resource: 'user', resourceId: targetId }");
		expect(code).toContain("{ action: 'delete', resource: 'user', resourceId: targetId }");
		expect(code).toContain("{ action: 'assign', resource: 'assign_role' }");
	});

	it('confirms destructive actions with dialogs', () => {
		expect(code).toContain('Dialog');
		expect(page).toContain('Suspend user');
		expect(page).toContain('Activate user');
		// Delete demands typing the username before the destructive button arms.
		expect(page).toContain('deleteConfirmText !== profile.username');
	});

	it('applies the self-protection rules through the shared helpers', () => {
		expect(code).toContain('canSuspend(me, profile)');
		expect(code).toContain('canDelete(me, profile)');
		expect(code).toContain('holdsSiteOwnerRole');
		expect(page).toContain('holds the site owner role');
	});

	it('keeps the self password change honest about the current password', () => {
		expect(page).toContain('old_password');
		expect(page).toContain('Changing your own password requires your current password.');
	});

	it('states that resets revoke sessions and keeps denial messages visible', () => {
		expect(page).toContain('revoked');
		expect(code).toContain('adminActionError');
	});

	it('exposes loading, saved, and error states', () => {
		expect(page).toContain('role="status">Saved<');
		expect(page).toContain('role="alert"');
		expect(code).toContain('profileEdit.isPending');
		expect(code).toContain('removeUser.isPending');
	});

	it('includes read-only target-user OIDC claim inspection', () => {
		expect(code).toContain('OidcClaimsCard');
		expect(page).toContain('userId={profile.id}');
		expect(page).toContain('username={profile.username}');
	});

	it('drops the stale placeholder copy', () => {
		for (const claim of FALSE_CLAIMS) expect(page).not.toMatch(claim);
	});
});

describe('shared role picker component', () => {
	const component = source('role-picker.svelte');

	it('renders bindable checkboxes over the site-scope catalog', () => {
		expect(executable(component)).toContain('selected = $bindable()');
		expect(component).toContain('type="checkbox"');
		expect(component).toContain('name="roles"');
	});
});

describe('deployment password switch wiring', () => {
	const detail = executable(source('[user]/+page.svelte'));
	const create = source('new/+page.svelte');
	const createCode = executable(create);

	it('warns honestly in the password dialog instead of hiding the reset', () => {
		// The reset stays available (RBAC-gated break-glass) but must say
		// that a stored password cannot sign anyone in while the deployment
		// disables password authentication.
		expect(detail).toContain('authMethodsQueryOptions');
		expect(detail).toContain('passwordSignInDisabled');
		expect(detail).toContain('disable_password_auth');
		expect(detail).toContain('break-glass');
		expect(detail).toContain('re-enables password');
	});

	it('disables password provisioning on create when the deployment does', () => {
		expect(createCode).toContain('authMethodsQueryOptions');
		expect(createCode).toContain('disabled={passwordDisabled}');
		expect(create).toContain('password provisioning is unavailable');
		// The account itself stays creatable without a credential.
		expect(create).toContain('no password credential');
	});
});
