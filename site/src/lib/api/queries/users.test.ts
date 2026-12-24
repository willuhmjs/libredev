import { describe, expect, it, vi } from 'vitest';
import type { MutationFunctionContext } from '@tanstack/svelte-query';

// The svelte-query barrel ships .svelte components that the node test
// environment cannot load; the factories only need `queryOptions` stubbed.
vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));

vi.mock('../users', () => ({
	activateUser: vi.fn(async () => ({ id: 'user-1' })),
	createUser: vi.fn(async () => ({ id: 'user-1' })),
	deleteUser: vi.fn(async () => ({ id: 'user-1', username: 'ada', deleted: true })),
	getUser: vi.fn(async () => ({ id: 'user-1' })),
	listAssignableRoles: vi.fn(async () => []),
	listUserOrganizations: vi.fn(async () => []),
	listUsers: vi.fn(async () => ({ items: [], next_cursor: null })),
	suspendUser: vi.fn(async () => ({ id: 'user-1' })),
	updateUser: vi.fn(async () => ({ id: 'user-1' })),
	updateUserPassword: vi.fn(async () => ({ id: 'user-1' })),
	updateUserSiteRoles: vi.fn(async () => ({ id: 'user-1' })),
}));

import {
	activateUser,
	createUser,
	deleteUser,
	listUserOrganizations,
	suspendUser,
	updateUser,
	updateUserPassword,
	updateUserSiteRoles,
} from '../users';
import {
	activateUserMutationOptions,
	assignableRolesQueryOptions,
	createUserMutationOptions,
	deleteUserMutationOptions,
	suspendUserMutationOptions,
	updateUserMutationOptions,
	updateUserPasswordMutationOptions,
	updateUserRolesMutationOptions,
	userKeys,
	userOrganizationsQueryOptions,
	userQueryOptions,
	usersPageQueryOptions,
} from './users';

describe('query option shapes', () => {
	it('keys the users page under the shared users prefix', () => {
		const options = usersPageQueryOptions({ q: 'ada', status: 'active' });
		expect(options.queryKey[0]).toBe('users');
		expect(options.queryKey).toContain('page');
	});

	it('gates the detail query on a non-empty identifier', () => {
		expect(userQueryOptions(undefined).enabled).toBe(false);
		expect(userQueryOptions('ada').enabled).toBe(true);
		expect(userQueryOptions('ada').queryKey).toEqual(userKeys.byId('ada'));
	});

	it('gates the role catalog query on the assign permission', () => {
		expect(assignableRolesQueryOptions().enabled).toBe(true);
		expect(assignableRolesQueryOptions(false).enabled).toBe(false);
		expect(assignableRolesQueryOptions().queryKey).toEqual(userKeys.roles());
	});

	it('gates the organizations query and delegates to the API helper', async () => {
		expect(userOrganizationsQueryOptions('').enabled).toBe(false);
		const options = userOrganizationsQueryOptions('ada');
		expect(options.enabled).toBe(true);
		// The factory always supplies a function (never the skipToken symbol);
		// the context is irrelevant to the delegation under test.
		if (typeof options.queryFn === 'function') {
			await options.queryFn({} as never);
		} else {
			expect.fail('the organizations query must always supply a queryFn');
		}
		expect(listUserOrganizations).toHaveBeenCalledWith('ada');
	});
});

/** TanStack v6 hands mutations a context object; the factories ignore it. */
const mutationContext = {} as MutationFunctionContext;

describe('mutation factories delegate to the mounted API helpers', () => {
	it('create calls POST createUser with the request verbatim', async () => {
		const request = { username: 'ada', email: 'ada@example.com' };
		await createUserMutationOptions().mutationFn?.(request, mutationContext);
		expect(createUser).toHaveBeenCalledWith(request);
	});

	it('update passes identifier plus request through', async () => {
		await updateUserMutationOptions().mutationFn?.(
			{ identifier: 'ada', request: { name: 'Ada' } },
			mutationContext
		);
		expect(updateUser).toHaveBeenCalledWith('ada', { name: 'Ada' });
	});

	it('password reset passes identifier plus request through', async () => {
		await updateUserPasswordMutationOptions().mutationFn?.(
			{ identifier: 'ada', request: { password: 'xkcd-passphrase-9' } },
			mutationContext
		);
		expect(updateUserPassword).toHaveBeenCalledWith('ada', { password: 'xkcd-passphrase-9' });
	});

	it('roles replace the site role set by name', async () => {
		await updateUserRolesMutationOptions().mutationFn?.(
			{ identifier: 'ada', roles: ['admin'] },
			mutationContext
		);
		expect(updateUserSiteRoles).toHaveBeenCalledWith('ada', ['admin']);
	});

	it('activate and suspend take the identifier alone', async () => {
		await activateUserMutationOptions().mutationFn?.('ada', mutationContext);
		await suspendUserMutationOptions().mutationFn?.('ada', mutationContext);
		expect(activateUser).toHaveBeenCalledWith('ada');
		expect(suspendUser).toHaveBeenCalledWith('ada');
	});

	it('delete takes the identifier alone', async () => {
		const result = await deleteUserMutationOptions().mutationFn?.('ada', mutationContext);
		expect(deleteUser).toHaveBeenCalledWith('ada');
		expect(result).toMatchObject({ deleted: true });
	});
});
