import { describe, expect, it, vi } from 'vitest';

vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));
vi.mock('../oidc-claims', () => ({
	getMyOidcClaims: vi.fn(async () => ({ sub: 'subject-1' })),
	getUserOidcClaims: vi.fn(async () => ({ sub: 'subject-2' })),
}));

import { getMyOidcClaims, getUserOidcClaims } from '../oidc-claims';
import {
	myOidcClaimsQueryOptions,
	userOidcClaimsQueryOptions,
	oidcClaimsKeys,
} from './oidc-claims';

describe('own OIDC claims query', () => {
	it('uses the fixed me key and delegates to the owner-scoped API helper', async () => {
		const options = myOidcClaimsQueryOptions();
		expect(options.queryKey).toEqual(oidcClaimsKeys.me());
		expect(options.enabled).toBe(true);
		expect(options.retry).toBe(0);
		if (typeof options.queryFn !== 'function') expect.fail('queryFn must be a function');
		await options.queryFn({} as never);
		expect(getMyOidcClaims).toHaveBeenCalledOnce();
	});

	it('can remain disabled until the deployment advertises OIDC', () => {
		expect(myOidcClaimsQueryOptions(false).enabled).toBe(false);
	});

	it('keys target claims by user and delegates the target identifier', async () => {
		const options = userOidcClaimsQueryOptions('user-2');
		expect(options.queryKey).toEqual(oidcClaimsKeys.user('user-2'));
		expect(options.enabled).toBe(true);
		expect(options.retry).toBe(0);
		if (typeof options.queryFn !== 'function') expect.fail('queryFn must be a function');
		await options.queryFn({} as never);
		expect(getUserOidcClaims).toHaveBeenCalledWith('user-2');
		expect(userOidcClaimsQueryOptions('user-2', false).enabled).toBe(false);
	});
});
