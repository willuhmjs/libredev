import { describe, expect, it, vi } from 'vitest';

vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));
vi.mock('../coordinator', () => ({
	getCoordinatorDebugSnapshot: vi.fn(async () => ({ nodes: [], tunnels: [] })),
}));

import { getCoordinatorDebugSnapshot } from '../coordinator';
import { coordinatorKeys, coordinatorSnapshotQueryOptions } from './coordinator';

describe('coordinator snapshot query', () => {
	it('uses the fixed snapshot key and delegates to the debug API helper', async () => {
		const options = coordinatorSnapshotQueryOptions();
		expect(options.queryKey).toEqual(coordinatorKeys.snapshot());
		expect(options.enabled).toBe(true);
		expect(options.retry).toBe(0);
		if (typeof options.queryFn !== 'function') expect.fail('queryFn must be a function');
		await options.queryFn({} as never);
		expect(getCoordinatorDebugSnapshot).toHaveBeenCalledOnce();
	});

	it('can be disabled without hiding the server authorization boundary', () => {
		expect(coordinatorSnapshotQueryOptions(false).enabled).toBe(false);
	});
});
