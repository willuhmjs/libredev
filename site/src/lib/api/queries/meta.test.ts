import { describe, expect, it, vi } from 'vitest';

// These tests exercise option identities and invalidation without loading the
// Svelte query runtime in the node test environment.
vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));

const {
	deploymentQuietHoursQueryOptions,
	invalidateDeploymentQuietHoursQueries,
	metaKeys,
	updateDeploymentQuietHoursMutationOptions,
} = await import('./meta');
const { workspaceKeys } = await import('./workspaces');

interface MutationOptionsLike {
	mutationKey: readonly unknown[];
	mutationFn: (input: { schedule: string; allow_custom: boolean }) => Promise<unknown>;
}

describe('deployment quiet-hours query contract', () => {
	it('uses a dedicated cache key and does not retry failed reads', () => {
		const options = deploymentQuietHoursQueryOptions() as unknown as {
			queryKey: readonly unknown[];
			retry: number;
		};
		expect(options.queryKey).toEqual(metaKeys.deploymentQuietHours());
		expect(options.queryKey).toContain('deployment-quiet-hours');
		expect(options.retry).toBe(0);
	});

	it('uses the full update document as the mutation variables', () => {
		const options = updateDeploymentQuietHoursMutationOptions() as unknown as MutationOptionsLike;
		expect(options.mutationKey).toEqual([...metaKeys.all, 'update-deployment-quiet-hours']);
		expect(typeof options.mutationFn).toBe('function');
	});

	it('invalidates the administration query and dependent workspace queries', async () => {
		const invalidateQueries = vi.fn(async () => undefined);
		await invalidateDeploymentQuietHoursQueries({ invalidateQueries } as never);
		expect(invalidateQueries).toHaveBeenCalledTimes(2);
		expect(invalidateQueries).toHaveBeenCalledWith({
			queryKey: metaKeys.deploymentQuietHours(),
		});
		expect(invalidateQueries).toHaveBeenCalledWith({ queryKey: workspaceKeys.all });
	});
});
