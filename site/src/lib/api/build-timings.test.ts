import { afterEach, describe, expect, it, vi } from 'vitest';
import { getBuildTimings, getWorkspaceTimings, type BuildTimings } from './build-timings';

const empty: BuildTimings = {
	provisioner_timings: [],
	agent_script_timings: [],
	agent_connection_timings: [],
};

afterEach(() => vi.unstubAllGlobals());

describe('build timing API', () => {
	it('reads an exact build and escapes the id', async () => {
		const fetchMock = vi.fn(
			async () =>
				new Response(JSON.stringify(empty), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				})
		);
		vi.stubGlobal('fetch', fetchMock);
		await expect(getBuildTimings('build/one')).resolves.toEqual(empty);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v1/builds/build%2Fone/timings',
			expect.objectContaining({ method: 'GET' })
		);
	});

	it('reads latest-workspace timings through the workspace route', async () => {
		const fetchMock = vi.fn(
			async () =>
				new Response(JSON.stringify(empty), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				})
		);
		vi.stubGlobal('fetch', fetchMock);
		await getWorkspaceTimings('workspace/one');
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v1/workspaces/workspace%2Fone/timings',
			expect.objectContaining({ method: 'GET' })
		);
	});
});
