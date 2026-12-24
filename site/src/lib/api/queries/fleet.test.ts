import { describe, expect, it } from 'vitest';

import {
	parseFleetBuildFrame,
	applyFleetBuildRow,
	fleetBuildRows,
	resetFleetBuildRows,
	subscribeFleetBuildRows,
	FLEET_BUILD_UPDATES_PATH,
} from './fleet';

const FRAME = JSON.stringify({
	id: '018f0000-0000-7000-8000-000000000abc',
	workspace_id: '018f0000-0000-7000-8000-000000000001',
	workspace_name: 'gpu-lab',
	build_number: 7,
	transition: 'start',
	reason: 'initiator',
	job: {
		id: '018f0000-0000-7000-8000-00000000000a',
		status: 'running',
		created_at: '2026-12-23T10:00:00Z',
	},
	status: 'starting',
	created_at: '2026-12-23T10:00:00Z',
	updated_at: '2026-12-23T10:00:05Z',
});

describe('fleet build frame parsing', () => {
	it('decodes the DB-refetched display facts the stream contract carries', () => {
		const row = parseFleetBuildFrame(FRAME);
		expect(row).not.toBeNull();
		expect(row?.buildId).toBe('018f0000-0000-7000-8000-000000000abc');
		expect(row?.workspaceName).toBe('gpu-lab');
		expect(row?.buildNumber).toBe(7);
		expect(row?.transition).toBe('start');
		expect(row?.jobStatus).toBe('running');
		expect(row?.updatedAt).toBe('2026-12-23T10:00:05Z');
	});

	it('rejects payloads that miss the refetched-projection contract', () => {
		// Wake bodies, garbage JSON, unknown enum spellings, and missing
		// display facts are contract violations, never half-rows.
		expect(parseFleetBuildFrame('not json')).toBeNull();
		expect(parseFleetBuildFrame('{"workspace_id":"x","build_number":3}')).toBeNull();
		expect(
			parseFleetBuildFrame(
				JSON.stringify({ ...JSON.parse(FRAME), transition: 'warp' })
			)
		).toBeNull();
		expect(
			parseFleetBuildFrame(
				JSON.stringify({
					...JSON.parse(FRAME),
					job: { ...JSON.parse(FRAME).job, status: 'transcended' },
				})
			)
		).toBeNull();
		expect(
			parseFleetBuildFrame(JSON.stringify({ ...JSON.parse(FRAME), workspace_name: '' }))
		).toBeNull();
		expect(
			parseFleetBuildFrame(JSON.stringify({ ...JSON.parse(FRAME), build_number: 0 }))
		).toBeNull();
	});
});

describe('fleet replace-by-build-id side table', () => {
	it('replaces per build id, publishes newest-first snapshots, and resets', () => {
		resetFleetBuildRows();
		const seen: number[] = [];
		const unsubscribe = subscribeFleetBuildRows((rows) => seen.push(rows.length));

		applyFleetBuildRow({
			buildId: 'b-1',
			workspaceId: 'w-1',
			workspaceName: 'gpu-lab',
			buildNumber: 1,
			transition: 'start',
			jobStatus: 'running',
			updatedAt: '2026-12-23T10:00:00Z',
		});
		// At-least-once replay: the same id replaces, never duplicates.
		applyFleetBuildRow({
			buildId: 'b-1',
			workspaceId: 'w-1',
			workspaceName: 'gpu-lab',
			buildNumber: 1,
			transition: 'start',
			jobStatus: 'succeeded',
			updatedAt: '2026-12-23T10:00:09Z',
		});
		applyFleetBuildRow({
			buildId: 'b-2',
			workspaceId: 'w-2',
			workspaceName: 'cpu-lab',
			buildNumber: 4,
			transition: 'stop',
			jobStatus: 'pending',
			updatedAt: '2026-12-23T10:00:04Z',
		});

		const rows = fleetBuildRows();
		expect(rows.map((row) => row.buildId)).toEqual(['b-1', 'b-2']);
		expect(rows[0]?.jobStatus).toBe('succeeded');
		unsubscribe();
		resetFleetBuildRows();
		expect(fleetBuildRows()).toEqual([]);
	});
});

describe('fleet lane route contract', () => {
	it('pins the mounted LibreDev admin route', () => {
		expect(FLEET_BUILD_UPDATES_PATH).toBe('/admin/fleet-build-updates');
	});
});
