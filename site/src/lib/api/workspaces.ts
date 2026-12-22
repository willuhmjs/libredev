/**
 * Workspace control-plane API. Field-for-field against the delivered server
 * module `crates/libredev-server/src/workspaces/{mod.rs,store.rs}`, which the
 * boot assembly mounts at:
 *
 *   POST   /workspaces          (201, WorkspaceView; enqueues build #1)
 *   GET    /workspaces          (Page<WorkspaceView>: the caller's own
 *                                workspaces; `limit`/`after`/`owner`/`name`
 *                                filters)
 *   GET    /workspaces/{id}     (WorkspaceView)
 *   DELETE /workspaces/{id}[?orphan=true] (204)
 *
 * Wire contract: snake_case JSON; the server's `Option` fields are omitted
 * when absent (`skip_serializing_if`). `GET /workspaces` answers the spec-16
 * cursor page envelope `{ items, next_cursor }` (limit default 50, max 255;
 * `owner` accepts `me` for the caller; `owner`/`name` narrow the caller's
 * own visibility scope, never widen it), and the view is a subset of the
 * spec-16 `Workspace`: no organization name, template display fields,
 * health, favorites, sharing, or automatic-updates columns; the derived
 * status is top level and `latest_build` is optional.
 */

import { ApiError, api } from './client';
import { list } from './list';
import type { CreateWorkspaceRequest, Page, UserRef, WorkspaceStatus } from './types.gen';
import type { BuildView } from './builds';

/** Workspace wire view (`workspaces/mod.rs WorkspaceView`). */
export interface WorkspaceView {
	id: string;
	name: string;
	organization_id: string;
	/** Nested display ref; the view has no flat owner_name/owner_avatar_url. */
	owner: UserRef;
	template_id: string;
	template_name: string;
	autostart_schedule?: string;
	ttl_ms?: number;
	last_used_at: string;
	next_start_at?: string;
	dormant_at?: string;
	deleting_at?: string;
	created_at: string;
	updated_at: string;
	/** True while this is an unclaimed prebuild pool member (R4.1). */
	is_prebuild: boolean;
	/** Derived spec-05 status over the latest build; never stored. */
	status: WorkspaceStatus;
	/** Absent for a workspace whose first build never enqueued. */
	latest_build?: BuildView;
}

/** Optional `GET /workspaces` filters (spec 16 section 2.1 pagination). */
export interface WorkspaceListOptions {
	/** Page size, 1..=255; server default 50. */
	limit?: number;
	/** Opaque keyset cursor from a previous `next_cursor`. */
	after?: string;
	/** Exact owner username; `me` selects the caller. */
	owner?: string;
	/** Exact workspace name, scoped to `owner` when both are given. */
	name?: string;
}

/**
 * `GET /workspaces`: one cursor page of the caller's own live workspaces
 * with latest builds. `next_cursor` is `null` on the last page; filters
 * narrow the page, never the caller's visibility scope.
 */
export function listWorkspaces(
	options: WorkspaceListOptions = {}
): Promise<Page<WorkspaceView>> {
	return list<WorkspaceView>('/workspaces', {
		limit: options.limit,
		after: options.after,
		owner: options.owner,
		name: options.name,
	});
}

/** `GET /workspaces/{id}`; 404 hides workspaces outside the caller's reach. */
export function getWorkspace(workspaceId: string): Promise<WorkspaceView> {
	return api<WorkspaceView>(`/workspaces/${encodeURIComponent(workspaceId)}`);
}

/**
 * `POST /workspaces` (201): creates the workspace and atomically enqueues the
 * build_number=1 start build. With a `preset_id` the server first attempts an
 * invisible prebuild claim (R4.1): a successful claim returns the claimed
 * member instead of creating a row, and every refusal falls through to the
 * cold create in the same call. 409 fires on duplicate names and on a
 * template version whose import job is not finished.
 */
export function createWorkspace(input: CreateWorkspaceRequest): Promise<WorkspaceView> {
	return api<WorkspaceView>('/workspaces', { method: 'POST', body: input });
}

/**
 * `DELETE /workspaces/{id}`: enqueues a delete build, or with `orphan` soft
 * deletes immediately without touching cloud resources. 409 while a build is
 * active or deletion already runs.
 */
export function deleteWorkspace(
	workspaceId: string,
	options: { orphan?: boolean } = {}
): Promise<void> {
	const qs = options.orphan ? '?orphan=true' : '';
	return api<void>(`/workspaces/${encodeURIComponent(workspaceId)}${qs}`, { method: 'DELETE' });
}

/**
 * Resolve a canonical `@{owner}/{name}` address through the server-side
 * `owner`/`name` filters (one row at most, so `limit=1`). Workspaces outside
 * the caller's reach answer as empty pages and surface as 404 exactly like
 * the server's access rule would; `owner: 'me'` resolves to the caller.
 */
export async function findWorkspaceByName(owner: string, name: string): Promise<WorkspaceView> {
	const page = await listWorkspaces({ owner, name, limit: 1 });
	const found = page.items[0];
	if (!found) {
		throw new ApiError(404, {
			message: 'Workspace not found or not accessible',
			code: 'NOT_FOUND',
		});
	}
	return found;
}

/** Client-side mirror of the server's `^[a-z][a-z0-9-]{0,63}$` name rule. */
export const WORKSPACE_NAME_PATTERN = /^[a-z][a-z0-9-]{0,63}$/;
