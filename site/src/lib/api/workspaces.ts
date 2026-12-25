/**
 * Workspace control-plane API. Field-for-field against the delivered server
 * module `crates/libredev-server/src/workspaces/{mod.rs,store.rs}`, which the
 * boot assembly mounts at:
 *
 *   POST   /workspaces          (201, WorkspaceView; enqueues build #1)
 *   POST   /users/{user}/workspaces (201, WorkspaceView; delegated create,
 *                                owner from the path, caller is initiator)
 *   GET    /templates/{template}/available-owners ({ owners: UserRef[] };
 *                                delegated-create owner discovery)
 *   GET    /workspaces          (Page<WorkspaceView>: the caller's own
 *                                workspaces; `limit`/`after`/`owner`/`name`/
 *                                `favorites` filters)
 *   GET    /workspaces/{id}     (WorkspaceView)
 *   PATCH  /workspaces/{id}     (WorkspaceView)
 *   GET    /workspaces/{id}/scheduling (WorkspaceSchedulingView)
 *   PUT    /workspaces/{id}/scheduling (WorkspaceSchedulingView)
 *   POST   /workspaces/{id}/extend     (WorkspaceView)
 *   PUT    /workspaces/{id}/dormant    (WorkspaceView, or 304 when unchanged)
 *   GET    /workspaces/{id}/autostart-preflight (AutostartPreflight;
 *                                read-only autostart version/parameter
 *                                prediction, see getAutostartPreflight)
 *   PUT    /workspaces/{id}/favorite   (204)
 *   DELETE /workspaces/{id}/favorite   (204)
 *   DELETE /workspaces/{id}[?orphan=true] (204)
 *
 * Wire contract: snake_case JSON; the server's `Option` fields are omitted
 * when absent (`skip_serializing_if`). `GET /workspaces` answers the spec-16
 * cursor page envelope `{ items, next_cursor }` (limit default 50, max 255;
 * `owner` accepts `me` for the caller; `favorites=true` keeps only favorited
 * rows; `owner`/`name`/`favorites` narrow the caller's own visibility scope,
 * never widen it), and the view is a subset of the spec-16 `Workspace`: no
 * organization name, template display fields, health rollup, or sharing
 * columns; favorites, the automatic-updates policy, and the honest `outdated`
 * flag are served. The derived status is top level and `latest_build` is
 * optional. `outdated` compares the latest build's version against
 * `template_active_version_id`; an absent active version is never outdated.
 */

import { ApiError, api } from './client';
import { list } from './list';
import type {
	AutomaticUpdates,
	AvailableWorkspaceOwners,
	CreateWorkspaceRequest,
	Page,
	UserRef,
	WorkspaceStatus,
} from './types.gen';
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
	/** Favorite flag stored on the workspace row (star UI). */
	favorite: boolean;
	/** Automatic-updates policy (`always` upgrades starts to the active version). */
	automatic_updates: AutomaticUpdates;
	/** True when version updates are locked for this workspace. */
	lock_updates: boolean;
	/** Caller-specific Update grant; absent on internal mutation responses. */
	can_update?: boolean;
	/** Latest build rode a version other than the template's active version. */
	outdated: boolean;
	/** Update target; absent when the template has no active version. */
	template_active_version_id?: string;
	/** Derived spec-05 status over the latest build; never stored. */
	status: WorkspaceStatus;
	/** Absent for a workspace whose first build never enqueued. */
	latest_build?: BuildView;
}

/** Workspace scheduling read model, including the policy shown by the UI. */
export interface WorkspaceSchedulingView {
	autostart_schedule: string | null;
	/** Raw workspace override; null inherits the template default. */
	ttl_ms: number | null;
	/** Effective duration after template policy and inheritance are applied. */
	effective_ttl_ms: number;
	default_ttl_ms: number;
	automatic_updates: AutomaticUpdates;
	next_start_at: string | null;
	deadline_at: string | null;
	max_deadline_at?: string | null;
	allow_user_autostart: boolean;
	allow_user_autostop: boolean;
	lock_autostart: boolean;
	lock_autostop: boolean;
	lock_updates: boolean;
	/** RBAC and token-scope result for this caller, not template policy. */
	can_update: boolean;
}

/** Merge document: omitted fields stay unchanged; null clears/disables. */
export interface UpdateWorkspaceSchedulingRequest {
	autostart_schedule?: string | null;
	ttl_ms?: number | null;
	automatic_updates?: AutomaticUpdates;
}

export interface UpdateWorkspaceRequest extends UpdateWorkspaceSchedulingRequest {
	name?: string;
}

/** `PUT /workspaces/{id}/dormant` body. */
export interface UpdateWorkspaceDormancyRequest {
	dormant: boolean;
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
	/** `true` keeps only favorited workspaces (the favorites view). */
	favorites?: boolean;
}

/**
 * `GET /workspaces`: one cursor page of the caller's own live workspaces
 * with latest builds. `next_cursor` is `null` on the last page; filters
 * narrow the page, never the caller's visibility scope.
 */
export function listWorkspaces(options: WorkspaceListOptions = {}): Promise<Page<WorkspaceView>> {
	return list<WorkspaceView>('/workspaces', {
		limit: options.limit,
		after: options.after,
		owner: options.owner,
		name: options.name,
		favorites: options.favorites === undefined ? undefined : String(options.favorites),
	});
}

/**
 * Walk every `GET /workspaces` cursor page (server max limit 255) so
 * scope-selection UIs see the complete filtered set, not just the dashboard's
 * first page. Owned-only callers must pass `owner: 'me'`; an unfiltered
 * readable listing can include shared/ACL rows. The loop terminates on the
 * server's `null` `next_cursor` and keeps the server-bounded page size of 255.
 * Any repeated cursor, including a multi-page cycle, is a server fault: the
 * walk throws rather than spinning or returning partial rows as complete.
 */
export async function listAllWorkspaces(
	options: Omit<WorkspaceListOptions, 'after'> = {}
): Promise<WorkspaceView[]> {
	const items: WorkspaceView[] = [];
	const seenCursors = new Set<string>();
	let after: string | undefined;
	for (;;) {
		const page = await listWorkspaces({ ...options, limit: 255, after });
		const nextCursor = page.next_cursor;
		if (nextCursor !== null) {
			if (seenCursors.has(nextCursor)) {
				throw new Error(
					'Workspace pagination repeated a cursor; refusing to return an incomplete workspace list.'
				);
			}
			seenCursors.add(nextCursor);
		}
		items.push(...page.items);
		if (nextCursor === null) return items;
		after = nextCursor;
	}
}

/** `GET /workspaces/{id}`; 404 hides workspaces outside the caller's reach. */
export function getWorkspace(workspaceId: string): Promise<WorkspaceView> {
	return api<WorkspaceView>(`/workspaces/${encodeURIComponent(workspaceId)}`);
}

/** `GET /workspaces/{id}/scheduling`. */
export function getWorkspaceScheduling(workspaceId: string): Promise<WorkspaceSchedulingView> {
	return api<WorkspaceSchedulingView>(`/workspaces/${encodeURIComponent(workspaceId)}/scheduling`);
}

/** `PUT /workspaces/{id}/scheduling`; omitted fields are not changed. */
export function updateWorkspaceScheduling(
	workspaceId: string,
	input: UpdateWorkspaceSchedulingRequest
): Promise<WorkspaceSchedulingView> {
	return api<WorkspaceSchedulingView>(`/workspaces/${encodeURIComponent(workspaceId)}/scheduling`, {
		method: 'PUT',
		body: input,
	});
}

/** `PATCH /workspaces/{id}` for identity and scheduling merge updates. */
export function updateWorkspace(
	workspaceId: string,
	input: UpdateWorkspaceRequest
): Promise<WorkspaceView> {
	return api<WorkspaceView>(`/workspaces/${encodeURIComponent(workspaceId)}`, {
		method: 'PATCH',
		body: input,
	});
}

/**
 * `PUT /workspaces/{id}/dormant`: mark or clear dormancy without starting a
 * build. A 304 means the requested state was already present; return `null`
 * so callers can refresh without treating an idempotent response as a failure.
 */
export async function setWorkspaceDormancy(
	workspaceId: string,
	dormant: boolean
): Promise<WorkspaceView | null> {
	try {
		return await api<WorkspaceView>(`/workspaces/${encodeURIComponent(workspaceId)}/dormant`, {
			method: 'PUT',
			body: { dormant } satisfies UpdateWorkspaceDormancyRequest,
		});
	} catch (error) {
		if (error instanceof ApiError && error.status === 304) return null;
		throw error;
	}
}

/** `POST /workspaces/{id}/extend` by a duration in milliseconds. */
export function extendWorkspace(workspaceId: string, durationMs: number): Promise<WorkspaceView> {
	return api<WorkspaceView>(`/workspaces/${encodeURIComponent(workspaceId)}/extend`, {
		method: 'POST',
		body: { duration_ms: durationMs },
	});
}

export interface UserDefaultSchedule {
	autostart_schedule: string;
	ttl_ms?: number | null;
	apply_to_existing_workspaces?: boolean;
	excluded_workspace_ids?: string[];
}

/**
 * PUT body for `PUT /users/{user}/workspace-schedule`. The server treats the
 * body as a sparse merge document: an omitted field preserves the stored
 * value, while a supplied field replaces it — including `apply_to_existing_
 * workspaces: false`, `excluded_workspace_ids: []`, an empty
 * `autostart_schedule`, and `ttl_ms: null` (clear back to template
 * inheritance). One request applies a bulk-enabled default to the user's
 * existing workspaces atomically on the server; there is never a
 * per-workspace fan-out from the browser. The schedule page sends the bulk
 * scope and exclusion list on every save and includes TTL only when it changed;
 * partial clients may omit fields they do not model without erasing the saved
 * bulk scope, exclusion list, or TTL inheritance.
 */
export interface UpdateUserDefaultScheduleRequest {
	autostart_schedule?: string;
	ttl_ms?: number | null;
	apply_to_existing_workspaces?: boolean;
	excluded_workspace_ids?: string[];
}

export interface QuietHoursView {
	raw_schedule: string;
	user_set: boolean;
	user_can_set: boolean;
	time: string;
	timezone: string;
	next?: string | null;
}

export interface DeploymentQuietHoursView {
	raw_schedule: string;
	allow_custom: boolean;
}

/** PUT body for deployment quiet hours; unlike the GET view, it uses `schedule`. */
export interface UpdateDeploymentQuietHoursRequest {
	schedule: string;
	allow_custom: boolean;
}

export interface TemplateScheduleView {
	autostop_requirement_days_of_week: number;
	autostop_requirement_weeks: number;
	autostart_block_days_of_week: number;
	allow_user_autostart: boolean;
	allow_user_autostop: boolean;
	/** Failed-build cleanup grace in ms (0 = never clean up). */
	failure_ttl_ms: number;
	/** Inactivity window before dormancy in ms (0 = never dormant). */
	dormant_after_ms: number;
	/** Delay after dormancy before auto-deletion in ms (0 = never). */
	auto_delete_when_dormant_ms: number;
	/** Usage-ping deadline bump window in ms (0 = bump disabled). */
	activity_bump_ms: number;
	/** Whether workspace users may cancel running jobs. */
	allow_user_cancel_jobs: boolean;
	can_update: boolean;
}

export function getUserQuietHours(user = 'me'): Promise<QuietHoursView> {
	return api<QuietHoursView>(`/users/${encodeURIComponent(user)}/quiet-hours`);
}

export function updateUserQuietHours(user: string, schedule: string): Promise<QuietHoursView> {
	return api<QuietHoursView>(`/users/${encodeURIComponent(user)}/quiet-hours`, {
		method: 'PUT',
		body: { schedule },
	});
}

export function getUserDefaultSchedule(user = 'me'): Promise<UserDefaultSchedule> {
	return api<UserDefaultSchedule>(`/users/${encodeURIComponent(user)}/workspace-schedule`);
}

export function updateUserDefaultSchedule(
	user: string,
	schedule: UpdateUserDefaultScheduleRequest
): Promise<UserDefaultSchedule> {
	return api<UserDefaultSchedule>(`/users/${encodeURIComponent(user)}/workspace-schedule`, {
		method: 'PUT',
		body: schedule,
	});
}

export function getDeploymentQuietHours(): Promise<DeploymentQuietHoursView> {
	return api<DeploymentQuietHoursView>('/deployment/quiet-hours');
}

export function updateDeploymentQuietHours(
	input: UpdateDeploymentQuietHoursRequest
): Promise<DeploymentQuietHoursView> {
	return api<DeploymentQuietHoursView>('/deployment/quiet-hours', {
		method: 'PUT',
		body: input,
	});
}

export function getTemplateSchedule(templateId: string): Promise<TemplateScheduleView> {
	return api<TemplateScheduleView>(`/templates/${encodeURIComponent(templateId)}/schedule`);
}

export function updateTemplateSchedule(
	templateId: string,
	input: Partial<TemplateScheduleView>
): Promise<TemplateScheduleView> {
	return api<TemplateScheduleView>(`/templates/${encodeURIComponent(templateId)}/schedule`, {
		method: 'PUT',
		body: input,
	});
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
 * Owner-discovery response shape (`{ owners: UserRef[] }`): emitted by the
 * OpenAPI snapshot as `types.gen.ts` `AvailableWorkspaceOwners`, matching
 * `libredev_types::workspaces::AvailableWorkspaceOwners`. Re-exported here so
 * API-module consumers keep one import site.
 */
export type { AvailableWorkspaceOwners };

/**
 * `GET /templates/{template}/available-owners`: the active users a new
 * workspace of this template may be handed to. 403 means the caller cannot
 * read users inside the template's organization (the owner picker hides
 * itself); 404 means the template itself is not visible. Deployment owners
 * get every active user, everyone else only active members of that
 * organization.
 */
export function availableWorkspaceOwners(templateId: string): Promise<AvailableWorkspaceOwners> {
	return api<AvailableWorkspaceOwners>(
		`/templates/${encodeURIComponent(templateId)}/available-owners`
	);
}

/**
 * `POST /users/{user}/workspaces` (201): delegated create. Identical body
 * and response to `createWorkspace`; `user` is the target owner's username
 * or id. The server keeps the caller as build initiator and audit actor
 * while the workspace row, quota, schedule defaults, and notification
 * belong to the target user. Errors mirror `createWorkspace` plus 403
 * (missing delegated grant) and 404 (target outside the template's
 * organization, or not visible).
 */
export function createWorkspaceForUser(
	user: string,
	input: CreateWorkspaceRequest
): Promise<WorkspaceView> {
	return api<WorkspaceView>(`/users/${encodeURIComponent(user)}/workspaces`, {
		method: 'POST',
		body: input,
	});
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
 * `PUT /workspaces/{id}/favorite` (204): star the workspace. The server
 * re-checks the update grant; readable-but-ungranted callers get 403 and
 * invisible workspaces 404.
 */
export function favoriteWorkspace(workspaceId: string): Promise<void> {
	return api<void>(`/workspaces/${encodeURIComponent(workspaceId)}/favorite`, { method: 'PUT' });
}

/** `DELETE /workspaces/{id}/favorite` (204): clear the star. */
export function unfavoriteWorkspace(workspaceId: string): Promise<void> {
	return api<void>(`/workspaces/${encodeURIComponent(workspaceId)}/favorite`, {
		method: 'DELETE',
	});
}

/**
 * One predicted autostart parameter refusal: the field (parameter name) and
 * a human-readable message. Parameter values never arrive on this surface,
 * sensitive or otherwise (server contract).
 */
export interface AutostartPreflightDiagnostic {
	field: string;
	message: string;
}

/**
 * Hand-mirrored server DTO (`libredev_types::workspaces::AutostartPreflight`,
 * the response of `GET /workspaces/{id}/autostart-preflight`): a read-only
 * prediction of the next `automatic_updates=always` autostart. The version
 * the server's shared selection policy resolves arrives as
 * `target_version_id` (absent with `blocked_reason` naming the server's own
 * refusal when nothing resolves); `outdated` says the target differs from
 * the latest build's version; `parameter_mismatch` says the parameters the
 * autostart carries would fail the target version's schema exactly as the
 * enqueue-time enforcement refuses them — which is why autostarts keep
 * failing until an authorized manual update re-collects the values. Any
 * other policy answers `applicable: false` with the evaluation fields
 * omitted, so this function defaults the lists to empty and views can read
 * them unconditionally; nothing beyond the implemented always path is
 * inferred.
 */
export interface AutostartPreflight {
	workspace_id: string;
	automatic_updates: AutomaticUpdates;
	lock_updates: boolean;
	applicable: boolean;
	latest_build_id?: string | null;
	latest_version_id?: string | null;
	target_version_id?: string | null;
	template_active_version_id?: string | null;
	outdated: boolean;
	parameter_mismatch: boolean;
	blocked_reason?: string | null;
	missing_parameters: string[];
	diagnostics: AutostartPreflightDiagnostic[];
}

/** Wire payload: the server omits the list fields on unevaluated answers. */
type AutostartPreflightPayload = Omit<AutostartPreflight, 'missing_parameters' | 'diagnostics'> &
	Partial<Pick<AutostartPreflight, 'missing_parameters' | 'diagnostics'>>;

/**
 * `GET /workspaces/{id}/autostart-preflight` (200): predict the next
 * autostart's version and parameter outcome. Read-only — it never enqueues
 * a build. Authorizes exactly like the workspace read (`read` scope plus
 * workspace-read RBAC and the credential's resource ceiling); invisible
 * workspaces answer 404.
 */
export async function getAutostartPreflight(workspaceId: string): Promise<AutostartPreflight> {
	const response = await api<AutostartPreflightPayload>(
		`/workspaces/${encodeURIComponent(workspaceId)}/autostart-preflight`
	);
	return {
		...response,
		missing_parameters: response.missing_parameters ?? [],
		diagnostics: response.diagnostics ?? [],
	};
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

/** Client-side mirror of the server's UUID rule for workspace ids. */
export const WORKSPACE_ID_PATTERN =
	/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Names the default-schedule exclusion ids the server would refuse, so the
 * form can report them instead of submitting a document that silently drops
 * the user's exclusion intent. An id that is well formed but no longer
 * returned by `GET /workspaces` is not reported: it may be a soft-deleted
 * workspace whose stored exclusion the server still preserves, so the
 * schedule route owns that check.
 */
export function malformedWorkspaceIds(ids: readonly string[]): string[] {
	return ids.filter((id) => !WORKSPACE_ID_PATTERN.test(id));
}
