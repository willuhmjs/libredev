/**
 * User directory API against the delivered backfill module
 * `crates/libredev-server/src/backfill/users.rs`, mounted at:
 *
 *   GET   /users/me       (User; the app guard's session check)
 *   PATCH /users/me       (User; name/username/email/avatar_url only)
 *   GET   /users          (Page<User>; q, status, organization_id, limit, after)
 *   GET   /users/{user}   (User; UUID or case-insensitive username)
 *
 * The `User` wire shape is field-for-field the `User` type the frontend
 * already pins in `types.gen.ts`.
 */

import { list } from './list';
import { api } from './client';
import type { Page, User } from './types.gen';

export interface UsersFilter {
	/** Substring over username, email, and full name. */
	q?: string;
	/** active | dormant | suspended. */
	status?: string;
	organization_id?: string;
	limit?: number;
	after?: string;
}

/** `GET /users`: cursor-paginated directory page. */
export function listUsers(filter: UsersFilter = {}): Promise<Page<User>> {
	return list<User>('/users', {
		q: filter.q,
		status: filter.status,
		organization_id: filter.organization_id,
		limit: filter.limit,
		after: filter.after,
	});
}

/** `GET /users/{username-or-id}`. */
export function getUser(identifier: string): Promise<User> {
	return api<User>(`/users/${encodeURIComponent(identifier)}`);
}

/** `GET /users/me`. */
export function getMyProfile(): Promise<User> {
	return api<User>('/users/me');
}
