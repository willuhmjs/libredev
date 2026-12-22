import { api } from './client';
import type { Page } from './types.gen';

export type ListParams = Record<string, string | number | undefined>;

/** GET a collection while preserving its cursor envelope. */
export async function list<T>(
	path: string,
	params?: ListParams,
	fetchImpl?: typeof globalThis.fetch
): Promise<Page<T>> {
	const search = new URLSearchParams();
	for (const [key, value] of Object.entries(params ?? {})) {
		if (value !== undefined && value !== '') search.set(key, String(value));
	}
	const qs = search.toString();
	const data = await api<Page<T> | T[]>(`${path}${qs ? `?${qs}` : ''}`, {
		fetch: fetchImpl,
	});
	if (Array.isArray(data)) return { items: data, next_cursor: null };
	return data;
}

/** Return collection items without the cursor metadata. */
export async function listItems<T>(
	path: string,
	params?: ListParams,
	fetchImpl?: typeof globalThis.fetch
): Promise<T[]> {
	return (await list<T>(path, params, fetchImpl)).items;
}
