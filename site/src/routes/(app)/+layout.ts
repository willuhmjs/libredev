import { redirect } from '@sveltejs/kit';
import { guardRedirect } from '$lib/guard';
import type { LayoutLoad } from './$types';

/**
 * Awaits the root layout's data instead of reading the load snapshot: the
 * snapshot can arrive empty while the root load is in flight, which bounced
 * signed-in browsers to /login on every deep link.
 */
export const load: LayoutLoad = async ({ parent, url }) => {
	const data = await parent();
	const target = guardRedirect({ user: data.me, pathname: url.pathname, search: url.search });
	if (target) redirect(303, target);
	return { me: data.me, buildInfo: data.buildInfo };
};
