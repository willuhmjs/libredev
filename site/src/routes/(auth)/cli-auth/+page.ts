import { redirect } from '@sveltejs/kit';
import { guardRedirect } from '$lib/guard';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ parent, url }) => {
	const data = await parent();
	const target = guardRedirect({
		user: data.me,
		pathname: url.pathname,
		search: url.search,
	});
	if (target) redirect(303, target);
	return {};
};
