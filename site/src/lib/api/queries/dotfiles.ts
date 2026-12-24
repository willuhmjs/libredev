import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import {
	getDotfiles,
	updateDotfiles,
	type DotfilesConfigInput,
	type DotfilesSettings,
} from '../dotfiles';

export const dotfilesKeys = {
	all: ['dotfiles'] as const,
	current: (user = 'me') => [...dotfilesKeys.all, 'current', user] as const,
};

export const dotfilesQueryOptions = (user = 'me') =>
	queryOptions({
		queryKey: dotfilesKeys.current(user),
		queryFn: () => getDotfiles(user),
		retry: 0,
		staleTime: 0,
	});

export const updateDotfilesMutationOptions = (
	user = 'me'
): CreateMutationOptions<DotfilesSettings, Error, DotfilesConfigInput> => ({
	mutationKey: [...dotfilesKeys.current(user), 'update'] as const,
	mutationFn: (input) => updateDotfiles(input, user),
});
