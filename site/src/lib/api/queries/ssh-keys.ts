import { queryOptions } from '@tanstack/svelte-query';
import { getGitSshKey } from '../ssh-keys';

export const gitSshKeys = {
	all: ['git-ssh-keys'] as const,
	current: () => [...gitSshKeys.all, 'me'] as const,
};

export const currentGitSshKeyQueryOptions = () =>
	queryOptions({
		queryKey: gitSshKeys.current(),
		queryFn: () => getGitSshKey('me'),
		retry: false,
	});
