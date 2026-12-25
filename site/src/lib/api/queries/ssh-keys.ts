import { queryOptions, type QueryClient } from '@tanstack/svelte-query';
import { getGitSshKey, publicGitSshKey, type GitSshKey } from '../ssh-keys';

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

/** Project again at the write boundary so only public data enters the cache. */
export function setCurrentGitSshKeyQueryData(
	queryClient: QueryClient,
	value: unknown
): GitSshKey {
	const publicKey = publicGitSshKey(value);
	queryClient.setQueryData<GitSshKey>(gitSshKeys.current(), publicKey);
	return publicKey;
}
