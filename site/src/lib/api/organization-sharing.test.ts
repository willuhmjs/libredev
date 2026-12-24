import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Mock } from 'vitest';
import {
	changeRevokesShares,
	getWorkspaceSharingSettings,
	updateWorkspaceSharingSettings,
} from './organization-sharing';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function stubFetch(body: unknown = {}, status = 200): Mock<Fetch> {
	const fetchMock = vi.fn<Fetch>(async () => jsonResponse(body, status));
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

function stubCsrf(): void {
	vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
}

afterEach(() => {
	vi.unstubAllGlobals();
});

const SETTINGS = { sharing_disabled: false, shareable_workspace_owners: 'everyone' };

describe('organization workspace-sharing settings routes', () => {
	it('fetches the settings with an encoded organization identifier', async () => {
		const fetchMock = stubFetch(SETTINGS);
		await expect(getWorkspaceSharingSettings('my org')).resolves.toEqual(SETTINGS);
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/organizations/my%20org/settings/workspace-sharing'
		);
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});

	it('patches the mode and returns the fresh settings', async () => {
		stubCsrf();
		const fetchMock = stubFetch({
			sharing_disabled: true,
			shareable_workspace_owners: 'none',
		});
		await expect(
			updateWorkspaceSharingSettings('org-1', { shareable_workspace_owners: 'none' })
		).resolves.toMatchObject({ sharing_disabled: true, shareable_workspace_owners: 'none' });
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/organizations/org-1/settings/workspace-sharing'
		);
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PATCH');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			shareable_workspace_owners: 'none',
		});
	});

	it('omits absent fields so the server-side precedence stays explicit', async () => {
		stubCsrf();
		const fetchMock = stubFetch(SETTINGS);
		await updateWorkspaceSharingSettings('org-1', {
			shareable_workspace_owners: 'service_accounts',
		});
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			shareable_workspace_owners: 'service_accounts',
		});
	});
});

describe('changeRevokesShares', () => {
	it('never flags a move to (or stay at) everyone', () => {
		expect(changeRevokesShares('none', 'everyone')).toBe(false);
		expect(changeRevokesShares('service_accounts', 'everyone')).toBe(false);
		expect(changeRevokesShares('everyone', 'everyone')).toBe(false);
	});

	it('flags every stricter or sideways move that strips shares', () => {
		expect(changeRevokesShares('everyone', 'none')).toBe(true);
		expect(changeRevokesShares('everyone', 'service_accounts')).toBe(true);
		expect(changeRevokesShares('service_accounts', 'none')).toBe(true);
	});

	it('does not flag a no-op resubmission of the current stricter mode', () => {
		expect(changeRevokesShares('none', 'none')).toBe(false);
		expect(changeRevokesShares('service_accounts', 'service_accounts')).toBe(false);
	});
});
