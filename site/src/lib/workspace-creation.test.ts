import { describe, expect, it } from 'vitest';
import type { TemplateVersionExternalAuth } from '$lib/api/external-auth';
import {
	advanceWorkspaceExternalAuthPoll,
	canPickTemplateVersion,
	ownerForSubmit,
	ownerPickerEntries,
	WORKSPACE_EXTERNAL_AUTH_MAX_POLLS,
	workspaceExternalAuthContext,
	workspaceExternalAuthReady,
	workspaceExternalAuthReturnPath,
	workspaceVersionForSubmit,
} from './workspace-creation';

function requirement(
	extra: Partial<TemplateVersionExternalAuth> = {}
): TemplateVersionExternalAuth {
	return {
		id: 'github',
		type: 'github',
		display_name: 'GitHub',
		display_icon: '',
		authenticate_url: '/api/v1/external-auth/github/authorize',
		authenticated: false,
		optional: false,
		configured: true,
		expires_at: null,
		validate_error: '',
		...extra,
	};
}

describe('workspace creation template-version authorization', () => {
	it('offers the picker only after an explicit allow decision', () => {
		expect(canPickTemplateVersion(undefined)).toBe(false);
		expect(canPickTemplateVersion(false)).toBe(false);
		expect(canPickTemplateVersion(true)).toBe(true);
	});

	it('forces non-managers to the active version even for a forged selection', () => {
		expect(workspaceVersionForSubmit('older-version', 'active-version', false)).toBe(
			'active-version'
		);
		expect(workspaceVersionForSubmit('active-version', 'active-version', false)).toBe(
			'active-version'
		);
		expect(workspaceVersionForSubmit('older-version', null, false)).toBe('');
	});

	it('preserves an authorized template manager selection', () => {
		expect(workspaceVersionForSubmit('older-version', 'active-version', true)).toBe(
			'older-version'
		);
		expect(workspaceVersionForSubmit('', 'active-version', true)).toBe('');
	});
});

describe('ownerForSubmit', () => {
	it('routes the empty selection and self to the plain create endpoint', () => {
		expect(ownerForSubmit('', 'me')).toBeNull();
		expect(ownerForSubmit('   ', 'me')).toBeNull();
		expect(ownerForSubmit('me', 'me')).toBeNull();
		// Identity still loading: an empty selection stays self-service.
		expect(ownerForSubmit('', undefined)).toBeNull();
	});

	it('routes another username to the owner-scoped endpoint', () => {
		expect(ownerForSubmit('ada', 'me')).toBe('ada');
		expect(ownerForSubmit(' ada ', 'me')).toBe('ada');
		// A selection that merely equals nobody cannot become self-service.
		expect(ownerForSubmit('ada', undefined)).toBe('ada');
	});
});

describe('ownerPickerEntries', () => {
	it('drops the caller so the dedicated yourself entry stays singular', () => {
		const owners = [
			{ id: 'u1', username: 'me', name: 'Me', avatar_url: '' },
			{ id: 'u2', username: 'ada', name: 'Ada', avatar_url: '' },
		];
		expect(ownerPickerEntries(owners, 'me')).toEqual([
			{ id: 'u2', username: 'ada', name: 'Ada', avatar_url: '' },
		]);
	});

	it('keeps the full listing while the session user is unknown', () => {
		const owners = [
			{ id: 'u1', username: 'me', name: 'Me', avatar_url: '' },
			{ id: 'u2', username: 'ada', name: 'Ada', avatar_url: '' },
		];
		expect(ownerPickerEntries(owners, undefined)).toEqual(owners);
	});
});

describe('workspace creation external-auth readiness', () => {
	it('requires both configured and authenticated for every non-optional row', () => {
		expect(workspaceExternalAuthReady(undefined)).toBe(false);
		expect(workspaceExternalAuthReady([])).toBe(true);
		expect(workspaceExternalAuthReady([requirement()])).toBe(false);
		expect(
			workspaceExternalAuthReady([requirement({ configured: false, authenticated: true })])
		).toBe(false);
		expect(
			workspaceExternalAuthReady([requirement({ configured: true, authenticated: true })])
		).toBe(true);
		expect(
			workspaceExternalAuthReady([
				requirement({ authenticated: true }),
				requirement({ id: 'gitlab', authenticated: false }),
			])
		).toBe(false);
	});

	it('does not block on optional providers, including an unconfigured optional row', () => {
		expect(
			workspaceExternalAuthReady([
				requirement({ optional: true, configured: false, authenticated: false }),
			])
		).toBe(true);
	});

	it('never lends the caller authentication to a delegated target owner', () => {
		const connected = [requirement({ authenticated: true })];
		expect(workspaceExternalAuthReady(connected, false)).toBe(true);
		expect(workspaceExternalAuthReady(connected, true)).toBe(false);
		expect(workspaceExternalAuthReady([], true)).toBe(true);
	});

	it('changes the local reset key for exact version and owner changes', () => {
		const original = workspaceExternalAuthContext('version-a', '', false);
		expect(workspaceExternalAuthContext('version-b', '', false)).not.toBe(original);
		expect(workspaceExternalAuthContext('version-a', 'ada', true)).not.toBe(original);
		expect(workspaceExternalAuthContext('version-a', 'grace', true)).not.toBe(
			workspaceExternalAuthContext('version-a', 'ada', true)
		);
		expect(workspaceExternalAuthContext('', '', false)).toBe('');
	});
});

describe('workspace creation external-auth polling and return links', () => {
	it('bounds automatic polling and stops for ready or delegated states', () => {
		let state = { attempt: 0, active: false };
		for (let attempt = 1; attempt <= WORKSPACE_EXTERNAL_AUTH_MAX_POLLS; attempt += 1) {
			state = advanceWorkspaceExternalAuthPoll(state, false, false);
			expect(state.attempt).toBe(attempt);
			expect(state.active).toBe(attempt < WORKSPACE_EXTERNAL_AUTH_MAX_POLLS);
		}
		expect(advanceWorkspaceExternalAuthPoll(state, false, false)).toEqual({
			attempt: WORKSPACE_EXTERNAL_AUTH_MAX_POLLS,
			active: false,
		});
		expect(advanceWorkspaceExternalAuthPoll({ attempt: 1, active: true }, true, false)).toEqual({
			attempt: 1,
			active: false,
		});
		expect(advanceWorkspaceExternalAuthPoll({ attempt: 1, active: true }, false, true)).toEqual({
			attempt: 1,
			active: false,
		});
	});

	it('keeps safe form identity while stripping callbacks and credential-shaped values', () => {
		const url = new URL(
			'https://libredev.example/templates/team/new-workspace?organization=org-a&template=tpl-a&mode=auto&param.region=eu-west-1&param.api_token=secret&provider=github&external_auth=linked&code=code&state=state#fragment'
		);
		const returnPath = workspaceExternalAuthReturnPath(url);
		expect(returnPath).toBe(
			'/templates/team/new-workspace?organization=org-a&template=tpl-a&mode=auto&param.region=eu-west-1'
		);
		expect(returnPath).not.toContain('secret');
		expect(returnPath).not.toContain('code=');
		expect(returnPath).not.toContain('state=');
		expect(workspaceExternalAuthReturnPath(new URL('https://evil.example//evil.example'))).toBe(
			'/'
		);
	});
});
