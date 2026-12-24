import { describe, expect, it } from 'vitest';
import { ApiError } from './api/client';
import type { User } from './api/types.gen';
import type { AssignableRole, User as WireUser } from './api/users';
import {
	INITIAL_PASSWORD_ALPHABET,
	accountLabel,
	adminActionError,
	canActivate,
	canDelete,
	canSuspend,
	generateInitialPassword,
	heldSiteRoleNames,
	holdsSiteOwnerRole,
	isDuplicateConflict,
	isForbidden,
	isSelf,
	siteRoles,
	userDisplayName,
	validateDisplayName,
	validateEmail,
	validateNewPassword,
	validatePasswordConfirm,
	validateUsername,
	validationMessage,
} from './user-admin';

function makeUser(overrides: Partial<User> = {}): User {
	return {
		id: 'user-1',
		username: 'ada',
		name: 'Ada Lovelace',
		avatar_url: '',
		email: 'ada@example.com',
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
		last_seen_at: null,
		status: 'active',
		login_type: 'password',
		is_service_account: false,
		organization_ids: ['org-1'],
		roles: [],
		...overrides,
	};
}

function makeRole(overrides: Partial<AssignableRole> = {}): AssignableRole {
	return {
		id: 'role-1',
		name: 'admin',
		display_name: 'Admin',
		organization_id: null,
		is_system: true,
		grants: [],
		...overrides,
	};
}

// The wire `User` and the generated `User` are field-for-field identical;
// pin that here so a drift in types.gen.ts fails this file loudly.
const _wireConformance: WireUser = makeUser();
void _wireConformance;

describe('validateUsername', () => {
	it('accepts the server grammar', () => {
		expect(validateUsername('a')).toBeNull();
		expect(validateUsername('A_b-C9')).toBeNull();
		expect(validateUsername('a'.repeat(64))).toBeNull();
	});

	it('rejects everything the server would reject', () => {
		expect(validateUsername('')).toMatch(/required/i);
		expect(validateUsername('   ')).toMatch(/required/i);
		expect(validateUsername('ada lovelace')).toMatch(/1-64/);
		expect(validateUsername('ada.lovelace')).toMatch(/1-64/);
		expect(validateUsername('ünïcode')).toMatch(/1-64/);
		expect(validateUsername('a'.repeat(65))).toMatch(/1-64/);
	});
});

describe('validateEmail', () => {
	it('accepts a single-at address without whitespace', () => {
		expect(validateEmail('ada@example.com')).toBeNull();
	});

	it('mirrors the server rule (one @, no whitespace, <=254 chars)', () => {
		expect(validateEmail('')).toMatch(/required/i);
		expect(validateEmail('ada@@example.com')).toMatch(/valid email/i);
		expect(validateEmail('ada example@x.io')).toMatch(/valid email/i);
		expect(validateEmail(`${'a'.repeat(250)}@x.io`)).toMatch(/valid email/i);
	});
});

describe('validateDisplayName', () => {
	it('caps the name at the server limit of 100 characters', () => {
		expect(validateDisplayName('Ada Lovelace')).toBeNull();
		expect(validateDisplayName('')).toBeNull();
		expect(validateDisplayName('a'.repeat(100))).toBeNull();
		expect(validateDisplayName('a'.repeat(101))).toMatch(/100/);
	});
});

describe('password validators', () => {
	it('checks presence and the 64-character cap, deferring strength', () => {
		expect(validateNewPassword('')).toMatch(/required/i);
		expect(validateNewPassword('a'.repeat(64))).toBeNull();
		expect(validateNewPassword('a'.repeat(65))).toMatch(/64/);
	});

	it('requires the confirmation to match', () => {
		expect(validatePasswordConfirm('x', 'x')).toBeNull();
		expect(validatePasswordConfirm('x', 'y')).toMatch(/do not match/i);
	});
});

describe('role catalog filtering', () => {
	it('keeps only site-scope rows for the assignable set', () => {
		const catalog = [
			makeRole({ id: 'r1', name: 'owner' }),
			makeRole({ id: 'r2', name: 'org-admin', organization_id: 'org-1' }),
			makeRole({ id: 'r3', name: 'auditor' }),
		];
		expect(siteRoles(catalog).map((role) => role.name)).toEqual(['owner', 'auditor']);
		expect(siteRoles(undefined)).toEqual([]);
	});

	it('reads the held site roles off a user payload', () => {
		const user = makeUser({
			roles: [
				{ name: 'admin', display_name: 'Admin', organization_id: null },
				{ name: 'member', display_name: 'Member', organization_id: 'org-1' },
			],
		});
		expect(heldSiteRoleNames(user)).toEqual(['admin']);
		expect(heldSiteRoleNames(null)).toEqual([]);
	});
});

describe('self-protection and lifecycle rules', () => {
	const me = makeUser({ id: 'me-1', username: 'admin' });

	it('recognizes the same account', () => {
		expect(isSelf(me, makeUser({ id: 'me-1' }))).toBe(true);
		expect(isSelf(me, makeUser({ id: 'other' }))).toBe(false);
		expect(isSelf(null, me)).toBe(false);
	});

	it('hides suspend for yourself and for site owners', () => {
		expect(canSuspend(me, me)).toBe(false);
		expect(
			canSuspend(
				me,
				makeUser({
					id: 'owner',
					roles: [{ name: 'owner', display_name: 'Owner', organization_id: null }],
				})
			)
		).toBe(false);
		expect(canSuspend(me, makeUser({ id: 'target' }))).toBe(true);
		expect(
			canSuspend(
				me,
				makeUser({
					id: 'machine-owner',
					is_service_account: true,
					roles: [{ name: 'owner', display_name: 'Owner', organization_id: null }],
				})
			)
		).toBe(true);
		expect(canSuspend(me, makeUser({ id: 'target', status: 'suspended' }))).toBe(false);
		expect(canSuspend(me, null)).toBe(false);
	});

	it('detects the site owner role case-insensitively (mirrors lower(name)=owner)', () => {
		expect(
			holdsSiteOwnerRole(
				makeUser({ roles: [{ name: 'Owner', display_name: 'Owner', organization_id: null }] })
			)
		).toBe(true);
		expect(
			holdsSiteOwnerRole(
				makeUser({ roles: [{ name: 'owner', display_name: 'Owner', organization_id: 'org-1' }] })
			)
		).toBe(false);
	});

	it('offers activate for anything that is not active', () => {
		expect(canActivate(makeUser({ status: 'dormant' }))).toBe(true);
		expect(canActivate(makeUser({ status: 'suspended' }))).toBe(true);
		expect(canActivate(makeUser({ status: 'active' }))).toBe(false);
		expect(canActivate(null)).toBe(false);
	});

	it('hides delete for your own account', () => {
		expect(canDelete(me, me)).toBe(false);
		expect(canDelete(me, makeUser({ id: 'other' }))).toBe(true);
		expect(canDelete(me, null)).toBe(false);
	});
});

describe('error presentation for admin actions', () => {
	it('prefers the first field-level validation message', () => {
		const error = new ApiError(400, {
			message: 'Invalid request body.',
			validations: [
				{ field: 'email', detail: 'must be a valid email address' },
				{ field: 'name', detail: 'must be at most 100 characters' },
			],
		});
		expect(validationMessage(error)).toBe('email: must be a valid email address');
		expect(adminActionError(error, 'Could not create the user.')).toBe(
			'email: must be a valid email address'
		);
	});

	it('keeps the server sentence on RBAC denials', () => {
		const error = new ApiError(403, {
			message: 'You do not have permission to perform this action.',
		});
		expect(isForbidden(error)).toBe(true);
		expect(adminActionError(error, 'Could not suspend the user.')).toBe(
			'You do not have permission to perform this action.'
		);
		expect(
			adminActionError(new ApiError(403, { message: '' }), 'Your role does not allow this.')
		).toBe('Your role does not allow this.');
		expect(
			adminActionError(
				new ApiError(403, { message: 'Request failed with status 403' }),
				'Your role does not allow this.'
			)
		).toBe('Your role does not allow this.');
	});

	it('names duplicate conflicts and keeps their server message', () => {
		const error = new ApiError(409, { message: 'The username is already in use.' });
		expect(isDuplicateConflict(error)).toBe(true);
		expect(adminActionError(error, 'Could not create the user.')).toBe(
			'The username is already in use.'
		);
	});

	it('falls back honestly for non-API failures', () => {
		expect(adminActionError(new Error('offline'), 'Could not delete the user.')).toBe('offline');
		expect(adminActionError('nope', 'Could not delete the user.')).toBe(
			'Could not delete the user.'
		);
	});
});

describe('generateInitialPassword', () => {
	it('maps random bytes onto the password alphabet deterministically', () => {
		const password = generateInitialPassword(() => new Uint8Array(24).fill(0));
		expect(password).toHaveLength(24);
		expect(password).toBe('A'.repeat(24));
	});

	it('draws 24 distinct alphabet characters for full-byte input', () => {
		const bytes = new Uint8Array(24);
		for (let i = 0; i < 24; i += 1) bytes[i] = i;
		const password = generateInitialPassword(() => bytes);
		expect([...new Set(password)].length).toBeGreaterThan(20);
	});

	it('uses WebCrypto by default and stays inside the server length cap', () => {
		const password = generateInitialPassword();
		expect(password).toHaveLength(24);
		expect([...password].every((character) => INITIAL_PASSWORD_ALPHABET.includes(character))).toBe(
			true
		);
	});
});

describe('userDisplayName', () => {
	it('leads with the full name when there is one', () => {
		expect(userDisplayName(makeUser())).toBe('Ada Lovelace (@ada)');
		expect(userDisplayName(makeUser({ name: '' }))).toBe('@ada');
	});
});

describe('accountLabel', () => {
	it('distinguishes machine principals from human users', () => {
		expect(accountLabel(makeUser())).toBe('User');
		expect(accountLabel(makeUser({ is_service_account: true }))).toBe('Service account');
	});
});
