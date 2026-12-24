import { describe, expect, it } from 'vitest';

import { safeAppInstallUrl } from './external-auth';

describe('safeAppInstallUrl', () => {
	it('accepts plain http(s) install targets', () => {
		expect(safeAppInstallUrl('https://github.com/apps/libredev/installations/new')).toBe(
			'https://github.com/apps/libredev/installations/new'
		);
		// Operators with allow_private_networks may pin an http install page.
		expect(safeAppInstallUrl('http://install.internal.example/new')).toBe(
			'http://install.internal.example/new/'
		);
	});

	it('refuses scripting, credential, and non-URL payloads', () => {
		for (const hostile of [
			'',
			'   ',
			'javascript:alert(1)',
			'data:text/html;base64,AAAA',
			'vbscript:msgbox(1)',
			'https://user:pass@install.example/new',
			'//install.example/new',
			'ftp://install.example/new',
			'not a url',
		]) {
			expect(safeAppInstallUrl(hostile), `accepted ${JSON.stringify(hostile)}`).toBe('');
		}
	});

	it('tolerates missing values from older payloads', () => {
		expect(safeAppInstallUrl(undefined)).toBe('');
		expect(safeAppInstallUrl(null)).toBe('');
	});
});
