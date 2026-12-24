import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

// The site test environment is Node-only. These assertions pin the executable
// Svelte state branches; the API tests exercise the actual fetch/summary code.
describe('user secrets import dialog', () => {
	it('provides an accessible file selection flow with format inference and UTF-8 checking', () => {
		expect(page).toContain('for="secret-import-file"');
		expect(page).toContain('type="file"');
		expect(page).toContain('accept=".env,.json,.yaml,.yml"');
		expect(page).toContain('inferUserSecretImportFormat(importFile.name)');
		expect(page).toContain("new TextDecoder('utf-8', { fatal: true })");
		expect(page).toContain('USER_SECRET_IMPORT_MAX_BYTES');
	});

	it('exposes pending and field-level error states', () => {
		expect(page).toContain('aria-busy={importing}');
		expect(page).toContain('Importing secrets…');
		expect(page).toContain('loading={importing}');
		expect(page).toContain('role="alert"');
		expect(page).toContain('importValidations as validation');
		expect(page).toContain('{validation.field}');
		expect(page).toContain('{validation.detail}');
	});

	it('shows a created/warning success summary and invalidates the selected organization', () => {
		expect(page).toContain('importSummary.created');
		expect(page).toContain('importSummary.warnings');
		expect(page).toContain('summarizeUserSecretImport(created)');
		expect(page).toContain("queryKey: ['user-secrets', organization]");
		expect(page).toContain('invalidateQueries');
	});

	it('clears both File and content on submission, cancellation, and dialog dismissal', () => {
		expect(page).toContain('importFile = null;');
		expect(page).toContain("importContent = '';");
		expect(page).toContain("if (importFileInput) importFileInput.value = '';");
		expect(page).toContain('clearImportPlaintext();');
		expect(page).toContain('function closeImport()');
		expect(page).toContain('$effect(() =>');
		expect(page).toContain('untrack(() =>');
	});
});
