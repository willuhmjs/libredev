import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import ProvisionerTagsEditor from './provisioner-tags-editor.svelte';

type EditorProps = {
	mode?: 'inherit' | 'custom';
	disabled?: boolean;
	busy?: boolean;
	error?: string | null;
	inheritedSummary?: string;
};

function html(props: EditorProps = {}): string {
	const { body } = render(ProvisionerTagsEditor, { props });
	return body;
}

describe('provisioner tags editor', () => {
	it('defaults to the inherit state with a status explanation and no alerts', () => {
		const markup = html();
		expect(markup).toContain('<legend class="text-content text-sm font-medium">');
		expect(markup).toContain('Inherit from the template');
		expect(markup).toContain('Set tags for this job');
		expect(markup).toContain('inherits the template’s active-version import tags');
		expect(markup).toContain('role="status"');
		expect(markup).not.toContain('role="alert"');
		// Exactly one mode is checked, and it is the inherit radio: the
		// omitted-field default stays the default selection.
		expect(markup.match(/checked=""/g) ?? []).toHaveLength(1);
		expect(markup).toMatch(/value="inherit"[^>]*checked=""/);
	});

	it('shows an explicit empty-map explanation in the custom state', () => {
		const markup = html({ mode: 'custom' });
		expect(markup).toContain('data-testid="provisioner-tags-empty"');
		expect(markup).toContain('explicitly targets untagged organization daemons');
		expect(markup).toContain('Reserved tags scope/owner are pinned server-side.');
		expect(markup).toContain('Add tag');
		expect(markup).not.toContain('role="alert"');
	});

	it('surfaces server validation and the busy state accessibly', () => {
		const markup = html({
			mode: 'custom',
			busy: true,
			error: 'provisioner_tags.owner: the server pins the reserved `owner` tag',
		});
		expect(markup).toContain('aria-busy="true"');
		expect(markup).toContain('Submitting tags…');
		expect(markup).toContain('role="alert"');
		expect(markup).toContain('data-testid="provisioner-tags-server-error"');
		expect(markup).toContain('the server pins the reserved `owner` tag');
	});

	it('disables every control while the form is submitting', () => {
		const markup = html({ mode: 'custom', disabled: true });
		expect(markup).toMatch(/<fieldset[^>]*disabled=""/);
	});

	it('accepts an inherited summary override', () => {
		const markup = html({ inheritedSummary: 'Inheriting region=eu from the active version.' });
		expect(markup).toContain('Inheriting region=eu from the active version.');
	});
});
