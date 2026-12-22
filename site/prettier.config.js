import svelte from 'prettier-plugin-svelte';
import * as tailwind from 'prettier-plugin-tailwindcss';

/** @type {import("prettier").Config} */
export default {
	useTabs: true,
	singleQuote: true,
	semi: true,
	trailingComma: 'es5',
	printWidth: 100,
	plugins: [svelte, tailwind],
	overrides: [
		{
			files: '*.svelte',
			options: { parser: 'svelte' },
		},
	],
};
