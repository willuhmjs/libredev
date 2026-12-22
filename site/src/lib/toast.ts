import { writable } from 'svelte/store';

export type ToastKind = 'success' | 'error' | 'info';

export interface ToastItem {
	id: number;
	kind: ToastKind;
	title: string;
	description?: string;
}

let nextId = 1;

const items = writable<ToastItem[]>([]);

export const toasts = { subscribe: items.subscribe };

export function dismissToast(id: number): void {
	items.update((t) => t.filter((x) => x.id !== id));
}

function push(kind: ToastKind, title: string, description?: string): number {
	const id = nextId++;
	items.update((t) => [...t, { id, kind, title, description }]);
	setTimeout(() => dismissToast(id), 5000);
	return id;
}

/** Sonner-style API: toast.success('Saved') / toast.error(message). */
export const toast = {
	success: (title: string, description?: string) => push('success', title, description),
	error: (title: string, description?: string) => push('error', title, description),
	info: (title: string, description?: string) => push('info', title, description),
	dismiss: dismissToast,
};
