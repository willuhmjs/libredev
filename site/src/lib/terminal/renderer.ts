import { CanvasAddon } from '@xterm/addon-canvas';
import { WebglAddon } from '@xterm/addon-webgl';
import type { Terminal } from '@xterm/xterm';

/** Renderer owning the xterm display after any fallback. */
export type TerminalRenderer = 'webgl' | 'canvas' | 'dom';

/** Install the best available renderer and report later WebGL context loss. */
export function installRenderer(
	terminal: Terminal,
	onChange: (renderer: TerminalRenderer) => void
): TerminalRenderer {
	let webgl: WebglAddon | undefined;
	try {
		const installed = new WebglAddon();
		webgl = installed;
		terminal.loadAddon(webgl);
		installed.onContextLoss(() => {
			installed.dispose();
			const renderer = installCanvas(terminal);
			onChange(renderer);
		});
		return 'webgl';
	} catch {
		disposeAddon(webgl);
		return installCanvas(terminal);
	}
}

function installCanvas(terminal: Terminal): TerminalRenderer {
	let canvas: CanvasAddon | undefined;
	try {
		canvas = new CanvasAddon();
		terminal.loadAddon(canvas);
		return 'canvas';
	} catch {
		disposeAddon(canvas);
		return 'dom';
	}
}

function disposeAddon(addon: { dispose(): void } | undefined): void {
	try {
		addon?.dispose();
	} catch {
		// A failed renderer may already have released its own resources.
	}
}
