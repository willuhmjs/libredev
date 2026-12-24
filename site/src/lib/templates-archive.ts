/**
 * Template archive builder for the browser. The control plane accepts
 * `application/x-tar` (optionally gzipped) template archives at
 * `POST /files` and validates them in
 * `crates/libredev-server/src/templates/archive.rs`: relative paths only,
 * no links or special files, a root `libredev.yaml` manifest is captured,
 * and every other entry must pass the extension allowlist. This module
 * emits uncompressed ustar, which satisfies the validator's file shapes.
 */

export interface ArchiveEntry {
	path: string;
	data: Uint8Array;
}

const BLOCK = 512;

/**
 * Archive entry names for picked files. A directory picker prefixes every
 * path with the picked folder (`dir/main.tf`); the archive root must be the
 * template directory itself so `libredev.yaml` lands at the top, so the
 * shared first segment is stripped. Flat picks keep their names.
 */
export function normalizeArchivePaths(files: readonly File[]): string[] {
	const raw = files.map((file) => (file.webkitRelativePath || file.name).replaceAll('\\', '/'));
	const cut = raw.findIndex((path) => path.includes('/'));
	if (cut === -1) return raw;
	const root = raw[cut].slice(0, raw[cut].indexOf('/'));
	if (!raw.every((path) => !path.includes('/') || path.startsWith(`${root}/`))) {
		return raw;
	}
	return raw.map((path) => (path.includes('/') ? path.slice(root.length + 1) : path));
}

function writeString(target: Uint8Array, offset: number, length: number, value: string): void {
	for (let index = 0; index < length; index += 1) {
		const code = index < value.length ? value.charCodeAt(index) : 0;
		target[offset + index] = code & 0xff;
	}
}

function writeOctal(target: Uint8Array, offset: number, length: number, value: number): void {
	const digits = Math.max(0, Math.floor(value))
		.toString(8)
		.padStart(length - 1, '0');
	writeString(target, offset, length, `${digits}\0`);
}

/** Split an over-long path into the ustar prefix/name pair. */
function splitLongPath(path: string): [string, string] {
	// The tail must fit the 100-byte name field and the head the 155-byte
	// prefix, so the first slash at or after length-100 is the only candidate.
	const cut = path.indexOf('/', Math.max(0, path.length - 100));
	if (cut > 0) {
		const prefix = path.slice(0, cut);
		const name = path.slice(cut + 1);
		if (prefix.length <= 155 && name.length <= 100) return [prefix, name];
	}
	throw new Error(`archive entry name is too long to encode: ${path}`);
}

/** Normalize a relative archive path using the server's safety rules. */
export function normalizeArchiveEntryPath(path: string): string {
	const unified = path.replaceAll('\\', '/');
	if (!unified || unified.startsWith('/')) throw new Error(`unsafe archive path: ${path}`);
	const segments: string[] = [];
	for (const segment of unified.split('/')) {
		if (!segment || segment === '.') continue;
		if (segment === '..' || segment.includes(':')) {
			throw new Error(`unsafe archive path: ${path}`);
		}
		segments.push(segment);
	}
	if (segments.length === 0) throw new Error(`unsafe archive path: ${path}`);
	return segments.join('/');
}

/** Encode entries as an uncompressed ustar archive. */
export function buildTar(entries: readonly ArchiveEntry[]): Uint8Array<ArrayBuffer> {
	const blocks: Uint8Array[] = [];
	const paths = new Set<string>();
	const mtime = Math.floor(Date.now() / 1000);
	for (const entry of entries) {
		const normalizedPath = normalizeArchiveEntryPath(entry.path);
		if (paths.has(normalizedPath)) {
			throw new Error(`duplicate archive path: ${normalizedPath}`);
		}
		paths.add(normalizedPath);
		const header = new Uint8Array(BLOCK);
		let name = normalizedPath;
		if (name.length > 100) {
			const [prefix, short] = splitLongPath(name);
			name = short;
			writeString(header, 345, 155, prefix);
		}
		writeString(header, 0, 100, name);
		writeOctal(header, 100, 8, 0o644);
		writeOctal(header, 108, 8, 0);
		writeOctal(header, 116, 8, 0);
		writeOctal(header, 124, 12, entry.data.length);
		writeOctal(header, 136, 12, mtime);
		header.fill(0x20, 148, 156);
		header[156] = 0x30;
		writeString(header, 257, 6, 'ustar\0');
		writeString(header, 263, 2, '00');
		let sum = 0;
		for (const byte of header) sum += byte;
		writeString(header, 148, 6, sum.toString(8).padStart(6, '0'));
		header[154] = 0;
		header[155] = 0x20;
		blocks.push(header, entry.data);
		const pad = (BLOCK - (entry.data.length % BLOCK)) % BLOCK;
		if (pad > 0) blocks.push(new Uint8Array(pad));
	}
	blocks.push(new Uint8Array(BLOCK * 2));
	const total = blocks.reduce((bytes, block) => bytes + block.length, 0);
	const archive = new Uint8Array(total);
	let offset = 0;
	for (const block of blocks) {
		archive.set(block, offset);
		offset += block.length;
	}
	return archive;
}
