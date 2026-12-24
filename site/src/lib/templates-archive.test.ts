import { describe, expect, it } from 'vitest';

import {
	buildTar,
	normalizeArchiveEntryPath,
	normalizeArchivePaths,
	type ArchiveEntry,
} from './templates-archive';

interface DecodedEntry {
	name: string;
	prefix: string;
	size: number;
	data: string;
	checksumValid: boolean;
}

function decodeTar(bytes: Uint8Array): DecodedEntry[] {
	const decoder = new TextDecoder();
	const entries: DecodedEntry[] = [];
	let offset = 0;
	while (offset + 512 <= bytes.length) {
		const header = bytes.subarray(offset, offset + 512);
		if (header.every((byte) => byte === 0)) break;
		const field = (start: number, end: number) =>
			decoder.decode(header.subarray(start, end)).split('\0')[0];
		const size = parseInt(field(124, 136), 8);
		const checksum = parseInt(field(148, 156).trim(), 8);
		const blanked = header.slice();
		blanked.fill(0x20, 148, 156);
		let sum = 0;
		for (const byte of blanked) sum += byte;
		entries.push({
			name: field(0, 100),
			prefix: field(345, 500),
			size,
			data: decoder.decode(bytes.subarray(offset + 512, offset + 512 + size)),
			checksumValid: checksum === sum,
		});
		offset += 512 + Math.ceil(size / 512) * 512;
	}
	return entries;
}

function fileLike(name: string, relativePath?: string): File {
	return { name, webkitRelativePath: relativePath ?? '' } as unknown as File;
}

const encode = (text: string) => new TextEncoder().encode(text);

describe('buildTar', () => {
	it('round-trips a single small file with valid ustar framing', () => {
		const entries: ArchiveEntry[] = [{ path: 'main.tf', data: encode('# main\n') }];
		const archive = buildTar(entries);
		expect(archive.length % 512).toBe(0);
		const decoded = decodeTar(archive);
		expect(decoded).toHaveLength(1);
		expect(decoded[0].name).toBe('main.tf');
		expect(decoded[0].data).toBe('# main\n');
		expect(decoded[0].size).toBe(7);
		expect(decoded[0].checksumValid).toBe(true);
	});

	it('pads multi-block payloads and keeps every entry intact', () => {
		const big = 'x'.repeat(2000);
		const archive = buildTar([
			{ path: 'libredev.yaml', data: encode('name: demo\n') },
			{ path: 'modules/net/main.tf', data: encode(big) },
		]);
		expect(archive.length % 512).toBe(0);
		const decoded = decodeTar(archive);
		expect(decoded.map((entry) => entry.name)).toEqual(['libredev.yaml', 'modules/net/main.tf']);
		expect(decoded[1].data).toBe(big);
		expect(decoded.every((entry) => entry.checksumValid)).toBe(true);
	});

	it('rejects absolute and escaping paths before encoding', () => {
		expect(() => buildTar([{ path: '/etc/passwd', data: encode('x') }])).toThrow(/unsafe/);
		expect(() => buildTar([{ path: 'a/../../etc/passwd', data: encode('x') }])).toThrow(/unsafe/);
	});

	it('rejects paths that normalize to the same entry', () => {
		expect(() =>
			buildTar([
				{ path: 'main.tf', data: encode('first') },
				{ path: './main.tf', data: encode('second') },
			])
		).toThrow(/duplicate archive path/);
	});

	it('encodes over-long names through the ustar prefix field', () => {
		const path = `a/b/${'deep/'.repeat(24)}main.tf`;
		const archive = buildTar([{ path, data: encode('x') }]);
		const decoded = decodeTar(archive);
		expect(`${decoded[0].prefix}/${decoded[0].name}`).toBe(path);
		expect(decoded[0].checksumValid).toBe(true);
	});
});

describe('normalizeArchiveEntryPath', () => {
	it('collapses separators and dot segments like the server', () => {
		expect(normalizeArchiveEntryPath('modules//net/./main.tf')).toBe('modules/net/main.tf');
		expect(normalizeArchiveEntryPath('modules\\net\\main.tf')).toBe('modules/net/main.tf');
	});

	it('rejects traversal, absolute paths, and drive or scheme prefixes', () => {
		for (const path of ['../main.tf', '/main.tf', 'C:/main.tf', 'https://example.com/main.tf']) {
			expect(() => normalizeArchiveEntryPath(path)).toThrow(/unsafe archive path/);
		}
	});
});

describe('normalizeArchivePaths', () => {
	it('keeps flat picks unchanged', () => {
		expect(normalizeArchivePaths([fileLike('main.tf'), fileLike('libredev.yaml')])).toEqual([
			'main.tf',
			'libredev.yaml',
		]);
	});

	it('strips the shared directory picked via webkitdirectory', () => {
		const files = [
			fileLike('main.tf', 'docker-local/main.tf'),
			fileLike('libredev.yaml', 'docker-local/libredev.yaml'),
			fileLike('main.tf', 'docker-local/modules/net/main.tf'),
		];
		expect(normalizeArchivePaths(files)).toEqual([
			'main.tf',
			'libredev.yaml',
			'modules/net/main.tf',
		]);
	});

	it('keeps names when the picks span different roots', () => {
		const files = [fileLike('main.tf', 'alpha/main.tf'), fileLike('main.tf', 'beta/main.tf')];
		expect(normalizeArchivePaths(files)).toEqual(['alpha/main.tf', 'beta/main.tf']);
	});
});
