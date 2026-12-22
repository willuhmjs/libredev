#!/usr/bin/env node
// Render the canonical favicon SVG to the four required PNG sizes.
// Run from the repository root: node scripts/gen-favicon.mjs
// sharp, rsvg-convert, ImageMagick, and macOS Quick Look are supported.

import { execFileSync } from "node:child_process";
import {
	copyFileSync,
	existsSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const svgPath = join(root, "brand", "favicon.svg");
const outputDirectories = [join(root, "brand"), join(root, "site", "static")];
const targets = [
	{ file: "favicon-16x16.png", size: 16 },
	{ file: "favicon-32x32.png", size: 32 },
	{ file: "apple-touch-icon.png", size: 180 },
	{ file: "favicon-512x512.png", size: 512 },
];

function have(command) {
	try {
		execFileSync(command, ["--version"], { stdio: "ignore" });
		return true;
	} catch {
		return false;
	}
}

function assertSize(png, size, label) {
	const signature = "89504e470d0a1a0a";
	if (png.subarray(0, 8).toString("hex") !== signature) {
		throw new Error(`${label} did not produce a PNG`);
	}
	const width = png.readUInt32BE(16);
	const height = png.readUInt32BE(20);
	if (width !== size || height !== size) {
		throw new Error(`${label} produced ${width}x${height}, expected ${size}x${size}`);
	}
}

async function renderWithSharp(sharp, svg, size) {
	const density = Math.round((size * 72) / 64);
	const png = await sharp(svg, { density }).resize(size, size, { fit: "fill" }).png().toBuffer();
	assertSize(png, size, "sharp");
	return png;
}

function readAndValidatePng(outputPath, size, label) {
	const png = readFileSync(outputPath);
	assertSize(png, size, label);
	return png;
}

function renderWithRsvg(size, outputPath) {
	execFileSync("rsvg-convert", ["-w", String(size), "-h", String(size), "-o", outputPath, svgPath]);
	return readAndValidatePng(outputPath, size, "rsvg-convert");
}

function renderWithImageMagick(command, size, outputPath) {
	execFileSync(command, [
		"-background",
		"none",
		"-density",
		String((size * 72) / 64),
		svgPath,
		"-resize",
		`${size}x${size}!`,
		outputPath,
	]);
	return readAndValidatePng(outputPath, size, command);
}

function renderWithQuickLook(size, outputPath, temporaryDirectory) {
	execFileSync("qlmanage", ["-t", "-s", String(size), "-o", temporaryDirectory, svgPath], {
		stdio: "ignore",
	});
	const thumbnail = join(temporaryDirectory, `${basename(svgPath)}.png`);
	if (!existsSync(thumbnail)) throw new Error("Quick Look did not produce a thumbnail");
	if (have("sips")) {
		execFileSync("sips", ["-z", String(size), String(size), thumbnail, "--out", outputPath], {
			stdio: "ignore",
		});
	} else {
		copyFileSync(thumbnail, outputPath);
	}
	return readAndValidatePng(outputPath, size, "Quick Look");
}

async function main() {
	if (!existsSync(svgPath)) throw new Error(`missing source SVG: ${svgPath}`);
	const svg = readFileSync(svgPath);
	let sharp;
	try {
		sharp = (await import("sharp")).default;
	} catch {
		sharp = undefined;
	}

	const imageMagick = ["magick", "convert"].find((command) => have(command));
	const quickLook = have("qlmanage");
	if (!sharp && !have("rsvg-convert") && !imageMagick && !quickLook) {
		throw new Error(
			"No SVG rasterizer available. Use an existing sharp, rsvg-convert, ImageMagick, or macOS Quick Look installation."
		);
	}

	const temporaryDirectory = mkdtempSync(join(tmpdir(), "libredev-favicon-"));
	try {
		for (const { file, size } of targets) {
			const renderPath = join(temporaryDirectory, file);
			let png;
			if (sharp) {
				png = await renderWithSharp(sharp, svg, size);
			} else if (have("rsvg-convert")) {
				png = renderWithRsvg(size, renderPath);
			} else if (imageMagick) {
				png = renderWithImageMagick(imageMagick, size, renderPath);
			} else {
				png = renderWithQuickLook(size, renderPath, temporaryDirectory);
			}
			for (const directory of outputDirectories) {
				writeFileSync(join(directory, file), png);
			}
			console.log(`wrote brand/${file} and site/static/${file} (${size}x${size})`);
		}
	} finally {
		rmSync(temporaryDirectory, { recursive: true, force: true });
	}
}

await main();
