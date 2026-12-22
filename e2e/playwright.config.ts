import path from "node:path";

import { defineConfig } from "@playwright/test";

// The runner evaluates this file before spawning workers, which inherit these
// values. Deriving them again from a worker's PID would give every worker a
// different server URL and artifact directory.
const runId = (process.env.LIBREDEV_E2E_RUN_ID ??= String(process.pid));
const port = Number(
	(process.env.LIBREDEV_E2E_PORT ??= String(4175 + (process.pid % 1000)))
);
const localBaseURL = `http://127.0.0.1:${port}`;

// Fast, deterministic browser contracts. Every request is mocked in the spec;
// no Docker daemon, compose stack, database, or bootstrap token is involved.
// Each invocation gets an isolated server and artifact directory so concurrent
// local/agent runs cannot fight over a port or clean each other's outputs.
export default defineConfig({
	testDir: "./tests",
	outputDir: path.resolve(__dirname, "test-results", `run-${runId}`),
	fullyParallel: true,
	forbidOnly: Boolean(process.env.CI),
	retries: 0,
	reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : "list",
	timeout: 60_000,
	expect: { timeout: 10_000 },
	use: {
		baseURL: localBaseURL,
		trace: "retain-on-failure",
		screenshot: "only-on-failure",
	},
	webServer: {
		command: `LIBREDEV_BACKEND_URL=http://127.0.0.1:9 pnpm dev --host 127.0.0.1 --port ${port} --strictPort`,
		cwd: path.resolve(__dirname, "../site"),
		url: localBaseURL,
		reuseExistingServer: false,
		timeout: 120_000,
	},
});
