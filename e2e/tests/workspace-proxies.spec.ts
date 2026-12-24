import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { fulfillJson, mockShell, uniqueIdentity, userFixture } from "../support/wire";

/**
 * Self-hosted workspace-proxy administration: the inventory renders the
 * composed region facts, creation surfaces the one-time `ldv_px_` token with
 * its copy-once warning, and delete is framed (and confirmed) as
 * revocation. The registration plane never appears in browser traffic.
 */

interface ProxyRow {
	id: string;
	name: string;
	display_name: string;
	icon: string;
	region_id: number;
	wildcard_hostname: string;
	endpoint_host: string;
	wss_path: string;
	stun_port: number;
	heartbeat_ttl_seconds: number;
	version: string;
	status: "offline" | "connected" | "unhealthy" | "deregistered";
	registered_at: string | null;
	last_heartbeat_at: string | null;
	deregistered_at: string | null;
	created_at: string;
}

function proxyFixture(overrides: Partial<ProxyRow> = {}): ProxyRow {
	return {
		id: crypto.randomUUID(),
		name: "eu-west",
		display_name: "Frankfurt",
		icon: "",
		region_id: 2,
		wildcard_hostname: "*.apps.example.com",
		endpoint_host: "relay.example.com",
		wss_path: "/api/v1/relay/ws",
		stun_port: 0,
		heartbeat_ttl_seconds: 120,
		version: "v0.1.0",
		status: "connected",
		registered_at: new Date().toISOString(),
		last_heartbeat_at: new Date().toISOString(),
		deregistered_at: null,
		created_at: new Date().toISOString(),
		...overrides,
	};
}

function onPath(path: string): (url: URL) => boolean {
	return (url) => url.pathname === path;
}

async function shell(page: Page): Promise<void> {
	const identity = uniqueIdentity("e2e-workspace-proxies");
	const user = userFixture(identity);
	const baseURL = test.info().project.use.baseURL;
	if (typeof baseURL !== "string") throw new Error("The site project requires a baseURL");
	await page
		.context()
		.addCookies([{ name: "libredev_csrf", value: "e2e-csrf-proof", url: baseURL }]);
	await mockShell(page, user);
}

test.describe("workspace proxy administration with mocked transport", () => {
	test("the inventory renders regions with honest status copy", async ({ page }) => {
		await shell(page);
		await page.route(onPath("/api/v1/workspaceproxies"), async (route) => {
			await fulfillJson(route, {
				proxies: [
					proxyFixture(),
					proxyFixture({
						name: "us-east",
						display_name: "",
						region_id: 3,
						endpoint_host: "",
						status: "unhealthy",
					}),
				],
			});
		});

		await page.goto("/workspaceproxies");
		await expect(
			page.getByRole("heading", { name: "Workspace proxies", exact: true }),
		).toBeVisible();
		await expect(page.getByRole("cell", { name: "Frankfurt" })).toBeVisible();
		await expect(page.getByRole("cell", { name: "Connected" })).toBeVisible();
		// Name fallback for a bare proxy, and the lapsed-TTL truth.
		await expect(page.getByRole("cell", { name: "us-east" }).first()).toBeVisible();
		await expect(page.getByText("Unhealthy (heartbeats lapsed)")).toBeVisible();
	});

	test("empty and unavailable inventories are never confused", async ({ page }) => {
		await shell(page);
		await page.route(onPath("/api/v1/workspaceproxies"), async (route) => {
			await fulfillJson(route, { proxies: [] });
		});
		await page.goto("/workspaceproxies");
		await expect(page.getByText("No workspace proxies")).toBeVisible();

		await page.route(onPath("/api/v1/workspaceproxies"), async (route) => {
			await fulfillJson(route, { message: "not found", code: "NOT_FOUND" }, 404);
		});
		await page.reload();
		await expect(page.getByText("Workspace proxies unavailable")).toBeVisible();
		await expect(page.getByText("No workspace proxies")).toHaveCount(0);
	});

	test("creating a proxy posts the body and surfaces the token exactly once", async ({
		page,
	}) => {
		await shell(page);
		const created = proxyFixture({ name: "ap-south" });
		await page.route(onPath("/api/v1/workspaceproxies"), async (route) => {
			const request = route.request();
			if (request.method() === "POST") {
				expect(request.postDataJSON()).toEqual({
					name: "ap-south",
					display_name: "Mumbai",
				});
				expect(request.headers()["x-csrf-token"]).toBe("e2e-csrf-proof");
				await fulfillJson(route, { proxy: created, token: "ldv_px_aaaaaaaaaaaa_bb" });
				return;
			}
			await fulfillJson(route, { proxies: [created] });
		});

		await page.goto("/workspaceproxies");
		await page.getByPlaceholder("eu-west").fill("ap-south");
		await page.getByPlaceholder("Frankfurt").fill("Mumbai");
		await page.getByRole("button", { name: "Create proxy" }).click();

		await expect(page.getByText('Proxy "ap-south" created')).toBeVisible();
		await expect(page.getByText("shown once")).toBeVisible();
		await expect(
			page.getByText("libredev edge run", { exact: false }).first(),
		).toBeVisible();
		// The panel's only readonly field carries the token (Svelte sets the
		// value property, so the selector cannot match on the attribute).
		const tokenField = page.locator("input[readonly]");
		await expect(tokenField).toHaveValue("ldv_px_aaaaaaaaaaaa_bb");

		// Dismissing the panel removes the token from the page entirely.
		await page.getByRole("button", { name: "Done" }).click();
		await expect(tokenField).toHaveCount(0);
	});

	test("delete confirms and revokes", async ({ page }) => {
		await shell(page);
		const proxy = proxyFixture();
		let deleted = false;
		await page.route(onPath("/api/v1/workspaceproxies"), async (route) => {
			await fulfillJson(route, { proxies: deleted ? [] : [proxy] });
		});
		await page.route(onPath(`/api/v1/workspaceproxies/${proxy.id}`), async (route) => {
			expect(route.request().method()).toBe("DELETE");
			deleted = true;
			await fulfillJson(route, proxy);
		});

		page.once("dialog", (dialog) => void dialog.accept());
		await page.goto("/workspaceproxies");
		await page.getByRole("button", { name: "Delete" }).click();
		await expect(page.getByText("No workspace proxies")).toBeVisible();
	});
});
