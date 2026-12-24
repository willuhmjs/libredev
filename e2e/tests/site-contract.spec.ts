import { expect, test } from "@playwright/test";
import type {
	BootstrapRequest,
	CreateWorkspaceRequest,
} from "../../site/src/lib/api/types.gen";
import {
	bootstrapFixture,
	createWorkspaceResponseFixture,
	fulfillJson,
	mockShell,
	templateFixture,
	uniqueIdentity,
	userFixture,
	versionFixture,
	wirePage,
	workspaceFixture,
} from "../support/wire";

test.describe("site wire contracts with mocked transport", () => {
	test("first-account form posts BootstrapRequest and opens /templates", async ({ page }) => {
		const identity = uniqueIdentity("e2e-bootstrap");
		const user = userFixture(identity);
		const setup = "site-contract-setup-token";
		const credentials: BootstrapRequest = {
			email: identity.email,
			username: identity.username,
			password: identity.password,
			setup_token: setup,
		};
		let received: BootstrapRequest | undefined;

		await mockShell(page, user);
		await page.route("**/api/v1/**", async (route) => {
			const request = route.request();
			const url = new URL(request.url());
			if (request.method() === "POST" && url.pathname === "/api/v1/bootstrap") {
				received = request.postDataJSON() as BootstrapRequest;
				await fulfillJson(route, bootstrapFixture(identity, user), 201);
				return;
			}
			if (request.method() === "GET" && url.pathname === "/api/v1/templates") {
				await fulfillJson(route, { items: [], total: 0 });
				return;
			}
			await route.fallback();
		});

		await page.goto("/create-user");
		// C11: the form always sends setup_token (decision C11; the mocked
		// transport accepts any value, the exact-body assertion pins the DTO).
		// Substring label match: the input's label carries helper text.
		await page.getByLabel("Setup token").fill(setup);
		await page.getByLabel("Email", { exact: true }).fill(identity.email);
		await page.getByLabel("Username", { exact: true }).fill(identity.username);
		await page.getByLabel("Password", { exact: true }).fill(identity.password);
		await page.getByLabel("Confirm password", { exact: true }).fill(identity.password);

		const responsePromise = page.waitForResponse(
			(response) =>
				response.request().method() === "POST" &&
				new URL(response.url()).pathname === "/api/v1/bootstrap"
		);
		await page.getByRole("button", { name: "Create admin account", exact: true }).click();
		const response = await responsePromise;

		expect(response.status()).toBe(201);
		expect(received).toEqual(credentials);
		await expect(page).toHaveURL(/\/templates$/);
		await expect(page.getByRole("heading", { name: "Templates", exact: true })).toBeVisible();
	});

	test("workspace form posts CreateWorkspaceRequest and opens the canonical detail route", async ({
		page,
	}) => {
		const identity = uniqueIdentity("e2e-workspace");
		const user = userFixture(identity);
		const template = templateFixture(identity, user);
		const version = versionFixture(template);
		const workspace = workspaceFixture(identity, user, template, version);
		const baseURL = test.info().project.use.baseURL;
		if (typeof baseURL !== "string") throw new Error("The site project requires a baseURL");
		let received: CreateWorkspaceRequest | undefined;
		let csrfHeader: string | undefined;
		let templateLookup: URL | undefined;

		await page.context().addCookies([
			{ name: "libredev_csrf", value: "e2e-csrf-proof", url: baseURL },
		]);
		await mockShell(page, user);
		await page.route("**/api/v1/**", async (route) => {
			const request = route.request();
			const method = request.method();
			const url = new URL(request.url());
			const path = url.pathname;

			if (method === "GET" && path === "/api/v1/templates") {
				templateLookup = url;
				await fulfillJson(route, { items: [template], total: 1 });
				return;
			}
			if (method === "GET" && path === `/api/v1/templates/${template.id}/versions`) {
				await fulfillJson(route, { items: [version], total: 1 });
				return;
			}
			if (method === "GET" && path === `/api/v1/templates/${template.id}/presets`) {
				await fulfillJson(route, []);
				return;
			}
			if (method === "POST" && path === "/api/v1/authorization/check") {
				const check = request.postDataJSON() as {
					action: string;
					resource_type: string;
					resource_id?: string;
				};
				// The app shell gates its OAuth2 entry with a site-scoped
				// { action: "update", resource_type: "deployment" } check; allow
				// unrelated checks. The version-pin gate must be the exact
				// template-scoped update check and stays denied here.
				if (check.action === "update" && check.resource_type === "template") {
					expect(check).toEqual({
						action: "update",
						resource_type: "template",
						resource_id: template.id,
					});
					await fulfillJson(route, { allow: false, reason: "not_permitted" });
				} else {
					await fulfillJson(route, { allow: true, reason: "granted" });
				}
				return;
			}
			if (method === "POST" && path === "/api/v1/workspaces") {
				received = request.postDataJSON() as CreateWorkspaceRequest;
				csrfHeader = request.headers()["x-csrf-token"];
				await fulfillJson(route, createWorkspaceResponseFixture(workspace), 201);
				return;
			}
			if (method === "GET" && path === "/api/v1/workspaces") {
				// G1 pinned list contract: the workspace list route answers
				// the Page envelope, never a bare array.
				await fulfillJson(route, wirePage([workspace]));
				return;
			}
			if (method === "GET" && path === `/api/v1/workspaces/${workspace.id}/builds`) {
				await fulfillJson(route, [workspace.latest_build]);
				return;
			}
			await route.fallback();
		});

		const accessResponsePromise = page.waitForResponse((response) => {
			const request = response.request();
			if (
				request.method() !== "POST" ||
				new URL(response.url()).pathname !== "/api/v1/authorization/check"
			) {
				return false;
			}
			const body = request.postDataJSON() as { action?: string; resource_type?: string };
			return body.action === "update" && body.resource_type === "template";
		});
		await page.goto(`/templates/${encodeURIComponent(identity.template)}/new-workspace`);
		expect((await accessResponsePromise).status()).toBe(200);
		const nameInput = page.getByLabel("Workspace name");
		await expect(nameInput).toBeVisible();
		await expect(page.getByTestId("active-template-version")).toHaveText(version.name);
		await expect(page.locator('select[name="version"]')).toHaveCount(0);
		// Spec 02 has no name filter on the list route; the site fetches the
		// list and filters client-side, so the contract is "the list was
		// consulted" (see templateByNameQueryOptions).
		expect(templateLookup?.pathname).toBe("/api/v1/templates");
		await nameInput.fill(identity.workspace);

		const responsePromise = page.waitForResponse(
			(response) =>
				response.request().method() === "POST" &&
				new URL(response.url()).pathname === "/api/v1/workspaces"
		);
		await page.getByRole("button", { name: "Create workspace", exact: true }).click();
		const response = await responsePromise;

		expect(response.status()).toBe(201);
		expect(received).toEqual({
			name: identity.workspace,
			template_id: template.id,
			template_version_id: version.id,
			parameters: [],
		});
		expect(csrfHeader).toBe("e2e-csrf-proof");
		await expect(page).toHaveURL(
			new URL(`/@${identity.username}/${identity.workspace}`, baseURL).href
		);
		await expect(
			page.getByRole("link", { name: "Build #1", exact: true })
		).toHaveAttribute(
			"href",
			`/@${identity.username}/${identity.workspace}/builds/1`
		);
	});

	test("publishing uploads a tar archive, imports it, and activates the version", async ({
		page,
	}) => {
		const identity = uniqueIdentity("e2e-publish");
		const user = userFixture(identity);
		const template = templateFixture(identity, user);
		const version = versionFixture(template);
		const baseURL = test.info().project.use.baseURL;
		if (typeof baseURL !== "string") throw new Error("The site project requires a baseURL");

		const sequence: string[] = [];
		let upload: { contentType: string; body: Buffer } | undefined;
		let createdTemplate: Record<string, unknown> | undefined;
		let createdVersion: Record<string, unknown> | undefined;
		let activatedVersionId: string | undefined;
		let versionPolls = 0;

		await page.context().addCookies([
			{ name: "libredev_csrf", value: "e2e-csrf-proof", url: baseURL },
		]);
		await mockShell(page, user);
		await page.route("**/api/v1/**", async (route) => {
			const request = route.request();
			const method = request.method();
			const path = new URL(request.url()).pathname;
			sequence.push(`${method} ${path}`);

			if (method === "POST" && path === "/api/v1/files") {
				upload = {
					contentType: request.headers()["content-type"] ?? "",
					body: request.postDataBuffer() ?? Buffer.alloc(0),
				};
				await fulfillJson(route, { id: template.active_version_id, hash: "sha256:mock" }, 201);
				return;
			}
			if (method === "POST" && path === "/api/v1/templates") {
				createdTemplate = request.postDataJSON() as Record<string, unknown>;
				await fulfillJson(route, { ...template, active_version_id: null }, 201);
				return;
			}
			if (method === "POST" && path === `/api/v1/templates/${template.id}/versions`) {
				createdVersion = request.postDataJSON() as Record<string, unknown>;
				await fulfillJson(route, { ...version, job_status: "running" }, 201);
				return;
			}
			if (method === "GET" && path === `/api/v1/versions/${version.id}`) {
				// The canonical flat version read (site `getTemplateVersion`
				// rides `GET /api/v1/versions/{versionId}`, spec 02 route map).
				versionPolls += 1;
				// First poll still importing; the next one succeeds, so the page
				// must poll at least twice before activating.
				await fulfillJson(
					route,
					{ ...version, job_status: versionPolls >= 2 ? "succeeded" : "running" },
					200
				);
				return;
			}
			if (method === "PUT" && path === `/api/v1/templates/${template.id}/versions/active`) {
				activatedVersionId = (request.postDataJSON() as { version_id: string }).version_id;
				await fulfillJson(route, { ...template, active_version_id: version.id }, 200);
				return;
			}
			if (method === "GET" && path === "/api/v1/templates") {
				await fulfillJson(route, {
					items: [{ ...template, active_version_id: version.id }],
					total: 1,
				});
				return;
			}
			if (method === "GET" && path === `/api/v1/templates/${template.id}/versions`) {
				await fulfillJson(route, { items: [version], total: 1 });
				return;
			}
			await route.fallback();
		});

		await page.goto("/templates/new");
		await page.getByLabel("Template name").fill(identity.template);
		await page.getByLabel("Template files").setInputFiles([
			{ name: "main.tf", mimeType: "text/plain", buffer: Buffer.from("# main\n") },
			{ name: "libredev.yaml", mimeType: "text/yaml", buffer: Buffer.from("name: x\n") },
		]);
		await expect(page.getByRole("button", { name: "Publish template", exact: true })).toBeEnabled();
		await page.getByRole("button", { name: "Publish template", exact: true }).click();

		await expect(page).toHaveURL(new RegExp(`/templates/${identity.template}$`), {
			timeout: 30_000,
		});

		expect(upload?.contentType.startsWith("multipart/form-data")).toBe(true);
		// The uploaded archive is a ustar tar: entry names appear verbatim in
		// the header blocks, and the manifest rides along.
		expect(upload?.body.toString("latin1")).toContain("main.tf");
		expect(upload?.body.toString("latin1")).toContain("libredev.yaml");
		expect(createdTemplate).toMatchObject({ name: identity.template });
		expect(createdVersion).toMatchObject({
			file_id: template.active_version_id,
			message: "Published from the web UI",
		});
		expect(activatedVersionId).toBe(version.id);
		expect(versionPolls).toBeGreaterThanOrEqual(2);
		// The contract order is upload -> create -> import -> activate.
		expect(sequence.indexOf("POST /api/v1/files")).toBeGreaterThanOrEqual(0);
		expect(sequence.indexOf("POST /api/v1/files")).toBeLessThan(
			sequence.indexOf("POST /api/v1/templates")
		);
		expect(sequence.indexOf("POST /api/v1/templates")).toBeLessThan(
			sequence.indexOf(`POST /api/v1/templates/${template.id}/versions`)
		);
		expect(sequence.indexOf(`PUT /api/v1/templates/${template.id}/versions/active`)).toBeGreaterThan(
			sequence.indexOf(`POST /api/v1/templates/${template.id}/versions`)
		);
	});
});
