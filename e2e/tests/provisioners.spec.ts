import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import type { Job, Provisioner } from "../../site/src/lib/api/types.gen";
import {
	fulfillJson,
	mockShell,
	uniqueIdentity,
	userFixture,
	wirePage,
} from "../support/wire";

const NIL_ID = "00000000-0000-0000-0000-000000000000";

function provisionerFixture(overrides: Partial<Provisioner> = {}): Provisioner {
	return {
		id: crypto.randomUUID(),
		organization_id: crypto.randomUUID(),
		name: "tf-idle",
		key_id: NIL_ID,
		version: "v1.0.0",
		api_version: "1.0",
		kinds: ["terraform"],
		tags: {},
		status: "idle",
		last_seen_at: new Date().toISOString(),
		current_job: null,
		previous_job: null,
		created_at: new Date().toISOString(),
		...overrides,
	};
}

function jobFixture(overrides: Partial<Job> = {}): Job {
	return {
		id: crypto.randomUUID(),
		organization_id: crypto.randomUUID(),
		initiator_id: crypto.randomUUID(),
		kind: "workspace_build",
		status: "pending",
		error: null,
		error_code: null,
		created_at: new Date().toISOString(),
		started_at: null,
		completed_at: null,
		canceled_at: null,
		file_id: NIL_ID,
		tags: {},
		queue_position: 0,
		queue_size: 1,
		input: { template_version_id: null, workspace_build_id: null, error: null },
		available_worker_ids: [],
		logs_overflowed: false,
		...overrides,
	};
}

/** Route matcher on the pathname alone: the site sends list filters as query. */
function onPath(path: string): (url: URL) => boolean {
	return (url) => url.pathname === path;
}

async function shell(page: Page): Promise<void> {
	const identity = uniqueIdentity("e2e-provisioners");
	const user = userFixture(identity);
	const baseURL = test.info().project.use.baseURL;
	if (typeof baseURL !== "string") throw new Error("The site project requires a baseURL");
	await page
		.context()
		.addCookies([{ name: "libredev_csrf", value: "e2e-csrf-proof", url: baseURL }]);
	await mockShell(page, user);
}

test.describe("provisioner administration pages with mocked transport", () => {
	test("daemon inventory renders the real fleet", async ({ page }) => {
		await shell(page);
		const daemons = [
			provisionerFixture({ name: "tf-idle" }),
			provisionerFixture({ name: "tf-busy", status: "busy", tags: { region: "eu" } }),
		];
		await page.route(onPath("/api/v1/provisioners"), async (route) => {
			await fulfillJson(route, daemons);
		});

		await page.goto("/provisioners");
		await expect(page.getByRole("heading", { name: "Provisioners", exact: true })).toBeVisible();
		await expect(page.getByRole("cell", { name: "tf-idle" })).toBeVisible();
		await expect(page.getByRole("cell", { name: "tf-busy" })).toBeVisible();
		await expect(page.getByRole("cell", { name: "region=eu" })).toBeVisible();
		// A successful list never collapses into the quiet states: with rows
		// present, neither the empty nor the unavailable copy may appear.
		await expect(page.getByText("No provisioner daemons connected")).toHaveCount(0);
		await expect(page.getByText("Provisioner inventory not available")).toHaveCount(0);
	});

	test("offline rows explain their retention fate honestly", async ({ page }) => {
		await shell(page);
		const daysAgo = (days: number): string =>
			new Date(Date.now() - days * 86_400_000).toISOString();
		const daemons = [
			provisionerFixture({ name: "tf-recent", status: "offline", last_seen_at: daysAgo(1) }),
			provisionerFixture({ name: "tf-ancient", status: "offline", last_seen_at: daysAgo(30) }),
			provisionerFixture({
				name: "tf-never",
				status: "offline",
				last_seen_at: null,
				created_at: daysAgo(1),
			}),
		];
		await page.route(onPath("/api/v1/provisioners"), async (route) => {
			await fulfillJson(route, daemons);
		});

		await page.goto("/provisioners");
		// Recent offline: kept, with the rule explained; ancient offline:
		// past the seven-day window and warned as reclaimable.
		await expect(page.getByText("reclaimed after 7 days without contact")).toBeVisible();
		await expect(page.getByText("reclaimed shortly unless it reconnects")).toBeVisible();
		// A never-connected row ages on its registration time, not on a
		// fabricated last contact, and its Last seen cell stays honest.
		await expect(page.getByText("never connected; its row is reclaimed", { exact: false })).toBeVisible();
		await expect(
			page.locator(`tr[data-daemon-id="${daemons[2].id}"]`).getByText("never", { exact: true })
		).toBeVisible();
	});

	test("an empty inventory is presented as zero daemons, not an error", async ({ page }) => {
		await shell(page);
		await page.route(onPath("/api/v1/provisioners"), async (route) => {
			await fulfillJson(route, []);
		});

		await page.goto("/provisioners");
		await expect(page.getByText("No provisioner daemons connected")).toBeVisible();
	});

	test("an unmounted inventory API is never presented as zero daemons", async ({ page }) => {
		await shell(page);
		await page.route(onPath("/api/v1/provisioners"), async (route) => {
			await fulfillJson(route, { message: "not found", code: "NOT_FOUND" }, 404);
		});

		await page.goto("/provisioners");
		await expect(page.getByText("Provisioner inventory not available")).toBeVisible();
		await expect(page.getByText("No provisioner daemons connected")).toHaveCount(0);
	});

	test("the jobs page filters server-side and pages through next_cursor", async ({ page }) => {
		await shell(page);
		const pending = jobFixture({ status: "pending", queue_position: 0, queue_size: 2 });
		const older = jobFixture({ kind: "template_version_import", status: "failed" });
		const listRequests: URL[] = [];
		await page.route(onPath("/api/v1/provisioner-jobs"), async (route) => {
			const url = new URL(route.request().url());
			listRequests.push(url);
			if (url.searchParams.get("after")) {
				await fulfillJson(route, wirePage([older]));
				return;
			}
			await fulfillJson(route, { items: [pending], next_cursor: "100" });
		});

		await page.goto("/provisioners/jobs");
		await expect(page.getByRole("link", { name: "workspace_build" })).toBeVisible();
		await expect(page.getByRole("cell", { name: "1 of 2" })).toBeVisible();
		expect(listRequests[0]?.searchParams.has("status")).toBe(false);

		// Changing the status filter refetches with the server-side filter.
		const filterRequest = page.waitForRequest(
			(request) =>
				request.method() === "GET" &&
				new URL(request.url()).pathname === "/api/v1/provisioner-jobs" &&
				new URL(request.url()).searchParams.get("status") === "pending"
		);
		await page.locator('select[name="status"]').selectOption("pending");
		await filterRequest;

		// The next_cursor surfaces a Load more affordance; following it sends
		// the opaque cursor and appends the older page.
		const olderRequest = page.waitForRequest(
			(request) => new URL(request.url()).searchParams.get("after") === "100"
		);
		await page.getByRole("button", { name: "Load more" }).click();
		await olderRequest;
		await expect(page.getByRole("link", { name: "template_version_import" })).toBeVisible();
		await expect(page.getByRole("button", { name: "Load more" })).toHaveCount(0);
	});

	test("a filter with no matches shows the empty copy, never an error", async ({ page }) => {
		await shell(page);
		await page.route(onPath("/api/v1/provisioner-jobs"), async (route) => {
			await fulfillJson(route, wirePage([]));
		});

		await page.goto("/provisioners/jobs");
		await expect(page.getByText("No jobs match")).toBeVisible();
	});

	test("cancel needs a second confirm click and lands cooperatively", async ({ page }) => {
		await shell(page);
		const running = jobFixture({
			status: "running",
			started_at: new Date().toISOString(),
			available_worker_ids: [crypto.randomUUID()],
		});
		const done = jobFixture({ kind: "template_version_dry_run", status: "succeeded" });
		let cancelPosts = 0;
		await page.route(onPath("/api/v1/provisioner-jobs"), async (route) => {
			// The invalidation refetch after the cancel must show the same
			// cooperative state the cancel response carried.
			const shown =
				cancelPosts > 0 ? [{ ...running, status: "canceling" as const }, done] : [running, done];
			await fulfillJson(route, wirePage(shown));
		});
		await page.route(onPath(`/api/v1/provisioner-jobs/${running.id}/cancel`), async (route) => {
			cancelPosts += 1;
			// The server's cooperative answer for a claimed job: canceling,
			// with the terminal transition still owned by the daemon.
			await fulfillJson(route, {
				...running,
				status: "canceling",
				canceled_at: new Date().toISOString(),
			});
		});

		await page.goto("/provisioners/jobs");
		const row = page.getByRole("row").filter({ has: page.getByText("workspace_build") });
		const terminalRow = page
			.getByRole("row")
			.filter({ has: page.getByText("template_version_dry_run") });
		await expect(row.getByRole("button", { name: "Cancel", exact: true })).toBeVisible();
		// Terminal jobs offer nothing actionable.
		await expect(terminalRow.getByRole("button")).toHaveCount(0);

		// First click arms the row; nothing is sent yet.
		await row.getByRole("button", { name: "Cancel", exact: true }).click();
		await expect(row.getByText("Cancel this job?")).toBeVisible();
		expect(cancelPosts).toBe(0);

		// The confirm click posts the cancel exactly once, carrying the
		// double-submit proof, and the row follows the cooperative state
		// through the invalidation refetch.
		const cancelResponse = page.waitForResponse(
			(response) =>
				response.request().method() === "POST" &&
				response.url().endsWith(`/provisioner-jobs/${running.id}/cancel`)
		);
		await row.getByRole("button", { name: "Confirm cancel" }).click();
		const response = await cancelResponse;
		expect(response.status()).toBe(200);
		expect(response.request().headers()["x-csrf-token"]).toBe("e2e-csrf-proof");
		expect(cancelPosts).toBe(1);
		await expect(row.getByRole("cell", { name: "canceling", exact: true })).toBeVisible({
			timeout: 15_000,
		});
	});

	test("a cancel conflict is surfaced honestly on the row", async ({ page }) => {
		await shell(page);
		const running = jobFixture({ status: "running", started_at: new Date().toISOString() });
		await page.route(onPath("/api/v1/provisioner-jobs"), async (route) => {
			await fulfillJson(route, wirePage([running]));
		});
		await page.route(onPath(`/api/v1/provisioner-jobs/${running.id}/cancel`), async (route) => {
			await fulfillJson(
				route,
				{ message: "Job has already been marked as canceled.", code: "CONFLICT" },
				409
			);
		});

		await page.goto("/provisioners/jobs");
		const row = page.getByRole("row").filter({ has: page.getByText("workspace_build") });
		await row.getByRole("button", { name: "Cancel", exact: true }).click();
		await row.getByRole("button", { name: "Confirm cancel" }).click();
		await expect(
			page.getByRole("alert").filter({ hasText: "Job has already been marked" })
		).toBeVisible();
	});

	test("the detail page shows job facts and refuses to cancel terminal jobs", async ({ page }) => {
		await shell(page);
		const succeeded = jobFixture({
			kind: "workspace_build",
			status: "succeeded",
			started_at: new Date().toISOString(),
			completed_at: new Date().toISOString(),
		});
		let cancelPosts = 0;
		await page.route(onPath(`/api/v1/provisioner-jobs/${succeeded.id}`), async (route) => {
			await fulfillJson(route, succeeded);
		});
		await page.route(onPath(`/api/v1/provisioner-jobs/${succeeded.id}/cancel`), async (route) => {
			cancelPosts += 1;
			await fulfillJson(route, { message: "Job has already completed.", code: "CONFLICT" }, 409);
		});

		await page.goto(`/provisioners/jobs/${succeeded.id}`);
		await expect(page.getByText(succeeded.id).first()).toBeVisible();
		await expect(page.getByText("This job is succeeded; nothing to cancel.")).toBeVisible();
		await expect(page.getByRole("button", { name: "Cancel job" })).toHaveCount(0);
		expect(cancelPosts).toBe(0);
	});

	test("an unknown job id answers the not-found copy, never a stack of dashes", async ({
		page,
	}) => {
		await shell(page);
		const missingId = crypto.randomUUID();
		await page.route(onPath(`/api/v1/provisioner-jobs/${missingId}`), async (route) => {
			await fulfillJson(route, { message: "not found", code: "NOT_FOUND" }, 404);
		});

		await page.goto(`/provisioners/jobs/${missingId}`);
		await expect(page.getByText("Job not found")).toBeVisible();
	});
});
