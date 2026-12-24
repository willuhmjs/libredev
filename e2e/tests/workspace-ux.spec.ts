import { expect, test } from "@playwright/test";
import type { Page as BrowserPage } from "@playwright/test";
import type { WorkspaceView } from "../../site/src/lib/api/workspaces";
import {
  fulfillJson,
  mockShell,
  templateFixture,
  uniqueIdentity,
  userFixture,
  versionFixture,
  wirePage,
  workspaceFixture,
} from "../support/wire";

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;

function isoIn(offsetMs: number): string {
  return new Date(Date.now() + offsetMs).toISOString();
}

/**
 * Mock the shell plus the detail route's reads (name-resolved list, builds)
 * and DELETE; `deleteOutcome` decides the DELETE answer. Returns the paths of
 * every DELETE the page actually sent.
 */
async function mockDetail(
  page: BrowserPage,
  user: ReturnType<typeof userFixture>,
  workspace: WorkspaceView,
  deleteOutcome: { status: number; body?: unknown },
): Promise<string[]> {
  const baseURL = test.info().project.use.baseURL;
  if (typeof baseURL !== "string") throw new Error("The site project requires a baseURL");
  // The API client demands the readable double-submit proof on DELETE.
  await page.context().addCookies([
    { name: "libredev_csrf", value: "e2e-csrf-proof", url: baseURL },
  ]);
  await mockShell(page, user);
  const deleted: string[] = [];
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const method = request.method();
    const path = new URL(request.url()).pathname;
    if (method === "GET" && path === "/api/v1/workspaces") {
      await fulfillJson(route, wirePage([workspace]));
      return;
    }
    if (method === "GET" && path === `/api/v1/workspaces/${workspace.id}/builds`) {
      await fulfillJson(route, [workspace.latest_build]);
      return;
    }
    if (method === "DELETE" && path === `/api/v1/workspaces/${workspace.id}`) {
      deleted.push(path);
      if (deleteOutcome.status === 204) await route.fulfill({ status: 204 });
      else await fulfillJson(route, deleteOutcome.body ?? {}, deleteOutcome.status);
      return;
    }
    await route.fallback();
  });
  return deleted;
}

test.describe("workspace delete confirmation", () => {
  test("a wrong name never sends DELETE; the exact name does", async ({ page }) => {
    const identity = uniqueIdentity("e2e-wsdelete");
    const user = userFixture(identity);
    const template = templateFixture(identity, user);
    const version = versionFixture(template);
    const workspace = workspaceFixture(identity, user, template, version);
    const deleted = await mockDetail(page, user, workspace, { status: 204 });

    await page.goto(`/@${identity.username}/${workspace.name}`);
    // Detail timestamps read relatively with the full ISO value on hover.
    // The fixture shares one timestamp across last-used/created/build, so
    // first() targets the Last used row; every match reads the same label.
    await expect(
      page.locator(`time[title="${workspace.last_used_at}"]`).first(),
    ).toHaveText("just now");

    const trigger = page.getByRole("button", { name: "Delete", exact: true });
    await expect(trigger).toBeEnabled();
    await trigger.click();
    const dialog = page.getByRole("dialog");
    await expect(
      dialog.getByRole("heading", { name: `Delete ${workspace.name}?`, exact: true }),
    ).toBeVisible();
    const field = dialog.getByLabel(/Type the workspace name/);
    await expect(field).toBeFocused();
    const confirm = dialog.getByRole("button", {
      name: "Delete workspace",
      exact: true,
    });

    // A near-miss name keeps the destructive button inert and submits nothing.
    await expect(confirm).toBeDisabled();
    await field.fill(`${workspace.name}-typo`);
    await expect(confirm).toBeDisabled();
    await field.press("Enter");
    await expect(dialog).toBeVisible();
    expect(deleted).toEqual([]);

    // Cancel closes the dialog and returns focus to the trigger, still
    // without touching the API.
    await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
    expect(deleted).toEqual([]);

    // The exact workspace name unlocks the mutation and lands on the list.
    await trigger.click();
    await field.fill(workspace.name);
    await expect(confirm).toBeEnabled();
    await Promise.all([
      page.waitForResponse(
        (response) =>
          response.request().method() === "DELETE" &&
          new URL(response.url()).pathname === `/api/v1/workspaces/${workspace.id}`,
      ),
      confirm.click(),
    ]);
    await expect(page).toHaveURL(/\/workspaces$/);
    expect(deleted).toEqual([`/api/v1/workspaces/${workspace.id}`]);
  });

  test("a refused delete keeps the dialog open with the server's error", async ({
    page,
  }) => {
    const identity = uniqueIdentity("e2e-wsdelerr");
    const user = userFixture(identity);
    const template = templateFixture(identity, user);
    const version = versionFixture(template);
    const workspace = workspaceFixture(identity, user, template, version);
    const deleted = await mockDetail(page, user, workspace, {
      status: 409,
      body: { message: "A workspace build is already active.", code: "CONFLICT" },
    });

    await page.goto(`/@${identity.username}/${workspace.name}`);
    await page.getByRole("button", { name: "Delete", exact: true }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel(/Type the workspace name/).fill(workspace.name);
    await dialog.getByRole("button", { name: "Delete workspace", exact: true }).click();
    await expect(dialog.getByRole("alert")).toContainText(
      "A workspace build is already active.",
    );
    await expect(dialog).toBeVisible();
    await expect(page).toHaveURL(
      new RegExp(`/@${identity.username}/${workspace.name}$`),
    );
    expect(deleted).toHaveLength(1);
    // The retry path stays open: pending cleared, confirm armed again.
    await expect(
      dialog.getByRole("button", { name: "Delete workspace", exact: true }),
    ).toBeEnabled();
  });
});

test.describe("workspace list search and status filtering", () => {
  test("search, status, and the prebuild toggle compose over the fetched page", async ({
    page,
  }) => {
    const identity = uniqueIdentity("e2e-wsfilter");
    const user = userFixture(identity);
    const template = templateFixture(identity, user);
    const version = versionFixture(template);
    const alphaIso = isoIn(-3 * HOUR);
    const betaIso = isoIn(-2 * DAY);
    const workspaceFor = (name: string) =>
      workspaceFixture({ ...identity, workspace: name }, user, template, version);
    const alphaBase = workspaceFor("alpha");
    const alpha: WorkspaceView = {
      ...alphaBase,
      template_name: "docker",
      status: "running",
      latest_build: {
        ...alphaBase.latest_build!,
        updated_at: alphaIso,
      },
    };
    const betaBase = workspaceFor("beta");
    const beta: WorkspaceView = {
      ...betaBase,
      template_name: "kubernetes",
      status: "pending",
      latest_build: undefined,
      updated_at: betaIso,
    };
    const gammaBase = workspaceFor("gamma");
    const gamma: WorkspaceView = {
      ...gammaBase,
      template_name: "docker-base",
      is_prebuild: true,
      status: "running",
    };
    await mockShell(page, user);
    await page.route("**/api/v1/**", async (route) => {
      const request = route.request();
      const method = request.method();
      const path = new URL(request.url()).pathname;
      if (method === "GET" && path === "/api/v1/workspaces") {
        await fulfillJson(route, wirePage([alpha, beta, gamma]));
        return;
      }
      await route.fallback();
    });

    await page.goto("/workspaces");
    for (const name of ["alpha", "beta", "gamma"]) {
      await expect(page.getByRole("link", { name, exact: true })).toBeVisible();
    }
    // Updated column: relative label with the full ISO on hover, per-row
    // fallback to ws.updated_at when there is no latest build.
    await expect(page.locator(`time[title="${alphaIso}"]`)).toHaveText("3 hours ago");
    await expect(page.locator(`time[title="${betaIso}"]`)).toHaveText("2 days ago");

    const search = page.getByLabel("Search workspaces");
    const status = page.getByLabel("Status", { exact: true });
    const hidePrebuilt = page.getByLabel("Hide prebuilt pool members");

    // Search matches names.
    await search.fill("beta");
    await expect(page.getByRole("link", { name: "beta", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "alpha", exact: true })).toHaveCount(0);
    await expect(page.getByText("Showing 1 of 3")).toBeVisible();

    // …and composes with the status select: beta is pending, not running.
    await status.selectOption("running");
    await expect(page.getByText("No matching workspaces")).toBeVisible();
    await expect(page.getByText("Showing 0 of 3")).toBeVisible();
    // The controls stay on screen so the filter can be widened again.
    await expect(search).toBeVisible();
    await expect(status).toBeVisible();

    // Clearing restores the full list and hides the filter chrome.
    await page.getByRole("button", { name: "Clear filters", exact: true }).click();
    await expect(page.getByRole("link", { name: "gamma", exact: true })).toBeVisible();
    await expect(page.getByText(/^Showing /)).toHaveCount(0);

    // The prebuild toggle composes with search: "docker" matches alpha's and
    // gamma's templates, and hiding pool members leaves only alpha.
    await hidePrebuilt.check();
    await expect(page.getByRole("link", { name: "gamma", exact: true })).toHaveCount(0);
    await search.fill("docker");
    await expect(page.getByRole("link", { name: "alpha", exact: true })).toBeVisible();
    await expect(page.getByText("Showing 1 of 3")).toBeVisible();
  });
});
