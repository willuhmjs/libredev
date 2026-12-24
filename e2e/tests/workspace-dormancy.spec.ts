import { randomUUID } from "node:crypto";
import { expect, test } from "@playwright/test";
import type { BuildView } from "../../site/src/lib/api/builds";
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

function markDormant(
  current: WorkspaceView,
  user: ReturnType<typeof userFixture>,
): WorkspaceView {
  const now = new Date().toISOString();
  const previous = current.latest_build;
  const base: WorkspaceView = {
    ...current,
    dormant_at: now,
    deleting_at: new Date(Date.now() + 60_000).toISOString(),
    can_update: true,
  };
  if (!previous) return { ...base, status: "pending", latest_build: undefined };
  if (previous.transition !== "start" || previous.job.status !== "succeeded") {
    return base;
  }

  // A started workspace queues a fresh stop build with the dormancy reason.
  const stopBuild: BuildView = {
    ...previous,
    id: randomUUID(),
    build_number: previous.build_number + 1,
    transition: "stop",
    reason: "dormancy",
    initiator_id: user.id,
    job: {
      ...previous.job,
      id: randomUUID(),
      status: "pending",
      error: undefined,
      error_code: undefined,
      created_at: now,
      started_at: null,
      completed_at: null,
      canceled_at: null,
    },
    status: "pending",
    created_at: now,
    updated_at: now,
    resources: undefined,
  };
  return { ...base, status: "pending", latest_build: stopBuild };
}

async function mockDormancy(
  page: Parameters<typeof mockShell>[0],
  user: ReturnType<typeof userFixture>,
  initial: WorkspaceView,
  refuse = false,
): Promise<boolean[]> {
  const baseURL = test.info().project.use.baseURL;
  if (typeof baseURL !== "string")
    throw new Error("The site project requires a baseURL");
  await page
    .context()
    .addCookies([
      { name: "libredev_csrf", value: "e2e-csrf-proof", url: baseURL },
    ]);
  await mockShell(page, user);
  let current = initial;
  const requested: boolean[] = [];
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const method = request.method();
    const path = new URL(request.url()).pathname;
    if (method === "GET" && path === "/api/v1/workspaces") {
      await fulfillJson(route, wirePage([current]));
      return;
    }
    if (
      method === "GET" &&
      path === `/api/v1/workspaces/${current.id}/builds`
    ) {
      await fulfillJson(route, [current.latest_build]);
      return;
    }
    if (
      method === "PUT" &&
      path === `/api/v1/workspaces/${current.id}/dormant`
    ) {
      const body = request.postDataJSON() as { dormant: boolean };
      requested.push(body.dormant);
      if (refuse) {
        await fulfillJson(
          route,
          { message: "A workspace build is already active.", code: "CONFLICT" },
          409,
        );
        return;
      }
      current = body.dormant
        ? markDormant(current, user)
        : {
            ...current,
            dormant_at: undefined,
            deleting_at: undefined,
            can_update: true,
          };
      await fulfillJson(route, current);
      return;
    }
    await route.fallback();
  });
  return requested;
}

test.describe("workspace dormancy controls", () => {
  test("marks and clears dormancy with confirmation and refreshed status", async ({
    page,
  }) => {
    const identity = uniqueIdentity("e2e-dormancy");
    const user = userFixture(identity);
    const template = templateFixture(identity, user);
    const version = versionFixture(template);
    const initial = workspaceFixture(identity, user, template, version);
    const requested = await mockDormancy(page, user, initial);

    await page.goto(`/@${identity.username}/${initial.name}`);
    await page
      .getByRole("button", { name: "Mark dormant", exact: true })
      .click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("scheduler's dormancy stop");
    await dialog
      .getByRole("button", { name: "Mark dormant", exact: true })
      .click();
    await expect(dialog).toBeHidden();
    await expect(page.getByText("Dormant since")).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Clear dormancy", exact: true }),
    ).toBeVisible();

    await page
      .getByRole("button", { name: "Clear dormancy", exact: true })
      .click();
    await expect(page.getByRole("dialog")).toContainText(
      "without requiring a start build",
    );
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Clear dormancy", exact: true })
      .click();
    await expect(page.getByRole("dialog")).toBeHidden();
    await expect(page.getByText("Dormant since")).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Mark dormant", exact: true }),
    ).toBeVisible();
    expect(requested).toEqual([true, false]);
  });

  test("a refused update stays in the confirmation with the server error", async ({
    page,
  }) => {
    const identity = uniqueIdentity("e2e-dormancy-error");
    const user = userFixture(identity);
    const template = templateFixture(identity, user);
    const version = versionFixture(template);
    const initial = workspaceFixture(identity, user, template, version);
    const requested = await mockDormancy(page, user, initial, true);

    await page.goto(`/@${identity.username}/${initial.name}`);
    await page
      .getByRole("button", { name: "Mark dormant", exact: true })
      .click();
    const dialog = page.getByRole("dialog");
    await dialog
      .getByRole("button", { name: "Mark dormant", exact: true })
      .click();
    await expect(dialog.getByRole("alert")).toContainText(
      "A workspace build is already active.",
    );
    await expect(dialog).toBeVisible();
    await expect(page.getByText("Dormant since")).toHaveCount(0);
    expect(requested).toEqual([true]);
  });
});
