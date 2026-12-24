import { randomUUID } from "node:crypto";
import { expect, test } from "@playwright/test";
import type { Page as BrowserPage } from "@playwright/test";
import type { AppearanceSettings } from "../../site/src/lib/appearance";
import type { Agent, Resource } from "../../site/src/lib/api/types.gen";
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

async function allowCsrf(page: BrowserPage): Promise<void> {
  const baseURL = test.info().project.use.baseURL;
  if (typeof baseURL !== "string")
    throw new Error("The site project requires a baseURL");
  await page
    .context()
    .addCookies([
      { name: "libredev_csrf", value: "e2e-csrf-proof", url: baseURL },
    ]);
}

async function mockAppearance(
  page: BrowserPage,
  state: AppearanceSettings,
): Promise<void> {
  await page.route("**/api/v1/users/me/appearance", async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      await fulfillJson(route, state);
      return;
    }
    if (request.method() === "PUT") {
      const patch = (request.postDataJSON() ?? {}) as Partial<AppearanceSettings>;
      Object.assign(state, patch);
      await fulfillJson(route, state);
      return;
    }
    await route.fallback();
  });
}

test.describe("appearance settings", () => {
  test("saves theme and font across reloads and applies them to code", async ({
    page,
  }) => {
    const identity = uniqueIdentity("e2e-appearance");
    const user = userFixture(identity);
    const state: AppearanceSettings = {
      theme_option: "system",
      terminal_font: "jetbrains-mono",
      theme_mode: "single",
      theme_light: "light",
      theme_dark: "dark",
      terminal_font_size: null,
    };
    await allowCsrf(page);
    await page.emulateMedia({ colorScheme: "light" });
    await mockShell(page, user);
    await mockAppearance(page, state);

    await page.goto("/@me/settings/appearance");
    await expect(
      page.getByRole("radio", { name: "Follow OS (default)" }),
    ).toBeChecked();
    await page.getByRole("radio", { name: "Force dark" }).check();
    await page.getByLabel("Terminal font").selectOption("fira-code");
    await page.getByRole("button", { name: "Save", exact: true }).click();

    await expect(page.getByText("Saved", { exact: true })).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await expect(page.locator("html")).toHaveAttribute(
      "data-theme-option",
      "dark",
    );
    await expect(page.locator("[data-testid='code-preview'] code")).toHaveCSS(
      "font-family",
      /Fira Code/,
    );

    await page.reload();
    await expect(page.getByRole("radio", { name: "Force dark" })).toBeChecked();
    await expect(page.getByLabel("Terminal font")).toHaveValue("fira-code");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await expect(page.locator("[data-testid='code-preview'] code")).toHaveCSS(
      "font-family",
      /Fira Code/,
    );
  });

  test("offers a retry after an appearance read failure", async ({ page }) => {
    const identity = uniqueIdentity("e2e-appearance-retry");
    const user = userFixture(identity);
    const state: AppearanceSettings = {
      theme_option: "system",
      terminal_font: "jetbrains-mono",
      theme_mode: "single",
      theme_light: "light",
      theme_dark: "dark",
      terminal_font_size: null,
    };
    let failNextRead = true;
    await mockShell(page, user);
    await page.route("**/api/v1/users/me/appearance", async (route) => {
      if (route.request().method() !== "GET") {
        await route.fallback();
        return;
      }
      if (failNextRead) {
        failNextRead = false;
        await fulfillJson(
          route,
          { message: "Intentional appearance outage" },
          500,
        );
        return;
      }
      await fulfillJson(route, state);
    });

    await page.goto("/@me/settings/appearance");
    await expect(
      page.getByText("Appearance unavailable", { exact: true }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Try again", exact: true }).click();
    await expect(
      page.getByRole("radio", { name: "Follow OS (default)" }),
    ).toBeChecked();
  });

  test("applies the saved font to the real terminal surface", async ({
    page,
  }) => {
    const identity = uniqueIdentity("e2e-termfont");
    const user = userFixture(identity);
    const template = templateFixture(identity, user);
    const version = versionFixture(template);
    const workspace: WorkspaceView = workspaceFixture(
      identity,
      user,
      template,
      version,
    );
    const now = new Date().toISOString();
    const resourceId = randomUUID();
    const agent: Agent = {
      apps: [],
      architecture: "amd64",
      connection_timeout_seconds: 30,
      created_at: now,
      disconnected_at: null,
      directory: "/workspace",
      display_apps: [],
      environment_variables: {},
      expanded_directory: "/workspace",
      first_connected_at: now,
      health: { healthy: true, reason: "ready" },
      id: randomUUID(),
      instance_id: randomUUID(),
      last_connected_at: now,
      lifecycle_state: "ready",
      log_sources: [],
      logs_length: 0,
      logs_overflowed: false,
      metadata: [],
      name: "main",
      operating_system: "linux",
      parent_id: null,
      ready_at: now,
      resource_id: resourceId,
      scripts: [],
      started_at: now,
      status: "connected",
      subsystems: [],
      troubleshooting_url: "",
      updated_at: now,
      version: "1.0.0",
    };
    const resource: Resource = {
      agents: [agent],
      created_at: now,
      daily_cost_credits: null,
      daily_cost_ms: null,
      hidden: false,
      icon: "",
      id: resourceId,
      job_id: workspace.latest_build!.job.id,
      kind: "docker_container",
      metadata: [],
      name: "main",
      transition: "start",
    };
    workspace.latest_build!.resources = [resource];
    const state: AppearanceSettings = {
      theme_option: "dark",
      terminal_font: "fira-code",
      theme_mode: "single",
      theme_light: "light",
      theme_dark: "dark",
      terminal_font_size: null,
    };
    await mockShell(page, user);
    await mockAppearance(page, state);
    await page.route("**/api/v1/workspaces**", async (route) => {
      if (
        route.request().method() === "GET" &&
        new URL(route.request().url()).pathname === "/api/v1/workspaces"
      ) {
        await fulfillJson(route, wirePage([workspace]));
        return;
      }
      await route.fallback();
    });
    await page.routeWebSocket("**/api/v1/agents/*/terminal**", async (ws) => {
      ws.onMessage(() => {});
    });

    await page.goto(
      `/@${identity.username}/${workspace.name}/terminal?session=${randomUUID()}`,
    );
    await expect(page.locator(".xterm")).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await expect(page.locator(".xterm")).toHaveCSS("font-family", /Fira Code/);
  });
});
