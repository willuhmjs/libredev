import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import type { DeploymentConfig, Region } from "../../site/src/lib/api/meta";
import {
  fulfillJson,
  mockShell,
  uniqueIdentity,
  userFixture,
} from "../support/wire";

const region: Region = {
  id: "1",
  name: "primary",
  display_name: "embedded",
  icon_url: "",
  healthy: true,
  path_app_url: "https://control.example/",
  wildcard_hostname: "*.apps.example",
  subdomain_app_url: "https://apps.example/",
  code: "embedded",
  health: {
    status: "ok",
    warnings: [],
    connected_peers: 1,
    expected_peers: 1,
  },
};

const deploymentConfig: DeploymentConfig = {
  read_only: true,
  config: {
    access_url: "https://control.example/",
    "mesh.enable": true,
    secret_key: null,
  },
  options: [
    {
      name: "access_url",
      type: "string",
      value: "https://control.example/",
      description: "Public URL users and workspaces dial.",
      redacted: false,
    },
    {
      name: "mesh.enable",
      type: "boolean",
      value: true,
      description: "Whether the mesh coordinator runs.",
      redacted: false,
    },
    {
      name: "secret_key",
      type: "string",
      // A malformed payload must still be safe in the renderer.
      value: "root-key-must-not-render",
      description: "Deployment root key; never returned.",
      redacted: true,
    },
  ],
};

async function mockOperationalReads(page: Page): Promise<void> {
  const identity = uniqueIdentity("e2e-system-regions");
  await mockShell(page, userFixture(identity));
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.method() === "GET" && path === "/api/v1/regions") {
      await fulfillJson(route, { regions: [region] });
      return;
    }
    if (request.method() === "GET" && path === "/api/v1/deployment/config") {
      await fulfillJson(route, deploymentConfig);
      return;
    }
    await route.fallback();
  });
}

test("System renders safe option metadata and the navbar renders region app URLs", async ({
  page,
}) => {
  await mockOperationalReads(page);
  await page.goto("/system");

  await expect(
    page.getByRole("heading", { name: "Deployment configuration" }),
  ).toBeVisible();
  await expect(page.getByText("access_url", { exact: true })).toBeVisible();
  await expect(
    page.getByText("https://control.example/", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText("Redacted", { exact: true })).toBeVisible();
  await expect(
    page.getByText("root-key-must-not-render", { exact: false }),
  ).toHaveCount(0);

  await page.getByLabel("Filter options").fill("mesh.enable");
  await expect(page.getByText("mesh.enable", { exact: true })).toBeVisible();
  await expect(page.getByText("access_url", { exact: true })).toHaveCount(0);
  await page.getByLabel("Filter options").fill("");

  await page.getByRole("button", { name: "Regions", exact: true }).click();
  const menu = page.getByRole("menu");
  await expect(
    menu.getByRole("menuitem", {
      name: "embedded (ok) — Path apps",
      exact: true,
    }),
  ).toHaveAttribute("href", "https://control.example/");
  await expect(
    menu.getByRole("menuitem", {
      name: "embedded (ok) — Subdomain apps",
      exact: true,
    }),
  ).toHaveAttribute("href", "https://apps.example/");
});

test("region reads preserve the completed mobile primary navigation", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockOperationalReads(page);
  await page.goto("/workspaces");

  const open = page.getByRole("button", {
    name: "Open navigation",
    exact: true,
  });
  const dialog = page.getByRole("dialog", { name: "Mobile navigation" });
  await open.click();
  await expect(dialog).toBeVisible();
  await expect(
    dialog.getByRole("link", { name: "Workspaces", exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();

  await page.getByRole("button", { name: "Regions", exact: true }).click();
  await expect(page.getByRole("menu")).toBeVisible();
});
