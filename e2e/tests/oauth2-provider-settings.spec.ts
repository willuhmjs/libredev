import { expect, test } from "@playwright/test";
import type { OAuth2ProviderSettings } from "../../site/src/lib/api/oauth2";
import {
  fulfillJson,
  mockShell,
  uniqueIdentity,
  userFixture,
} from "../support/wire";

async function allowCsrf(page: Parameters<typeof mockShell>[0]): Promise<void> {
  const baseURL = test.info().project.use.baseURL;
  if (typeof baseURL !== "string")
    throw new Error("The site project requires a baseURL");
  await page
    .context()
    .addCookies([
      { name: "libredev_csrf", value: "e2e-csrf-proof", url: baseURL },
    ]);
}

async function mockOAuth2Settings(
  page: Parameters<typeof mockShell>[0],
  state: OAuth2ProviderSettings,
  canUpdate: boolean,
): Promise<OAuth2ProviderSettings[]> {
  const writes: OAuth2ProviderSettings[] = [];
  // Last-registered route wins, so this override replaces the
  // permissive `mockShell` authorization answer for this surface.
  await page.route("**/api/v1/authorization/check", async (route) => {
    await fulfillJson(route, { allow: canUpdate });
  });
  await page.route("**/api/v1/oauth2/settings", async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      await fulfillJson(route, state);
      return;
    }
    if (request.method() === "PUT") {
      const body = (request.postDataJSON() ?? {}) as OAuth2ProviderSettings;
      writes.push(body);
      Object.assign(state, body);
      // The server echoes the full pair, never a partial document.
      await fulfillJson(route, { ...state });
      return;
    }
    await route.fallback();
  });
  return writes;
}

test.describe("oauth2 provider settings", () => {
  test("flips both switches off-by-default and writes the full pair", async ({
    page,
  }) => {
    const identity = uniqueIdentity("e2e-oauth2");
    const user = userFixture(identity);
    const state: OAuth2ProviderSettings = {
      enable: false,
      allow_dynamic_registration: false,
    };
    await allowCsrf(page);
    await mockShell(page, user);
    const writes = await mockOAuth2Settings(page, state, true);

    await page.goto("/system/oauth2");
    const enable = page.getByRole("switch", {
      name: "Enable OAuth2 provider",
    });
    const register = page.getByRole("switch", {
      name: "Allow dynamic client registration",
    });
    await expect(enable).toHaveAttribute("aria-checked", "false");
    // With the provider off the registration switch cannot be reached:
    // the UI cannot express registration-on with the provider off.
    await expect(register).toBeDisabled();

    await enable.click();
    await expect(enable).toHaveAttribute("aria-checked", "true");
    await expect(
      page.getByRole("status").filter({ hasText: "Saved." }),
    ).toBeVisible();
    expect(writes).toEqual([
      { enable: true, allow_dynamic_registration: false },
    ]);

    // Registration becomes reachable only while the provider is on.
    await expect(register).toBeEnabled();
    await register.click();
    expect(writes.at(-1)).toEqual({
      enable: true,
      allow_dynamic_registration: true,
    });

    await page.reload();
    await expect(enable).toHaveAttribute("aria-checked", "true");
    await expect(register).toHaveAttribute("aria-checked", "true");
  });

  test("is read-only without the deployment update grant", async ({ page }) => {
    const identity = uniqueIdentity("e2e-oauth2-ro");
    const user = userFixture(identity);
    const state: OAuth2ProviderSettings = {
      enable: true,
      allow_dynamic_registration: false,
    };
    await allowCsrf(page);
    await mockShell(page, user);
    const writes = await mockOAuth2Settings(page, state, false);

    await page.goto("/system/oauth2");
    await expect(
      page.getByRole("switch", { name: "Enable OAuth2 provider" }),
    ).toBeDisabled();
    await expect(
      page.getByRole("switch", { name: "Allow dynamic client registration" }),
    ).toBeDisabled();
    await expect(
      page.getByText("Only deployment administrators can change"),
    ).toBeVisible();
    expect(writes).toEqual([]);
  });

  test("surfaces a denied write instead of optimistically flipping", async ({
    page,
  }) => {
    const identity = uniqueIdentity("e2e-oauth2-deny");
    const user = userFixture(identity);
    const state: OAuth2ProviderSettings = {
      enable: false,
      allow_dynamic_registration: false,
    };
    await allowCsrf(page);
    await mockShell(page, user);
    await mockOAuth2Settings(page, state, true);
    // Race: permission cache said yes, the server authority says no.
    await page.route("**/api/v1/oauth2/settings", async (route) => {
      if (route.request().method() === "PUT") {
        await fulfillJson(
          route,
          { message: "Forbidden", code: "FORBIDDEN", request_id: "e2e" },
          403,
        );
        return;
      }
      await fulfillJson(route, state);
    });

    await page.goto("/system/oauth2");
    const enable = page.getByRole("switch", {
      name: "Enable OAuth2 provider",
    });
    await enable.click();
    await expect(enable).toHaveAttribute("aria-checked", "false");
    await expect(page.getByRole("alert")).toBeVisible();
  });
});
