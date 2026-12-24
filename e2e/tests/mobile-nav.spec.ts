import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { mockShell, uniqueIdentity, userFixture } from "../support/wire";

const MOBILE_VIEWPORT = { width: 390, height: 844 };
const DESKTOP_VIEWPORT = { width: 1280, height: 800 };

/** Authenticated shell with enough mocked traffic to navigate /workspaces <-> /templates. */
async function mockAppShell(page: Page): Promise<void> {
  const identity = uniqueIdentity("e2e-mobilenav");
  const user = userFixture(identity);
  await mockShell(page, user);
  await page.route("**/api/v1/templates", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ items: [], total: 0 }),
    });
  });
}

async function openMobileNav(page: Page): Promise<void> {
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
}

test.describe("mobile primary navigation dialog", () => {
  test.beforeEach(async ({ page }) => {
    await page.setViewportSize(MOBILE_VIEWPORT);
    await mockAppShell(page);
  });

  test("opens the dialog, navigates, and closes with Escape below md", async ({ page }) => {
    await page.goto("/workspaces");

    const hamburger = page.getByRole("button", { name: "Open navigation", exact: true });
    const dialog = page.getByRole("dialog", { name: "Mobile navigation" });
    const desktopNav = page.getByRole("navigation", { name: "Primary", exact: true });

    // Below md the sidebar is gone and the hamburger is the only nav entry.
    await expect(desktopNav).toBeHidden();
    await expect(hamburger).toBeVisible();
    await expect(hamburger).toHaveAttribute("aria-expanded", "false");
    await expect(dialog).toBeHidden();

    await openMobileNav(page);
    await expect(dialog).toBeVisible();
    await expect(hamburger).toHaveAttribute("aria-expanded", "true");

    // Current-page state is exposed inside the dialog.
    const workspacesLink = dialog.getByRole("link", { name: "Workspaces", exact: true });
    await expect(workspacesLink).toHaveAttribute("aria-current", "page");
    const templatesLink = dialog.getByRole("link", { name: "Templates", exact: true });
    await expect(templatesLink).not.toHaveAttribute("aria-current", "page");

    // Navigation from the dialog routes and closes it.
    await templatesLink.click();
    await expect(page).toHaveURL(/\/templates$/);
    await expect(dialog).toBeHidden();
    await expect(hamburger).toHaveAttribute("aria-expanded", "false");

    // Escape closes the native dialog and restores focus to the trigger.
    await openMobileNav(page);
    await expect(dialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(hamburger).toBeFocused();

    // Clicking the backdrop (outside the panel) also closes it.
    await openMobileNav(page);
    await expect(dialog).toBeVisible();
    await page.mouse.click(380, 500);
    await expect(dialog).toBeHidden();
  });

  test("closes the dialog when the viewport grows past md", async ({ page }) => {
    await page.goto("/workspaces");

    const dialog = page.getByRole("dialog", { name: "Mobile navigation" });
    const desktopNav = page.getByRole("navigation", { name: "Primary", exact: true });
    await openMobileNav(page);
    await expect(dialog).toBeVisible();

    await page.setViewportSize(DESKTOP_VIEWPORT);
    await expect(dialog).toBeHidden();
    await expect(desktopNav).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Open navigation", exact: true }),
    ).toBeHidden();
  });

  test("keeps desktop navigation static and dialog-free at or above md", async ({ page }) => {
    await page.setViewportSize(DESKTOP_VIEWPORT);
    await page.goto("/templates");

    const desktopNav = page.getByRole("navigation", { name: "Primary", exact: true });
    await expect(desktopNav).toBeVisible();
    await expect(
      desktopNav.getByRole("link", { name: "Templates", exact: true }),
    ).toHaveAttribute("aria-current", "page");
    await expect(page.getByRole("dialog", { name: "Mobile navigation" })).toBeHidden();
    await expect(
      page.getByRole("button", { name: "Open navigation", exact: true }),
    ).toBeHidden();
  });

  test("drops the slide/fade transition when reduced motion is requested", async ({ page }) => {
    await page.goto("/workspaces");
    await openMobileNav(page);
    const dialog = page.getByRole("dialog", { name: "Mobile navigation" });
    await expect(dialog).toBeVisible();

    // Baseline: with motion allowed the panel animates opacity/transform.
    const animated = await dialog.evaluate((element) => {
      const style = getComputedStyle(element);
      return { property: style.transitionProperty, duration: style.transitionDuration };
    });
    expect(animated.property).toContain("opacity");
    expect(animated.property).toContain("transform");
    expect(animated.duration).not.toBe("0s");

    await page.emulateMedia({ reducedMotion: "reduce" });
    const reduced = await dialog.evaluate((element) => ({
      panel: getComputedStyle(element).transitionProperty,
      backdrop: getComputedStyle(element, "::backdrop").transitionProperty,
    }));
    expect(reduced.panel).toBe("none");
    expect(reduced.backdrop).toBe("none");
  });
});
