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

/**
 * Reads every <dialog> produced by the shared Dialog component (identified by
 * its `ld-dialog-title-*` aria-labelledby) and checks the wiring: the target
 * must exist with real text, and no title/description id may be duplicated.
 * Unrelated raw dialogs (e.g. the app-shell mobile nav) are excluded.
 */
async function auditDialogIds(page: BrowserPage) {
  return page.evaluate(() => {
    const dialogs = Array.from(
      document.querySelectorAll('dialog[aria-labelledby^="ld-dialog-title-"]'),
    );
    const ldIds = Array.from(document.querySelectorAll('[id^="ld-dialog-"]')).map(
      (element) => element.id,
    );
    return {
      count: dialogs.length,
      labelled: dialogs.map((dialog) => {
        const labelId = dialog.getAttribute("aria-labelledby");
        const label = labelId ? document.getElementById(labelId) : null;
        return {
          labelId,
          labelText: label?.textContent?.trim() ?? null,
        };
      }),
      duplicateLdIds: ldIds.filter(
        (id, index) => ldIds.indexOf(id) !== index,
      ),
    };
  });
}

async function mockDetailPage(page: BrowserPage): Promise<WorkspaceView> {
  const identity = uniqueIdentity("e2e-dialog");
  const user = userFixture(identity);
  const template = templateFixture(identity, user);
  const version = versionFixture(template);
  const workspace = workspaceFixture(identity, user, template, version);
  await mockShell(page, user);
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
    await route.fallback();
  });
  await page.goto(`/@${identity.username}/${workspace.name}`);
  await expect(
    page.getByRole("button", { name: "Delete", exact: true }),
  ).toBeVisible();
  return workspace;
}

test.describe("shared dialog accessibility", () => {
  test("every mounted dialog is named through a unique title id", async ({
    page,
  }) => {
    const workspace = await mockDetailPage(page);

    // The detail route mounts the delete dialog and the extend-deadline
    // dialog at once (the layout's step-up dialog appears only under a step-
    // up challenge), so at least two Dialog instances must coexist collision-
    // free on one page.
    const audit = await auditDialogIds(page);
    expect(audit.count).toBeGreaterThanOrEqual(2);
    expect(audit.duplicateLdIds).toEqual([]);
    for (const dialog of audit.labelled) {
      expect(dialog.labelId).toBeTruthy();
      expect(dialog.labelText).toBeTruthy();
    }

    // The accessible name comes from the visible title via aria-labelledby.
    await page.getByRole("button", { name: "Delete", exact: true }).click();
    const deleteDialog = page.getByRole("dialog", {
      name: `Delete ${workspace.name}?`,
      exact: true,
    });
    await expect(deleteDialog).toBeVisible();

    // With two dialogs opened side by side, their title ids stay distinct.
    await page.keyboard.press("Escape");
    await expect(deleteDialog).toBeHidden();
    await page.getByRole("button", { name: "Extend", exact: true }).click();
    const deadlineDialog = page.getByRole("dialog", {
      name: "Extend autostop deadline",
      exact: true,
    });
    await expect(deadlineDialog).toBeVisible();
    const labelledIds = await page.evaluate(() =>
      Array.from(
        document.querySelectorAll('dialog[aria-labelledby^="ld-dialog-title-"]'),
      ).map((dialog) => dialog.getAttribute("aria-labelledby")),
    );
    expect(labelledIds.length).toBeGreaterThanOrEqual(2);
    expect(new Set(labelledIds).size).toBe(labelledIds.length);
    await deadlineDialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(deadlineDialog).toBeHidden();
  });

  test("Escape and backdrop clicks still close, restoring caller focus", async ({
    page,
  }) => {
    const workspace = await mockDetailPage(page);
    const trigger = page.getByRole("button", { name: "Delete", exact: true });

    // Escape rides the native cancel event, flips `open`, and the caller's
    // focus-return effect moves focus back to the trigger.
    await trigger.click();
    const dialog = page.getByRole("dialog", {
      name: `Delete ${workspace.name}?`,
      exact: true,
    });
    await expect(dialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();

    // A click on the backdrop (outside the centered panel) closes the same way.
    await trigger.click();
    await expect(dialog).toBeVisible();
    const box = await page.evaluate(() => ({
      x: 10,
      y: Math.round(window.innerHeight / 2),
    }));
    await page.mouse.click(box.x, box.y);
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
  });

  test("dialog naming and keyboard close hold under reduced motion", async ({
    page,
  }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    const workspace = await mockDetailPage(page);
    await page.getByRole("button", { name: "Delete", exact: true }).click();
    const dialog = page.getByRole("dialog", {
      name: `Delete ${workspace.name}?`,
      exact: true,
    });
    await expect(dialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
  });

  test("a separate feature page's form dialog keeps its accessible name", async ({
    page,
  }) => {
    const identity = uniqueIdentity("e2e-dialog-secret");
    const user = userFixture(identity);
    await mockShell(page, user);
    await page.route("**/api/v1/**", async (route) => {
      const request = route.request();
      const method = request.method();
      const path = new URL(request.url()).pathname;
      if (method === "GET" && path === "/api/v1/users/me/secrets") {
        await fulfillJson(route, []);
        return;
      }
      if (method === "GET" && path === "/api/v1/deployment/user-secrets/capabilities") {
        await fulfillJson(route, { file_path_delivery_enabled: true });
        return;
      }
      await route.fallback();
    });

    await page.goto("/@me/settings/secrets");
    await page.getByRole("button", { name: "Create secret", exact: true }).click();
    await expect(
      page.getByRole("dialog", { name: "Create secret", exact: true }),
    ).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toBeHidden();
  });
});
