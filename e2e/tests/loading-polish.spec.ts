import { expect, test } from "@playwright/test";
import type { Page as BrowserPage } from "@playwright/test";
import {
  fulfillJson,
  mockShell,
  uniqueIdentity,
  userFixture,
  wirePage,
} from "../support/wire";

function deferred(): { promise: Promise<void>; release: () => void } {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

async function arrangeWorkspaceList(
  page: BrowserPage,
  gate: ReturnType<typeof deferred>,
  failFirst: boolean,
): Promise<() => number> {
  const identity = uniqueIdentity("e2e-loading");
  const user = userFixture(identity);
  let requests = 0;
  await mockShell(page, user);
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.method() === "GET" && path === "/api/v1/workspaces") {
      requests += 1;
      if (requests === 1) await gate.promise;
      if (failFirst && requests === 1) {
        await fulfillJson(route, { message: "Intentional test outage" }, 500);
      } else {
        await fulfillJson(route, wirePage([]));
      }
      return;
    }
    await route.fallback();
  });
  return () => requests;
}

test.describe("loading polish", () => {
  test("shows an animated accessible skeleton and retries a failed list", async ({
    page,
  }) => {
    const gate = deferred();
    const requestCount = await arrangeWorkspaceList(page, gate, true);
    try {
      const navigation = page.goto("/workspaces");
      await expect(
        page.getByRole("status", { name: "Loading workspaces…" }),
      ).toBeVisible();
      const skeleton = page.locator(".ld-skeleton").first();
      await expect(skeleton).toBeVisible();
      expect(
        await skeleton.evaluate(
          (element) => getComputedStyle(element, "::after").animationName,
        ),
      ).toBe("ld-skeleton-shimmer");

      gate.release();
      await navigation;
      const retry = page.getByRole("button", {
        name: "Try again",
        exact: true,
      });
      await expect(retry).toBeVisible();
      await retry.click();
      await expect(page.getByText("No results", { exact: true })).toBeVisible();
      expect(requestCount()).toBe(2);
    } finally {
      gate.release();
    }
  });

  test("disables skeleton shimmer when reduced motion is requested", async ({
    page,
  }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    const gate = deferred();
    await arrangeWorkspaceList(page, gate, false);
    try {
      const navigation = page.goto("/workspaces");
      const skeleton = page.locator(".ld-skeleton").first();
      await expect(skeleton).toBeVisible();
      const style = await skeleton.evaluate((element) => {
        const pseudo = getComputedStyle(element, "::after");
        return { animation: pseudo.animationName, display: pseudo.display };
      });
      expect(style).toEqual({ animation: "none", display: "none" });
      gate.release();
      await navigation;
      await expect(page.getByText("No results", { exact: true })).toBeVisible();
    } finally {
      gate.release();
    }
  });
});
