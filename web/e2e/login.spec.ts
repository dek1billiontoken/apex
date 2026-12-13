import { expect, test } from "@playwright/test";

import { makeSyntheticJwt } from "./helpers/mock-api";

test.beforeEach(async ({ page }) => {
  // Synthetic API replies keep this browser check independent of any backend.
  await page.route("**/api/auth/status", async (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ initialized: true }) }),
  );
});

test("login form requires the terms agreement and reports rejected credentials", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();

  const password = page.getByLabel("Password");
  const submit = page.getByRole("button", { name: "Sign in" });
  await password.fill("synthetic-invalid-password");
  await expect(submit).toBeDisabled();

  await page.getByRole("button", { name: "Terms of Use" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await expect(page.getByRole("heading", { name: "APEX Terms of Use and Disclaimer" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();

  await page.getByLabel(/I have read and agree to/).click();
  await expect(submit).toBeEnabled();
  await page.route("**/api/auth/login", async (route) =>
    route.fulfill({ status: 401, contentType: "application/json", body: JSON.stringify({ error: "invalid" }) }),
  );
  await submit.click();
  await expect(page.getByText("Incorrect username or password")).toBeVisible();
  await expect(page).toHaveURL(/\/login$/);
});

test("renders localized login copy when a locale is selected", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("apex.locale", "zh-CN"));
  await page.goto("/login");
  // Locale preference storage key is shared with the app's i18n provider.
  await expect(page.getByRole("heading", { name: "登录" })).toBeVisible();
  await expect(page.getByLabel("密码")).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
});

test("allows named RBAC user sign-in with editable username", async ({ page }) => {
  let receivedBody: { username?: string; password?: string } = {};
  await page.route("**/api/auth/login", async (route) => {
    receivedBody = JSON.parse(route.request().postData() ?? "{}");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ token: makeSyntheticJwt({ sub: "alice.sec", role: "security_admin", uid: 2 }) }),
    });
  });
  await page.route("**/api/**", async (route) => {
    if (route.request().url().includes("/api/auth/")) return route.fallback();
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({}) });
  });

  await page.goto("/login");
  const usernameInput = page.getByLabel("Username");
  await expect(usernameInput).toHaveValue("APEX");
  await usernameInput.fill("alice.sec");
  await page.getByLabel("Password").fill("StrongPassphrase!2026");
  await page.getByLabel(/I have read and agree to/).click();
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page).toHaveURL(/\/function\/tasks\/?$/);
  expect(receivedBody).toEqual({ username: "alice.sec", password: "StrongPassphrase!2026" });
});

test("setup page validates password policy and initializes instance", async ({ page }) => {
  await page.unroute("**/api/auth/status");
  await page.route("**/api/auth/status", async (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ initialized: false }) }),
  );
  await page.route("**/api/auth/init", async (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ token: makeSyntheticJwt({ sub: "APEX", role: "admin", uid: 1 }) }),
    }),
  );
  await page.route("**/api/**", async (route) => {
    if (route.request().url().includes("/api/auth/")) return route.fallback();
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({}) });
  });

  await page.goto("/setup");
  await expect(page.getByRole("heading", { name: "Set initial password" })).toBeVisible();

  const inputs = page.locator("input");
  const setupTokenInput = inputs.nth(0);
  const passwordInput = page.locator('input[type="password"]').nth(0);
  const confirmInput = page.locator('input[type="password"]').nth(1);

  if ((await setupTokenInput.getAttribute("type")) !== "password") {
    await setupTokenInput.fill("setup-token-12345");
  }
  await passwordInput.fill("short123");
  await confirmInput.fill("short123");
  await page.locator('button[type="submit"]').click();
  await expect(page.getByText("Password must be at least 12 characters")).toBeVisible();

  await passwordInput.fill("VeryStrongAdminPass!2026");
  await confirmInput.fill("MismatchPass!2026");
  await page.locator('button[type="submit"]').click();
  await expect(page.getByText("The two passwords do not match")).toBeVisible();

  await confirmInput.fill("VeryStrongAdminPass!2026");
  await page.locator('button[type="submit"]').click();
  await expect(page).toHaveURL(/\/function\/tasks\/?$/);
});

test("unauthenticated root route redirects to /login", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
});
