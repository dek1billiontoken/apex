import { expect, test } from "@playwright/test";

import { setupAuthenticatedApp } from "./helpers/mock-api";

test.describe("All authenticated APEX pages render cleanly without errors", () => {
  test.setTimeout(60_000);

  test("Overview & Root: /, /dashboard, /chat", async ({ page }) => {
    const session = await setupAuthenticatedApp(page);

    await page.goto("/");
    await expect(page).toHaveURL(/\/function\/tasks\/?$/);

    await page.goto("/dashboard");
    await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();

    await page.goto("/chat");
    await expect(page.getByPlaceholder("Type a message, / for commands, @ to reference records")).toBeVisible();

    session.assertNoPageErrors();
  });

  test("Engagements (Tasks & Findings): tasks, task detail, findings, finding detail", async ({ page }) => {
    const session = await setupAuthenticatedApp(page);

    await page.goto("/function/tasks");
    await expect(page.getByRole("tab", { name: /Current tasks/i })).toBeVisible();

    await page.goto("/function/tasks/detail?id=t-acme-web");
    await expect(page.getByRole("heading", { name: "Acme external web & admin", exact: true })).toBeVisible();

    await page.goto("/function/findings");
    await expect(page.getByRole("heading", { name: "Findings", exact: true })).toBeVisible();

    await page.goto("/function/findings/detail?id=f-1");
    await expect(
      page.getByRole("heading", { name: "Error-based SQL injection in the site search API", exact: true }),
    ).toBeVisible();

    session.assertNoPageErrors();
  });

  test("Engagements (Assets & Workspace): assets, sync, workspace", async ({ page }) => {
    const session = await setupAuthenticatedApp(page);

    await page.goto("/function/assets");
    await expect(page.getByRole("heading", { name: "Assets", exact: true })).toBeVisible();

    await page.goto("/function/sync");
    await expect(page.getByRole("heading", { name: "Asset sync", exact: true })).toBeVisible();

    await page.goto("/function/workspace");
    await expect(page.getByRole("button", { name: "New folder" })).toBeVisible();

    session.assertNoPageErrors();
  });

  test("Evidence: traffic, browser, commands, llm-records", async ({ page }) => {
    const session = await setupAuthenticatedApp(page);

    await page.goto("/function/traffic");
    await expect(page.getByRole("heading", { name: "Traffic", exact: true })).toBeVisible();

    await page.goto("/function/browser");
    await expect(page.getByRole("heading", { name: "Shared browser", exact: true })).toBeVisible();

    await page.goto("/function/commands");
    await expect(page.getByRole("heading", { name: "Tool executions", exact: true })).toBeVisible();

    await page.goto("/function/llm-records");
    await expect(page.getByRole("heading", { name: "LLM recording", exact: true })).toBeVisible();

    session.assertNoPageErrors();
  });

  test("AI & Tools: llm, agents, agent detail, skills, tools, mcp", async ({ page }) => {
    const session = await setupAuthenticatedApp(page);

    await page.goto("/system/llm");
    await expect(page.getByRole("heading", { name: "LLM", exact: true })).toBeVisible();

    await page.goto("/system/agents");
    await expect(page.getByRole("heading", { name: "Agent", exact: true })).toBeVisible();

    await page.goto("/system/agents/detail?key=retester");
    await expect(page.getByRole("heading", { name: "Agent", exact: true })).toBeVisible();

    await page.goto("/system/skills");
    await expect(page.getByRole("heading", { name: "Skill", exact: true })).toBeVisible();

    await page.goto("/system/tools");
    await expect(page.getByRole("heading", { name: "Tools", exact: true })).toBeVisible();

    await page.goto("/system/mcp");
    await expect(page.getByRole("heading", { name: "MCP", exact: true })).toBeVisible();

    session.assertNoPageErrors();
  });

  test("Guardrails: intercept, asset intercept, approvals, security governance", async ({ page }) => {
    const session = await setupAuthenticatedApp(page);

    await page.goto("/system/intercept");
    await expect(page.getByRole("heading", { name: "Command interception", exact: true })).toBeVisible();

    await page.goto("/system/intercept/assets");
    await expect(page.getByRole("heading", { name: "Asset interception", exact: true })).toBeVisible();

    await page.goto("/system/intercept/approvals");
    await expect(page.getByRole("heading", { name: "Approval records", exact: true })).toBeVisible();

    await page.goto("/system/security");
    await expect(page.getByRole("heading", { name: "Security Governance", exact: true })).toBeVisible();

    session.assertNoPageErrors();
  });

  test("Administration & Sidebar navigation: notify, chat-bridge, logs, settings", async ({ page }) => {
    const session = await setupAuthenticatedApp(page);

    await page.goto("/system/notify");
    await expect(page.getByRole("heading", { name: "Notifications", exact: true })).toBeVisible();

    await page.goto("/system/chat-bridge");
    await expect(page.getByRole("heading", { name: "Chat bot", exact: true })).toBeVisible();

    await page.goto("/system/logs");
    await expect(page.getByRole("heading", { name: "System logs", exact: true })).toBeVisible();

    await page.goto("/system/settings");
    await expect(page.getByRole("heading", { name: "System settings", exact: true })).toBeVisible();

    // Verify Security Governance is reachable directly from the Guardrails sidebar group.
    await page.getByRole("link", { name: "Security Governance" }).click();
    await expect(page).toHaveURL(/\/system\/security\/?$/);
    await expect(page.getByRole("heading", { name: "Security Governance", exact: true })).toBeVisible();

    session.assertNoPageErrors();
  });
});
