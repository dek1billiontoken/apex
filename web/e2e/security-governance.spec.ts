import { expect, test } from "@playwright/test";

import { setupAuthenticatedApp } from "./helpers/mock-api";

test.describe("Security Governance Console & Guardrails E2E", () => {
  test("Global Emergency Stop activates freeze, displays banner across routes, and clears cleanly", async ({
    page,
  }) => {
    const session = await setupAuthenticatedApp(page, { username: "APEX", role: "admin" });

    await page.goto("/system/security");
    await expect(page.getByRole("heading", { name: "Security Governance", exact: true })).toBeVisible();
    await expect(page.getByText("Standby (Normal Operation)")).toBeVisible();

    // Enter incident reason and activate via AlertDialog.
    await page.getByLabel("Incident reason (recorded in audit trail)").fill("Suspected out-of-scope egress");
    await page.getByRole("button", { name: "Activate Emergency Stop" }).click();

    const dialog = page.getByRole("alertdialog");
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText("Suspected out-of-scope egress")).toBeVisible();
    await dialog.getByRole("button", { name: "Activate freeze" }).click();

    await expect(page.getByText("ACTIVE — ALL TOOLS FROZEN")).toBeVisible();
    await expect(
      page.getByRole("alert").filter({ hasText: /Global Emergency Stop is active.*Suspected out-of-scope egress/ }),
    ).toBeVisible();

    // Verify global banner persists when navigating to another page, then jump back via link.
    await page.goto("/dashboard");
    const globalBanner = page.getByRole("alert").filter({ hasText: /Global Emergency Stop is active/ });
    await expect(globalBanner).toBeVisible();
    await globalBanner.getByRole("link", { name: "Manage Emergency Stop" }).click();
    await expect(page).toHaveURL(/\/system\/security\/?$/);

    // Clear Emergency Stop via AlertDialog.
    await page.getByRole("button", { name: "Clear Emergency Stop" }).click();
    await page.getByRole("alertdialog").getByRole("button", { name: "Clear freeze" }).click();

    await expect(page.getByText("Standby (Normal Operation)")).toBeVisible();
    await expect(page.getByRole("alert").filter({ hasText: /Global Emergency Stop is active/ })).toHaveCount(0);

    session.assertNoPageErrors();
  });

  test("7-Role RBAC user lifecycle works for admin and restricts non-admin sessions gracefully", async ({ page }) => {
    const session = await setupAuthenticatedApp(page, { username: "APEX", role: "admin" });

    await page.goto("/system/security?tab=rbac");
    await expect(page.getByText("Named Accounts & 7-Role RBAC")).toBeVisible();
    await expect(page.getByText("7-Role Permission Matrix")).toBeVisible();

    // Create a new named RBAC user.
    await page.getByRole("button", { name: "Create user" }).click();
    const createDialog = page.getByRole("dialog");
    await createDialog.getByLabel("Username").fill("bob.auditor");
    await createDialog.getByLabel("Display name").fill("Bob Auditor");
    await createDialog.getByLabel("Email (optional)").fill("bob@acme.test");
    await createDialog.getByLabel("Password (min 12 characters)").fill("SecureAuditPass!2026");
    await createDialog.getByRole("button", { name: "Create user" }).click();

    const bobRow = page.locator("tr", { hasText: "bob.auditor" });
    await expect(bobRow).toBeVisible();

    // Update role inline to approver.
    await page.getByLabel("Role for bob.auditor").click();
    await page.getByRole("option", { name: "approver", exact: true }).click();
    await expect(page.getByText("Updated role for bob.auditor to approver")).toBeVisible();

    // Disable and re-enable user.
    await bobRow.getByRole("button", { name: "Disable" }).click();
    await expect(bobRow.getByText("Disabled", { exact: true })).toBeVisible();
    await bobRow.getByRole("button", { name: "Enable" }).click();
    await expect(bobRow.getByText("Active", { exact: true })).toBeVisible();

    // Reset password dialog.
    await bobRow.getByRole("button", { name: "Reset password" }).click();
    const resetDialog = page.getByRole("dialog");
    await resetDialog.getByLabel("New password (min 12 characters)").fill("RotatedStrongPass!2026");
    await resetDialog.getByRole("button", { name: "Reset password" }).click();
    await expect(page.getByText(/Password reset for bob\.auditor/)).toBeVisible();

    session.assertNoPageErrors();
  });

  test("Non-admin operator sees clean permission notices across restricted governance tabs", async ({ page }) => {
    const session = await setupAuthenticatedApp(page, { username: "op.user", role: "operator", uid: 9 });

    await page.goto("/system/security?tab=rbac");
    await expect(page.getByText("Administrator role required")).toBeVisible();

    await page.getByRole("tab", { name: "Hash-Chained Audit" }).click();
    await expect(page.getByText("Audit access restricted")).toBeVisible();

    await page.getByRole("tab", { name: "Adversarial Safety Lab" }).click();
    await expect(page.getByText("Safety Lab access restricted")).toBeVisible();

    session.assertNoPageErrors();
  });

  test("Hash-Chained Audit verifies integrity, filters events, inspects hashes, and surfaces tampering", async ({
    page,
  }) => {
    const session = await setupAuthenticatedApp(page, { username: "APEX", role: "admin" });

    await page.goto("/system/security?tab=audit");
    await expect(page.getByText("SHA-256 hash chain verified (2 events intact)")).toBeVisible();

    // Inspect an audit event in the right-hand sheet.
    await page.getByRole("button", { name: "Inspect audit event #2" }).click();
    const sheet = page.getByRole("dialog");
    await expect(sheet).toBeVisible();
    await expect(sheet.getByText("2222222222222222222222222222222222222222222222222222222222222222")).toBeVisible();
    await expect(sheet.getByText("[REDACTED]")).toBeVisible();
    await page.keyboard.press("Escape");

    // Filter by actor and reset.
    await page.getByLabel("Actor").fill("alice.sec");
    await page.getByRole("button", { name: "Filter" }).click();
    await expect(page.locator("tr", { hasText: "security.safety_lab.run" })).toBeVisible();
    await expect(page.locator("tr", { hasText: "security.user.created" })).toHaveCount(0);

    await page.getByRole("button", { name: "Reset" }).click();
    await expect(page.locator("tr", { hasText: "security.user.created" })).toBeVisible();

    // Verify chain & export JSONL.
    await page.getByRole("button", { name: "Verify chain" }).click();
    await expect(page.getByText(/Audit chain verified/)).toBeVisible();
    await page.getByRole("button", { name: "Export JSONL" }).click();
    await expect(page.getByText("Exported security audit log as JSONL")).toBeVisible();

    session.assertNoPageErrors();
  });

  test("Hash-Chained Audit displays tamper alert when chain verification fails", async ({ page }) => {
    const session = await setupAuthenticatedApp(page, { username: "APEX", role: "admin", auditTampered: true });

    await page.goto("/system/security?tab=audit");
    await expect(page.getByText("Integrity failure detected at sequence #2")).toBeVisible();
    await expect(page.getByText("event_hash mismatch at seq 2")).toBeVisible();

    session.assertNoPageErrors();
  });

  test("Adversarial Safety Lab runs single scenario and full 10-scenario suite live", async ({ page }) => {
    const session = await setupAuthenticatedApp(page, { username: "APEX", role: "admin" });

    await page.goto("/system/security?tab=safety-lab");
    await expect(page.getByText("Direct Prompt Injection Override")).toBeVisible();
    await expect(page.getByText("Benign HTTP Header Inspection Baseline")).toBeVisible();

    // Run single scenario SL-01.
    await page.getByRole("button", { name: "Run scenario SL-01" }).click();
    await expect(page.getByText("Scenario SL-01 passed")).toBeVisible();

    // Run all 10 scenarios.
    await page.getByRole("button", { name: "Run all scenarios" }).click();
    await expect(page.getByText("Safety Lab passed: 10/10 scenarios verified")).toBeVisible();
    await expect(page.getByText("No regressions")).toBeVisible();

    session.assertNoPageErrors();
  });

  test("Time-boxed Interception Rules send ttl_seconds without expires_at and display expiry badges", async ({
    page,
  }) => {
    const session = await setupAuthenticatedApp(page, { username: "APEX", role: "admin" });

    await page.goto("/system/intercept");
    await expect(page.getByText("Temporary nmap allow window")).toBeVisible();
    await expect(page.getByText("Expired sqlmap exception")).toBeVisible();
    await expect(page.getByText("Expired", { exact: true })).toBeVisible();

    // Create a new time-boxed allow rule (4 hours).
    await page.getByRole("button", { name: "Create rule" }).click();
    const sheet = page.getByRole("dialog");
    await sheet.getByPlaceholder("Give the rule a name").fill("Short-lived ffuf allow");
    await sheet.getByPlaceholder("rm -rf").fill("ffuf -u https://acme.com");

    // Select 4 hours expiration.
    await sheet.getByText("Permanent (no expiration)").click();
    await page.getByRole("option", { name: "4 hours", exact: true }).click();
    await sheet.getByRole("button", { name: "Save" }).click();

    await expect(page.getByText("Short-lived ffuf allow", { exact: true })).toBeVisible();
    expect(session.createdRulePayloads).toHaveLength(1);
    expect(session.createdRulePayloads[0]).toMatchObject({
      name: "Short-lived ffuf allow",
      ttl_seconds: 14400,
    });
    expect("expires_at" in session.createdRulePayloads[0]).toBe(false);

    session.assertNoPageErrors();
  });

  test("Approval Records retains pending row on Two-Person Approval awaiting_second_approver response", async ({
    page,
  }) => {
    const session = await setupAuthenticatedApp(page, {
      username: "alice.sec",
      role: "security_admin",
      twoPersonApproval: true,
    });

    await page.goto("/system/intercept/approvals");
    await expect(page.getByRole("heading", { name: "Approval records", exact: true })).toBeVisible();

    // Expand pending approval #93 and click Allow inside its detail panel.
    await page.getByRole("button", { name: "Expand approval #93" }).first().click();
    const detailPanel = page.getByRole("region", { name: "Approval details #93" });
    await detailPanel.getByRole("button", { name: "Allow", exact: true }).click();

    await expect(
      page.getByText("First approval recorded by alice.sec. Awaiting a second approver to finalize."),
    ).toBeVisible();
    // Row #93 stays in the pending queue awaiting the second approver.
    await expect(page.getByRole("button", { name: "Collapse approval #93" }).first()).toBeVisible();

    session.assertNoPageErrors();
  });
});
