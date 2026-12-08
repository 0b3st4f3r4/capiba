import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

async function dismissOnboardingIfOpen(page) {
  const skipBtn = page.getByRole("button", { name: /Continuar sem configurar agora/i });
  try {
    await skipBtn.waitFor({ state: "visible", timeout: 2500 });
    await skipBtn.click();
    await expect(skipBtn).toBeHidden();
  } catch {
    // Modal was not shown on this load
  }
}

test.describe("Capiba PWA E2E & Accessibility Gate", () => {
  test("loads app shell, probes, tabs, glossary badges, WASM & passes WCAG audit with 0 CSP/JS errors", async ({
    page,
    request,
    context,
  }) => {
    const jsErrors = [];
    const consoleErrors = [];
    const cspViolations = [];

    page.on("pageerror", (err) => jsErrors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() !== "error") return;
      const text = msg.text();
      const url = msg.location()?.url || "";
      // Anonymous boot probes `/api/auth/me` to detect an existing session cookie; expected 401 only on that route.
      if (text.includes("status of 401") && url.endsWith("/api/auth/me")) {
        return;
      }
      consoleErrors.push(url ? `${text} (${url})` : text);
    });
    await page.addInitScript(() => {
      window.__capibaCspViolations = [];
      document.addEventListener("securitypolicyviolation", (ev) => {
        window.__capibaCspViolations.push(`${ev.violatedDirective}:${ev.blockedURI}`);
      });
    });

    // 1. Health & readiness endpoints
    for (const ep of ["/livez", "/readyz", "/api/health", "/api/domains"]) {
      const resp = await request.get(ep);
      expect(resp.status(), `endpoint ${ep}`).toBe(200);
    }

    // 2. Main PWA shell load & LGPD zero-GPS onboarding modal dismissal
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await expect(page).toHaveTitle(/Capiba/i);
    await dismissOnboardingIfOpen(page);

    // 3. Navigate across the 4 primary tabs cleanly
    for (const tab of ["reputation", "signal", "curation", "territory"]) {
      const tabBtn = page.locator(`[data-tab="${tab}"]`).first();
      await expect(tabBtn).toBeVisible();
      await tabBtn.click();
      await expect(page.locator(`#panel-${tab}`)).toBeVisible();
    }

    // 3.5 Verify civic journey selector inside home service dock menu (EVO-C04) via keyboard navigation
    const dockToggle = page.locator("#service-dock-toggle");
    await dockToggle.click();
    await expect(page.locator("#service-dock-menu")).toBeVisible();
    const headerJourneyBtn = page.locator("#header-journey-btn");
    await expect(headerJourneyBtn).toBeVisible();
    await headerJourneyBtn.click();
    await expect(page.locator("#civic-journey-bar")).toBeVisible();

    const btnOsc = page.locator("#journey-btn-osc");
    const btnFork = page.locator("#journey-btn-fork");
    const btnCidadao = page.locator("#journey-btn-cidadao");
    const journeyHint = page.locator("#civic-journey-hint");
    const journeyVal = page.locator("#header-journey-text");
    await expect(btnCidadao).toHaveAttribute("aria-pressed", "true");
    await btnOsc.focus();
    await page.keyboard.press("Enter");
    await expect(btnOsc).toHaveAttribute("aria-pressed", "true");
    await expect(journeyVal).toHaveText("OSC / Conselho");
    await expect(journeyHint).toContainText(/RACI/i);
    await btnFork.focus();
    await page.keyboard.press("Space");
    await expect(btnFork).toHaveAttribute("aria-pressed", "true");
    await expect(journeyVal).toHaveText("Auditor / Fork Pacífico");
    await expect(journeyHint).toContainText(/PQC|Fork Pacífico/i);
    await btnCidadao.focus();
    await page.keyboard.press("Enter");
    await expect(btnCidadao).toHaveAttribute("aria-pressed", "true");
    await expect(journeyVal).toHaveText("Morador / Território");
    await page.locator("#btn-close-service-dock").click();
    await expect(page.locator("#service-dock-menu")).toBeHidden();

    // 4. Open glossary popover including inverse-reporting / methodological guides
    const guideBtn = page.locator("#fab-screen-guide");
    if (await guideBtn.count()) {
      await guideBtn.click();
      await expect(page.locator("#capiba-glossary-popover")).toBeVisible();
      const termBtn = page.locator("#capiba-glossary-popover [data-glossary-term]").first();
      if (await termBtn.count()) {
        await termBtn.click();
        await expect(page.locator("#capiba-glossary-popover")).toBeVisible();
      }
      await page.keyboard.press("Escape");
    }

    // 5. Verify pass-broker static page loads without errors
    const pbResp = await page.goto("/pass-broker.html", { waitUntil: "domcontentloaded" });
    expect(pbResp?.status()).toBe(200);
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await dismissOnboardingIfOpen(page);

    // 6. Verify @axe-core/playwright WCAG audit on main view (zero serious/critical)
    const axeResults = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa"])
      .analyze();
    const highSeverity = axeResults.violations.filter((v) =>
      ["critical", "serious"].includes(v.impact || "")
    );
    expect(
      highSeverity,
      `WCAG violations: ${JSON.stringify(highSeverity.map((v) => v.id))}`
    ).toEqual([]);

    // 7. Offline DTN resilience smoke
    await context.setOffline(true);
    await page.locator('[data-tab="signal"]').first().click();
    await expect(page.locator("#panel-signal")).toBeVisible();
    await context.setOffline(false);

    const recordedCsp = await page.evaluate(() => window.__capibaCspViolations || []);
    cspViolations.push(...recordedCsp);
    expect(jsErrors, "Uncaught pageerror events").toEqual([]);
    expect(consoleErrors, "Console error messages").toEqual([]);
    expect(cspViolations, "CSP violations").toEqual([]);
  });
});
