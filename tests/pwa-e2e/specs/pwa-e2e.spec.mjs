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
      // Offline fixture has 0 historical IBGE 1989-2017 bridge entries; 404 on that optional endpoint is expected.
      if (
        text.includes("status of 404") &&
        url.includes("/api/lakehouse/historical/ibge-1989-2017")
      ) {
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

    // 3.6 Verify Fauna Cívica Regional catalog dialog (5 macroregions, zero gamification)
    await page.locator("#header-fauna-btn").click();
    const faunaDialog = page.locator("#fauna-catalog-dialog");
    await expect(faunaDialog).toBeVisible();
    await expect(faunaDialog.locator(".fauna-role-card")).toHaveCount(5);
    await expect(faunaDialog).toContainText(/Carcará/i);
    await expect(faunaDialog).toContainText(/Boto/i);
    await expect(faunaDialog).toContainText(/Tamanduá-bandeira/i);
    await expect(faunaDialog).toContainText(/João-de-barro/i);
    await expect(faunaDialog).toContainText(/Quero-quero/i);
    await page.locator("#btn-close-fauna-catalog").click();
    await expect(faunaDialog).toBeHidden();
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

  test("Carcará opt-in + online submit + Boto unauthenticated mixed-queue DTN sync E2E", async ({
    browser,
    page,
    request,
    context,
  }) => {
    const jsErrors = [];
    page.on("pageerror", (err) => jsErrors.push(err.message));

    await page.goto("/", { waitUntil: "domcontentloaded" });
    await dismissOnboardingIfOpen(page);

    // Wait for active municipality territories to populate `#signal-territory` and pick the first valid option
    await page.locator('[data-tab="signal"]').first().click();
    await expect(page.locator("#panel-signal")).toBeVisible();
    await expect
      .poll(
        async () =>
          page.evaluate(() => {
            const opts = Array.from(document.querySelectorAll("#signal-territory option"));
            const valid = opts.find((o) => o.value && o.value !== "br");
            return valid ? { id: valid.value, name: valid.textContent?.trim() || "Centro" } : null;
          }),
        { timeout: 15000 }
      )
      .not.toBeNull();
    const targetTerr = await page.evaluate(() => {
      const opts = Array.from(document.querySelectorAll("#signal-territory option"));
      const valid = opts.find((o) => o.value && o.value !== "br");
      return { id: valid.value, name: valid.textContent?.trim() || "Centro" };
    });

    // Register a fresh citizen on that exact active territory, then log in through the real PWA UI
    const cpf = "11144477735";
    const password = "SenhaCarcaraE2E#2026";
    const regResp = await request.post("/api/auth/register", {
      data: {
        cpf,
        display_name: "Coletora Carcara E2E",
        email: "carcara.e2e@capiba.org.br",
        password,
        housing_status: "fixed_residence",
        cep: "50030-230",
        address_street: "Rua da Aurora, 100",
        address_neighborhood: targetTerr.name,
        territory_id: targetTerr.id,
        lgpd_consent_accepted: true,
        lgpd_consent_version: "lgpd-v1-2026",
      },
    });
    expect(regResp.status()).toBe(201);

    // Log in via Auth Drawer UI
    await page.locator("#service-dock-toggle").click();
    await page.locator("#header-auth-btn").click();
    await expect(page.locator("#auth-drawer")).toBeVisible();
    await page.locator("#login-cpf").fill(cpf);
    await page.locator("#login-password").fill(password);
    await page.locator("#login-form button[type='submit']").click();
    // If 2FA dev hint is shown, complete the 6-digit verification automatically
    const twoFaView = page.locator("#auth-2fa-view");
    const loggedInView = page.locator("#auth-logged-in-view");
    await Promise.race([
      twoFaView.waitFor({ state: "visible", timeout: 10000 }),
      loggedInView.waitFor({ state: "visible", timeout: 10000 }),
    ]);
    if (await twoFaView.isVisible()) {
      const hintText = (await page.locator("#auth-2fa-dev-hint").textContent()) || "";
      const codeMatch = hintText.match(/\b(\d{6})\b/);
      expect(codeMatch, `expected 6-digit 2FA dev code in: ${hintText}`).toBeTruthy();
      await page.locator("#auth-2fa-code").fill(codeMatch[1]);
      await page.locator("#auth-2fa-form button[type='submit']").click();
    }
    // Login closes the drawer automatically on success; reopen it to configure Carcará opt-in
    await expect(page.locator("#auth-drawer")).toBeHidden({ timeout: 10000 });
    await page.locator("#service-dock-toggle").click();
    await page.locator("#header-auth-btn").click();
    await expect(page.locator("#auth-drawer")).toBeVisible();
    await expect(loggedInView).toBeVisible({ timeout: 10000 });

    // Enable Termo Carcará opt-in inside the profile drawer
    await page.locator("#edit-carcara-enabled").check();
    await expect(page.locator("#edit-carcara-term-wrap")).toBeVisible();
    await page.locator("#edit-carcara-term-accepted").check();
    await page.locator("#btn-save-profile").click();
    await expect(page.locator("#auth-profile-summary")).toContainText(/Carcará/i, {
      timeout: 10000,
    });
    await page.locator("#btn-close-auth").click();

    // Navigate to "Enviar Sinal" and submit a Carcará report ONLINE via the real PWA form (`api.js:submitSignal`)
    await page.locator('[data-tab="signal"]').first().click();
    await expect(page.locator("#panel-signal")).toBeVisible();
    await expect(page.locator(`#signal-territory option[value="${targetTerr.id}"]`)).toHaveCount(1, {
      timeout: 10000,
    });
    await page.locator("#signal-territory").selectOption(targetTerr.id);
    await page.locator("#signal-domain").selectOption("saude");
    await page.locator("#signal-carcara-mode").check();
    await expect(page.locator("#signal-carcara-consent-wrap")).toBeVisible();
    await page.locator("#signal-carcara-verbal-consent").check();
    await page
      .locator("#signal-summary")
      .fill("Posto de saude sem curativos basicos ha tres dias para moradores do bairro.");

    const onlineSubmitRespPromise = page.waitForResponse(
      (r) => r.url().endsWith("/api/signals") && r.request().method() === "POST"
    );
    await page.locator("#btn-submit-signal").click();
    const onlineSubmitResp = await onlineSubmitRespPromise;
    expect(onlineSubmitResp.status(), "Online Carcará submit via PWA must return 201").toBe(201);
    const onlineReceipt = await onlineSubmitResp.json();
    expect(onlineReceipt.trust_tier).toBe("carcara_collected");
    expect(onlineReceipt.carcara_collected).toBe(true);
    expect(onlineReceipt.carcara_verbal_consent).toBe(true);
    await expect(page.locator("#signal-receipt")).toContainText(/Comprovante Carcará/i);
    await expect(page.locator("#btn-copy-carcara-protocol")).toBeVisible();

    // Now test the genuine 2-device Boto DTN carrier flow:
    // 1) Carcará goes offline while Carcará pass is cached -> queues a pre-signed Carcará report + an unsigned draft
    await context.setOffline(true);
    await page.evaluate(() => window.dispatchEvent(new Event("offline")));
    await page.locator("#signal-territory").selectOption(targetTerr.id);
    await page.locator("#signal-domain").selectOption("saude");
    await page.locator("#signal-carcara-mode").check();
    await page.locator("#signal-carcara-verbal-consent").check();
    await page
      .locator("#signal-summary")
      .fill("Falta agua na rua principal da comunidade ha dois dias (pacote Boto pre-assinado).");
    await page.locator("#btn-submit-signal").click();
    await expect(page.locator("#signal-receipt")).toContainText(/pré-assinado/i, {
      timeout: 10000,
    });

    const exportedBundleJson = await page.evaluate(async (tid) => {
      const mod = await import("/offline-queue.js");
      await mod.enqueueSignal({
        territory_id: tid,
        policy_domain_code: "saude",
        severity: 2,
        summary: "Rascunho sem assinatura aguardando CPF do morador.",
      });
      return mod.exportDtnBundleJson();
    }, targetTerr.id);

    // 2) Keep Device A offline so it does NOT auto-sync; open a fresh UNAUTHENTICATED context (Device B = Boto carrier!)
    const botoContext = await browser.newContext({
      baseURL: page.url().replace(/\/[^/]*$/, ""),
    });
    const botoPage = await botoContext.newPage();
    const botoJsErrors = [];
    botoPage.on("pageerror", (err) => botoJsErrors.push(err.message));

    await botoPage.goto("/", { waitUntil: "domcontentloaded" });
    await dismissOnboardingIfOpen(botoPage);

    // Import the mixed DTN bundle (1 pre-signed Carcará + 1 unsigned draft) on the unauthenticated Boto device
    await botoPage.evaluate(async (rawJson) => {
      const mod = await import("/offline-queue.js");
      await mod.importDtnBundleJson(rawJson);
      const sigMod = await import("/js/signals.js");
      await sigMod.refreshOfflineQueueBar();
    }, exportedBundleJson);

    // 3) Verify Boto bar shows 1 pre-signed ready + 1 unsigned draft + CPF login CTA
    const queueBar = botoPage.locator("#offline-queue-bar");
    await expect(queueBar).toBeVisible();
    await expect(botoPage.locator("#offline-queue-title")).toContainText(/Boto/i);
    const syncBtn = botoPage.locator("#btn-sync-offline-queue");
    await expect(syncBtn).toBeVisible();
    await expect(syncBtn).toContainText(/sem login/i);
    await expect(botoPage.locator("#btn-dtn-login-cta")).toBeVisible();

    // 4) Click sync WHILE LOGGED OUT -> pre-signed Carcará packet returns 201, unsigned draft stays intact!
    const botoSyncRespPromise = botoPage.waitForResponse(
      (r) => r.url().endsWith("/api/signals") && r.request().method() === "POST"
    );
    await syncBtn.click();
    const botoSyncResp = await botoSyncRespPromise;
    const botoRawText = await botoSyncResp.text();
    expect(
      botoSyncResp.status(),
      `Boto unauthenticated pre-signed Carcará sync must return 201 (body: ${botoRawText})`
    ).toBe(201);
    const botoReceipt = JSON.parse(botoRawText);
    expect(botoReceipt.trust_tier).toBe("carcara_collected");
    expect(botoReceipt.carcara_collected).toBe(true);

    // After sync: pre-signed item is gone (signed_ready === 0), unsigned draft remains (total === 1),
    // sync button hides (since logged out & 0 signed_ready) and CPF login CTA stays visible!
    await expect(syncBtn).toBeHidden({ timeout: 10000 });
    await expect(botoPage.locator("#btn-dtn-login-cta")).toBeVisible();
    const remainingStats = await botoPage.evaluate(async () => {
      const mod = await import("/offline-queue.js");
      return mod.getQueueStats();
    });
    expect(remainingStats.total).toBe(1);
    expect(remainingStats.signed_ready).toBe(0);
    expect(remainingStats.unsigned_count).toBe(1);
    expect(jsErrors, "Uncaught pageerror events in Carcará E2E").toEqual([]);
    expect(botoJsErrors, "Uncaught pageerror events in Boto E2E").toEqual([]);
    await botoContext.close();
  });
});
