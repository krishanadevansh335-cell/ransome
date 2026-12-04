import { chromium } from "@playwright/test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_PATH || "/usr/bin/chromium",
  args: ["--no-sandbox"],
});
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
const errors = [];
page.on("pageerror", (error) => errors.push(error.message));
const base = process.env.BASE_URL || "http://localhost:3000";
const folder = "dist/downloads";
mkdirSync(folder, { recursive: true });
try {
  await page.goto(base);
  await page.getByText("No endpoint connected").waitFor();
  assert.equal(await page.getByText("24,816").count(), 0);
  await page.goto(base + "/?demo=1");
  await page.getByText("24,816").waitFor();
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: folder + "/obsidian.png" });
  await page.getByLabel("Time range").selectOption("6");
  await page.getByText("events in 6h").waitFor();
  await page.getByRole("button", { name: "Filesystem", exact: true }).click();
  assert.equal(
    await page
      .getByRole("button", { name: "Filesystem", exact: true })
      .getAttribute("aria-pressed"),
    "false",
  );
  await page.getByRole("button", { name: "Switch theme" }).click();
  await page.getByLabel("Time range").selectOption("24");
  await page.getByRole("button", { name: "Filesystem", exact: true }).click();
  await page.getByRole("heading", { name: "Security overview" }).hover();
  await page.evaluate(async () => {
    await Promise.all(
      document
        .getAnimations()
        .filter((a) => a instanceof CSSTransition)
        .map((a) => a.finished.catch(() => {})),
    );
  });
  await page.screenshot({ path: folder + "/arctic.png" });
  await page.reload();
  assert.equal(await page.locator("html").getAttribute("data-theme"), "Arctic");
  await page.getByRole("button", { name: "Switch theme" }).click();
  await page.getByLabel("Command Center Mode").click();
  assert.equal(await page.locator("aside").isVisible(), false);
  await page.keyboard.press("Escape");
  const nav = page.getByRole("navigation");
  assert.equal(await nav.getByRole("link").count(), 4);
  await nav.getByRole("link", { name: "AI Investigator" }).click();
  await page
    .getByRole("heading", { name: "AI Investigator", exact: true, level: 1 })
    .waitFor();
  for (const name of ["Security intelligence", "Incident response", "System"]) {
    const toggle = nav.getByRole("button", { name, exact: true });
    assert.equal(await toggle.getAttribute("aria-expanded"), "false");
    await toggle.focus();
    await page.keyboard.press("Enter");
    assert.equal(await toggle.getAttribute("aria-expanded"), "true");
    await page.keyboard.press("Space");
    assert.equal(await toggle.getAttribute("aria-expanded"), "false");
    await toggle.click();
  }
  const links = await page.locator("nav a").allTextContents();
  for (const label of links) {
    await page
      .locator("nav")
      .getByRole("link", { name: label, exact: true })
      .click();
    await page
      .getByRole("heading", {
        name: label === "Overview" ? "Security overview" : label,
        exact: true,
        level: 1,
      })
      .waitFor();
  }
  await page.getByLabel("Motion intensity").selectOption("Reduced");
  await page
    .locator("nav")
    .getByRole("link", { name: "Overview", exact: true })
    .click();
  assert.equal(
    await page
      .locator(".scanner")
      .evaluate((e) => getComputedStyle(e).animationName),
    "none",
  );
  await page.keyboard.press("Control+k");
  await page.getByLabel("Search pages and events").fill("log intelligence");
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Log Intelligence" })
    .click();
  await page.getByLabel("Event source").selectOption("Network");
  assert.equal(await page.locator(".eventrow").count(), 2);
  await page.locator(".eventrow").first().click();
  await page.getByText(/Protocol: TLS/).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(base + "/?demo=1");
  await page.getByRole("button", { name: "Menu", exact: true }).click();
  await page
    .locator("nav")
    .getByRole("link", { name: "Overview", exact: true })
    .click();
  assert.equal(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
    true,
  );
  await page.screenshot({ path: folder + "/mobile.png", fullPage: true });
  await page.addInitScript(() => {
    window.argusAdapter = { read: () => Promise.reject(new Error("offline")) };
  });
  await page.goto(base);
  await page.getByRole("button", { name: "Disconnected" }).waitFor();
  assert.equal(await page.getByText("24,816").count(), 0);

  // Exercise frontend contracts with a partial, controlled host implementation.
  const host = await browser.newPage({
    viewport: { width: 1280, height: 900 },
  });
  host.on("pageerror", (error) => errors.push(error.message));
  await host.addInitScript(() => {
    let reading = {
      asOf: "2020-01-01T00:00:00Z",
      endpoint: "TEST-ENDPOINT",
      monitoring: {
        running: false,
        directory: "",
        windowProgress: 0.5,
        durationSeconds: 15,
        sensorStatus: "Test sensor",
      },
    };
    let update;
    window.argusAdapter = {
      read: async () => reading,
      subscribe: (fn) => {
        update = fn;
        return () => {
          update = undefined;
        };
      },
      monitor: {
        selectDirectory: async () => "/test",
        start: async (directory) => {
          reading = {
            ...reading,
            asOf: new Date().toISOString(),
            monitoring: { ...reading.monitoring, running: true, directory },
          };
          update(reading);
        },
        stop: async () => {
          reading = {
            ...reading,
            monitoring: { ...reading.monitoring, running: false },
          };
          update(reading);
        },
      },
      exportDetectionPdf: async () =>
        new Blob(["test transport"], { type: "application/pdf" }),
    };
  });
  await host.goto(base);
  await host.getByRole("button", { name: "Stale", exact: true }).waitFor();
  await host.getByText("TEST-ENDPOINT").waitFor();
  await host.getByText("No telemetry connected").waitFor();
  await host.getByRole("link", { name: "Live Monitoring" }).click();
  await host.getByRole("button", { name: "Choose directory" }).click();
  await host.getByRole("button", { name: "Start monitoring" }).click();
  await host.getByRole("button", { name: "Connected", exact: true }).waitFor();
  assert.equal(
    await host.getByRole("button", { name: "Start monitoring" }).isDisabled(),
    true,
  );
  await host.getByRole("button", { name: "Stop", exact: true }).click();
  assert.equal(
    await host.getByRole("button", { name: "Stop", exact: true }).isDisabled(),
    true,
  );
  await host
    .getByRole("button", { name: "Incident response", exact: true })
    .click();
  await host.getByRole("link", { name: "Reports & Analytics" }).click();
  const downloaded = host.waitForEvent("download");
  await host.getByRole("button", { name: "Detection PDF" }).click();
  assert.equal(
    (await downloaded).suggestedFilename(),
    "argus-detection-report.pdf",
  );
  await host.close();
  assert.deepEqual(errors, []);
  console.log(
    "PASS · navigation, source isolation, theme persistence, range, legend, focus mode, reduced motion, search, event inspection, mobile layout and adapter rejection.",
  );
} finally {
  await browser.close();
}
