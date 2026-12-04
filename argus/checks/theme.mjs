import { chromium } from "@playwright/test";
import assert from "node:assert/strict";

const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_PATH || "/usr/bin/chromium",
  args: ["--no-sandbox"],
});
const page = await browser.newPage();
const base = process.env.BASE_URL || "http://localhost:3000";
async function verify(light) {
  const palette = await page.evaluate(() => {
    const root = getComputedStyle(document.documentElement);
    return {
      background: getComputedStyle(document.body).backgroundColor,
      foreground: getComputedStyle(document.body).color,
      muted: root.getPropertyValue("--muted").trim(),
      surface: root.getPropertyValue("--surface").trim(),
      scheme: root.colorScheme,
      chrome: document.querySelector('meta[name="theme-color"]').content,
    };
  });
  const luminance = (color) => {
    const rgb = color.startsWith("#")
      ? color
          .slice(1)
          .match(/../g)
          .map((value) => parseInt(value, 16))
      : color.match(/\d+/g).map(Number);
    return rgb
      .map((value) => {
        const s = value / 255;
        return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
      })
      .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
  };
  assert.equal(
    palette.background,
    light ? "rgb(241, 244, 247)" : "rgb(8, 12, 20)",
  );
  assert.equal(palette.scheme, light ? "light" : "dark");
  assert.equal(palette.chrome, light ? "#f1f4f7" : "#080c14");
  for (const foreground of [palette.foreground, palette.muted]) {
    for (const background of [palette.background, palette.surface]) {
      const a = luminance(foreground),
        b = luminance(background);
      assert.ok((Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05) >= 4.5);
    }
  }
}
try {
  await page.goto(base + "/?demo=1");
  await page.getByRole("button", { name: "Switch theme" }).click();
  await verify(true);
  await page.reload();
  await page.locator(".banner").waitFor();
  await verify(true);
  await page
    .getByRole("navigation")
    .getByRole("button", { name: "System", exact: true })
    .click();
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  const theme = page.getByLabel("Color theme");
  assert.equal(await theme.inputValue(), "Arctic");
  await theme.selectOption("Obsidian");
  await verify(false);
  await theme.selectOption("Arctic");
  await verify(true);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(base);
  await page.getByRole("button", { name: "Menu", exact: true }).click();
  await page
    .getByRole("link", { name: "AI Investigator", exact: true })
    .click();
  await verify(true);
  await page.getByRole("button", { name: "Switch theme" }).click();
  await verify(false);
  console.log(
    "Passed theme toggle, settings, reload, mobile navigation, browser chrome and text contrast.",
  );
} finally {
  await browser.close();
}
