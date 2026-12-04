import { chromium } from "@playwright/test";
import assert from "node:assert/strict";

const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_PATH || "/usr/bin/chromium",
  args: ["--no-sandbox"]
});
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1080 }, reducedMotion: "no-preference" });
  await page.goto((process.env.BASE_URL || "http://localhost:3000") + "/?demo=1");
  const radar = page.locator(".scanner");
  const sphere = page.locator(".orb.idle");
  const sample = element => element.evaluate(node => getComputedStyle(node).transform);
  await sphere.waitFor();
  const before = await Promise.all([sample(radar), sample(sphere)]);
  await page.waitForTimeout(350);
  const after = await Promise.all([sample(radar), sample(sphere)]);
  after.forEach((value, index) => assert.notEqual(value, before[index]));
  const terrain=page.locator("canvas.terrain");
  const image=()=>terrain.evaluate(canvas=>canvas.toDataURL());
  async function moving(){
    const start=await image();
    await page.waitForTimeout(240);
    return start!==await image();
  }
  assert.equal(await moving(),true);
  const card=page.locator(".stat").first();
  await card.hover({position:{x:25,y:25}});
  const glint=()=>card.evaluate(node=>parseFloat(node.style.getPropertyValue("--glint-x")));
  const left=await glint(); await card.hover({position:{x:65,y:25}}); assert.ok((await glint())-left>35);
  await page.getByRole("button",{name:"Replay history"}).click();
  const cursor=page.locator(".chart-cursor.playing");
  const first=await sample(cursor);
  await page.waitForTimeout(1050);
  assert.notEqual(await sample(cursor),first);
  await page.getByRole("button",{name:"Stop playback"}).click();
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.waitForTimeout(100);
  assert.equal(await moving(),false);
  for (const element of [radar, sphere]) assert.equal(await element.evaluate(node=>getComputedStyle(node).animationName), "none");
  await page.emulateMedia({reducedMotion:"no-preference"});
  await page.evaluate(()=>localStorage.setItem("argus.performance","On"));
  await page.reload();
  await terrain.waitFor();
  await page.waitForTimeout(100);
  assert.equal(await moving(),false);
  console.log("Verified visible radar and sphere motion and system reduced-motion handling.");
} finally {
  await browser.close();
}
