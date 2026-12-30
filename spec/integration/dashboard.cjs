// Run against the local, offline example host with playwright-core and Chromium.
const { chromium } = require("playwright-core");
const assert = require("node:assert/strict");
const fs = require("node:fs");

async function exercise() {
  const browser = await chromium.launch({ executablePath: process.env.CHROME_BIN, headless: true });
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1206 } });
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    const capture = async name => {
      await page.waitForTimeout(300);
      if (process.env.TI_SCREENSHOTS) {
        await page.screenshot({ path: process.env.TI_SCREENSHOTS + "/" + name + ".png", fullPage: true });
      }
    };
    await page.goto("http://127.0.0.1:18781/intel/");
    await page.waitForSelector("#rows tr");
    assert.equal(await page.locator(".demo").textContent(), "Demo data");
    await capture("dashboard");
    await page.click("#theme");
    await capture("dark");
    await page.click("#theme");
    await page.setViewportSize({ width: 390, height: 844 });
    await capture("mobile");
    assert(await page.evaluate(() => document.documentElement.scrollWidth === 390));
    await page.click("#menu");
    await page.click('[data-nav="review"]');
    await page.waitForSelector('#title:text("Review queue")');
    await page.click("#menu");
    await page.click('[data-nav="sources"]');
    await page.waitForSelector("#sources article");
    await page.setViewportSize({ width: 1340, height: 950 });
    await page.click('[data-nav="list"]');
    await page.fill("#search", "blocked");
    await page.selectOption("#verdict", "malicious");
    await page.waitForFunction(() => document.querySelectorAll("#rows tr").length === 15 && Array.from(document.querySelectorAll("#rows tr")).every(row => row.textContent.includes("blocked.example.org")));
    assert.equal(await page.locator("#rows tr").count(), 15);
    for (const id of ["next", "prev", "risk"]) await page.click("#" + id);
    await page.locator("#rows tr").first().click();
    await page.waitForSelector("#detail[open]");
    await page.keyboard.press("Escape");
    await page.selectOption("#range", "7");
    const download = page.waitForEvent("download");
    await page.click("#export");
    const rows = JSON.parse(fs.readFileSync(await (await download).path()));
    assert(rows.length > 0 && rows.every(r => r.target === "blocked.example.org"));
    await page.click("#open");
    await page.fill("#indicator", "not valid");
    await page.click("#form button");
    await page.waitForSelector("#invalid:not(:empty)");
    await page.fill("#indicator", "http://new.example.org/login?SECRET");
    await page.click("#form button");
    await page.waitForSelector("#detail[open]");
    assert.equal(await page.locator("#detailTitle").innerText(), "http://new.example.org/");
    assert(!(await page.content()).includes("SECRET"));
    await page.keyboard.press("Escape");
    if (await page.locator('[data-nav="alert"]').count()) {
      await page.click('[data-nav="insights"]');
      await page.waitForSelector('#insights h2:text("Indicator types")');
      await capture("analytics");
      await page.click('[data-nav="alert"]');
      await page.waitForSelector(".case");
      await capture("alerts");
      await page.locator(".case").first().click();
      await page.fill('[name="owner"]', "Operator");
      await page.fill('[name="ti_note"]', "Review needed");
      await page.selectOption('[name="promote"]', "incident");
      await page.click("#updateCase button");
      await page.waitForSelector('.case:has-text("Operator")');
      await page.click('[data-nav="incident"]');
      await page.waitForSelector('#title:text("Incidents")');
      await page.waitForSelector('.case:has-text("New")');
    }
    await page.click("#open");
    await page.check("#batch");
    await page.fill("#targets", "example.org\nAS64500");
    await page.click("#form button");
    await page.waitForSelector('#detailTitle:text("Batch results")');
    assert.deepEqual(errors, []);
    console.log("Dashboard navigation, filters, export, redaction and analysis passed.");
  } finally {
    await browser.close();
  }
}

exercise().catch(error => { console.error(error); process.exitCode = 1; });
