import assert from "node:assert/strict";
import { once } from "node:events";
import { test } from "node:test";
import { chromium, firefox, webkit } from "playwright-core";
import { createSiteServer } from "../../scripts/serve.mjs";

const engines = { chrome: chromium, chromium, firefox, webkit };
const name = process.env.PQW_BROWSER ?? "chromium";

test(`${name} shows benchmark results under a GitHub Pages project path`, {
  skip: name === "safari" && "The phone viewport and network fixture use Playwright",
}, async () => {
  const basePath = "/postquantum.wasm/";
  const server = createSiteServer(basePath);
  let browser;
  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const url = `http://127.0.0.1:${server.address().port}${basePath}`;
    browser = await engines[name].launch({
      channel: name === "chrome" ? "chrome" : undefined,
      executablePath: process.env.PQW_BROWSER_PATH,
    });
    const page = await browser.newPage({ viewport: { width: 375, height: 812 } });
    await page.goto(url);

    const wasmURL = new URL("dist/shake256.wasm", url).href;
    await page.route(wasmURL, route => route.fulfill({ status: 404 }));
    await page.getByRole("button", { name: "Run benchmarks" }).click();
    const error = page.locator('#status[data-state="error"]');
    await error.waitFor({ timeout: 10_000 });
    assert.match(await error.textContent(), /HTTP 404/);

    await page.unroute(wasmURL);
    await page.getByRole("button", { name: "Run again" }).click();
    const finished = page.locator('#status:is([data-state="passed"], [data-state="failed"], [data-state="error"])');
    await finished.waitFor({ timeout: 90_000 });
    assert.equal(await finished.getAttribute("data-state"), "passed", await page.locator("#results").textContent());
    assert.equal(await page.locator("#checks").textContent(), "10 / 10");
    assert.equal(await page.locator(".card").count(), 10);
    assert.equal(await page.locator(".timings dd").count(), 27);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));

    await page.getByRole("link", { name: /NIST hash checks/ }).click();
    const validation = page.locator('#status:is([data-state="passed"], [data-state="failed"], [data-state="error"])');
    await validation.waitFor({ timeout: 90_000 });
    assert.equal(await validation.getAttribute("data-state"), "passed", await validation.textContent());
  } finally {
    try {
      await browser?.close();
    } finally {
      if (server.listening) await new Promise(resolve => server.close(resolve));
    }
  }
});
